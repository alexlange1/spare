package network.spare.agent

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import network.spare.agent.core.AcceptLoop
import network.spare.agent.core.Backoff
import network.spare.agent.core.Dispatcher
import network.spare.agent.core.LineReader
import network.spare.agent.core.LineWriter
import network.spare.agent.core.ProtocolViolation
import network.spare.agent.core.Protocol
import network.spare.agent.core.closeOnFailure
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * The host channel: an abstract-namespace `LocalServerSocket` named `spare-agent`, reached from the host with
 * `adb forward tcp:<port> localabstract:spare-agent`. Only peers with uid 2000 (adbd/shell) or 0 (root) are
 * served, so apps in renter users cannot drive the agent (loopback TCP would be shared across users).
 *
 * Each connection reads JSON lines and hands them to the [Dispatcher]; responses are written as they
 * complete, serialized per connection, so pipelined requests may be answered out of order.
 *
 * Every socket the agent gives up on is closed at once, never left to the garbage collector: the descriptor of a
 * bind that failed (the name is taken; [bind] is retried every few seconds while it is), a refused or surplus
 * connection, and one accepted while the server closes. A failing accept is retried with [Backoff.ACCEPT].
 */
class AgentServer private constructor(
    private val dispatcher: Dispatcher,
    private val bound: LocalSocket, // owns the listening descriptor: a LocalServerSocket built on it does not close it
) : Closeable {
    private val server = LocalServerSocket(bound.fileDescriptor) // listens
    private val connections = Executors.newCachedThreadPool { Thread(it, "spare-conn") }
    private val openConnections = AtomicInteger()
    private val sockets: MutableSet<LocalSocket> = ConcurrentHashMap.newKeySet()
    private val accepting = AcceptLoop(Backoff.ACCEPT, server::accept, ::admit) { failures, retryInMs, error ->
        Log.w(TAG, "accept failed ($failures in a row), retrying in $retryInMs ms", error)
    }

    /** Start accepting connections on a background thread. */
    fun start() {
        Thread(accepting::run, "spare-accept").start()
        Log.i(TAG, "listening on @${Protocol.SOCKET_NAME}")
    }

    private fun admit(socket: LocalSocket) {
        val uid = peerUid(socket)
        when {
            !Protocol.isAllowedPeer(uid) -> {
                Log.w(TAG, "refused a connection from uid $uid")
                closeQuietly(socket)
            }
            openConnections.incrementAndGet() > MAX_CONNECTIONS -> {
                openConnections.decrementAndGet()
                Log.w(TAG, "refused a connection: $MAX_CONNECTIONS already open")
                closeQuietly(socket)
            }
            else -> {
                sockets.add(socket)
                connections.execute {
                    try {
                        serve(socket)
                    } finally {
                        sockets.remove(socket)
                        openConnections.decrementAndGet()
                        closeQuietly(socket)
                    }
                }
            }
        }
    }

    private fun serve(socket: LocalSocket) {
        val output = socket.outputStream
        val writeLock = Any()
        val reply: (String) -> Unit = { response -> write(output, writeLock, response) }
        val reader = LineReader(socket.inputStream, Protocol.MAX_LINE_BYTES)
        try {
            while (true) {
                val line = reader.readLine() ?: return
                dispatcher.dispatch(line, reply)
            }
        } catch (e: ProtocolViolation) {
            Log.w(TAG, "closing a connection: ${e.message}")
        } catch (e: IOException) {
            Log.d(TAG, "connection ended: ${e.message}")
        } catch (e: RuntimeException) {
            Log.e(TAG, "closing a connection after an unexpected error", e) // never take the process down
        }
    }

    private fun write(output: OutputStream, lock: Any, response: String) {
        val bytes = LineWriter.encode(response)
        synchronized(lock) {
            try {
                output.write(bytes)
                output.flush()
            } catch (e: IOException) {
                Log.d(TAG, "dropping a response for a closed connection: ${e.message}")
            }
        }
    }

    private fun peerUid(socket: LocalSocket): Int = try {
        socket.peerCredentials.uid
    } catch (e: IOException) {
        Log.w(TAG, "no peer credentials", e)
        UNKNOWN_UID
    }

    /** Stop accepting, close every connection. */
    override fun close() {
        accepting.close()
        try {
            Os.shutdown(server.fileDescriptor, OsConstants.SHUT_RDWR) // wakes the thread blocked in accept()
        } catch (e: ErrnoException) {
            Log.d(TAG, "shutdown of the listening socket: ${e.message}")
        }
        closeQuietly(server)
        closeQuietly(bound) // closes the listening descriptor
        sockets.forEach(::closeQuietly) // unblocks the connection threads' reads
        connections.shutdown()
    }

    private fun closeQuietly(closeable: Closeable) {
        try {
            closeable.close()
        } catch (e: IOException) {
            Log.d(TAG, "close failed: ${e.message}")
        }
    }

    companion object {
        private const val TAG = "SpareServer"
        private const val MAX_CONNECTIONS = 8
        private const val UNKNOWN_UID = -1

        /**
         * Bind [socketName] in the abstract namespace and listen. Throws when the name is taken (another process
         * holds it), after closing the socket's descriptor.
         */
        fun bind(dispatcher: Dispatcher, socketName: String = Protocol.SOCKET_NAME): AgentServer =
            LocalSocket(LocalSocket.SOCKET_STREAM).closeOnFailure { socket ->
                socket.bind(LocalSocketAddress(socketName))
                AgentServer(dispatcher, socket)
            }
    }
}
