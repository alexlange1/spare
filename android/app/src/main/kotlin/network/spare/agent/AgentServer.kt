package network.spare.agent

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import network.spare.agent.core.Dispatcher
import network.spare.agent.core.LineReader
import network.spare.agent.core.LineWriter
import network.spare.agent.core.ProtocolViolation
import network.spare.agent.core.Protocol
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
 */
class AgentServer(private val dispatcher: Dispatcher, socketName: String = Protocol.SOCKET_NAME) : Closeable {
    private val server = LocalServerSocket(socketName)
    private val connections = Executors.newCachedThreadPool { Thread(it, "spare-conn") }
    private val openConnections = AtomicInteger()
    private val sockets: MutableSet<LocalSocket> = ConcurrentHashMap.newKeySet()

    @Volatile
    private var closed = false

    /** Start accepting connections on a background thread. */
    fun start() {
        Thread(::acceptLoop, "spare-accept").start()
        Log.i(TAG, "listening on @${Protocol.SOCKET_NAME}")
    }

    private fun acceptLoop() {
        while (!closed) {
            val socket = try {
                server.accept()
            } catch (e: IOException) {
                if (closed) return
                Log.w(TAG, "accept failed", e)
                continue
            }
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
        closed = true
        try {
            Os.shutdown(server.fileDescriptor, OsConstants.SHUT_RDWR) // wakes the thread blocked in accept()
        } catch (e: ErrnoException) {
            Log.d(TAG, "shutdown of the listening socket: ${e.message}")
        }
        closeQuietly(server)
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

    private companion object {
        const val TAG = "SpareServer"
        const val MAX_CONNECTIONS = 8
        const val UNKNOWN_UID = -1
    }
}
