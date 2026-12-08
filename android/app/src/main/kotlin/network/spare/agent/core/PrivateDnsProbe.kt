package network.spare.agent.core

import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Whether a DNS-over-TLS resolver answers: a TLS handshake with the host on port 853, the check the framework makes
 * before it sets a strict private DNS host (`PrivateDnsConnectivityChecker`), whose connect has no timeout. Here
 * every step is bounded: the connect by [connectTimeoutMs], each read of the handshake by [readTimeoutMs], and the
 * whole check, name lookup included, by [deadlineMs]. The check runs on a daemon thread of its own; at the deadline
 * its socket is closed, which ends a connect or read still waiting (a name lookup that hangs keeps only that thread,
 * until the resolver gives up).
 */
class PrivateDnsProbe(
    private val sockets: SocketFactory = SSLSocketFactory.getDefault(),
    private val port: Int = DOT_PORT,
    private val connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = READ_TIMEOUT_MS,
    private val deadlineMs: Long = DEADLINE_MS,
) {
    init {
        require(connectTimeoutMs > 0 && readTimeoutMs > 0 && deadlineMs > 0) { "every timeout must be positive" }
    }

    /** True when [host] completed a TLS handshake before the deadline. Blocks, so never on the main thread. */
    fun reachable(host: String): Boolean {
        val attempt = Attempt(host)
        Thread(attempt, THREAD_NAME).apply { isDaemon = true }.start()
        return attempt.await()
    }

    private inner class Attempt(private val host: String) : Runnable {
        private val done = CountDownLatch(1)

        @Volatile
        private var handshook = false
        private var socket: Socket? = null // guarded by this
        private var abandoned = false // guarded by this

        override fun run() {
            try {
                val address = InetSocketAddress(host, port) // the name lookup
                if (!address.isUnresolved) {
                    open()?.use { socket ->
                        socket.soTimeout = readTimeoutMs
                        socket.connect(address, connectTimeoutMs)
                        (socket as SSLSocket).startHandshake()
                        handshook = true
                    }
                }
            } catch (e: Exception) {
                // unreachable, refused, timed out, closed at the deadline, or not TLS: not reachable
            } finally {
                done.countDown()
            }
        }

        @Synchronized
        private fun open(): Socket? = if (abandoned) null else sockets.createSocket().also { socket = it }

        fun await(): Boolean {
            if (done.await(deadlineMs, TimeUnit.MILLISECONDS)) return handshook
            abandon()
            return false
        }

        @Synchronized
        private fun abandon() {
            abandoned = true
            try {
                socket?.close() // ends a connect or a read still waiting
            } catch (e: Exception) {
                // closing a socket the probe gave up on; nothing else to do
            }
        }
    }

    companion object {
        /** DNS over TLS (RFC 7858). */
        const val DOT_PORT = 853
        const val CONNECT_TIMEOUT_MS = 5_000
        const val READ_TIMEOUT_MS = 5_000
        const val DEADLINE_MS = 15_000L
        private const val THREAD_NAME = "spare-dns-probe"
    }
}
