package network.spare.agent.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.SocketFactory
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/** The private DNS check never waits longer than its timeouts (the framework's own check has no connect timeout). */
class PrivateDnsProbeTest {
    private val servers = CopyOnWriteArrayList<ServerSocket>()
    private val threads = CopyOnWriteArrayList<Thread>()

    @After
    fun tearDown() {
        servers.forEach(ServerSocket::close)
        threads.forEach { it.join(5_000) }
    }

    /** A loopback server that runs [handle] for every connection on its own thread; returns its port. */
    private fun serve(server: ServerSocket = ServerSocket(0, 50, LOOPBACK), handle: (Socket) -> Unit): Int {
        servers.add(server)
        val thread = Thread {
            while (!server.isClosed) {
                val connection = try {
                    server.accept()
                } catch (e: Exception) {
                    return@Thread
                }
                Thread {
                    try {
                        connection.use(handle)
                    } catch (e: Exception) {
                        // the probe closed the connection
                    }
                }.apply { isDaemon = true }.start()
            }
        }.apply { isDaemon = true }
        threads.add(thread)
        thread.start()
        return server.localPort
    }

    private fun probe(port: Int, sockets: SocketFactory = trusting(), readTimeoutMs: Int = 300, deadlineMs: Long = 2_000) =
        PrivateDnsProbe(sockets, port, connectTimeoutMs = 300, readTimeoutMs = readTimeoutMs, deadlineMs = deadlineMs)

    private fun timed(block: () -> Boolean): Pair<Boolean, Long> {
        val started = System.nanoTime()
        val result = block()
        return result to (System.nanoTime() - started) / 1_000_000
    }

    @Test
    fun aResolverThatCompletesTheHandshakeIsReachable() {
        val tls = context().serverSocketFactory.createServerSocket(0, 50, LOOPBACK) as SSLServerSocket
        val port = serve(tls) { (it as SSLSocket).startHandshake() }
        assertTrue(probe(port).reachable(LOOPBACK.hostAddress))
    }

    @Test
    fun aPeerThatNeverAnswersTheHandshakeTimesOutOnTheRead() {
        val port = serve { Thread.sleep(10_000) }
        val (reachable, tookMs) = timed { probe(port).reachable(LOOPBACK.hostAddress) }
        assertFalse(reachable)
        assertTrue("took $tookMs ms", tookMs < 1_500)
    }

    @Test
    fun aPeerThatTricklesBytesIsCutOffAtTheDeadline() {
        val port = serve { connection ->
            val output = connection.getOutputStream()
            output.write(byteArrayOf(0x16, 0x03, 0x03, 0x40, 0x00)) // a TLS record header announcing 16 KiB
            repeat(1_000) {
                Thread.sleep(100) // each read gets a byte well within the read timeout
                output.write(0)
                output.flush()
            }
        }
        val (reachable, tookMs) = timed { probe(port, deadlineMs = 1_000).reachable(LOOPBACK.hostAddress) }
        assertFalse(reachable)
        assertTrue("took $tookMs ms", tookMs in 900..1_900)
    }

    @Test
    fun theConnectHasATimeout() {
        val timeouts = CopyOnWriteArrayList<Int>()
        val blackhole = object : SocketFactory() {
            override fun createSocket(): Socket = object : Socket() {
                override fun connect(endpoint: SocketAddress, timeout: Int) {
                    timeouts.add(timeout)
                    throw SocketTimeoutException("connect timed out") // a peer that drops the SYN
                }
            }

            override fun createSocket(host: String, port: Int): Socket = throw UnsupportedOperationException()
            override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket =
                throw UnsupportedOperationException()
            override fun createSocket(host: InetAddress, port: Int): Socket = throw UnsupportedOperationException()
            override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket =
                throw UnsupportedOperationException()
        }
        assertFalse(probe(PrivateDnsProbe.DOT_PORT, blackhole).reachable(LOOPBACK.hostAddress))
        assertEquals(listOf(300), timeouts)
    }

    @Test
    fun nothingListeningOrNoSuchNameIsUnreachable() {
        val closed = ServerSocket(0, 50, LOOPBACK).use { it.localPort }
        assertFalse(probe(closed).reachable(LOOPBACK.hostAddress))
        assertFalse(probe(closed).reachable("no-such-host.invalid"))
    }

    @Test
    fun timeoutsMustBePositive() {
        assertThrows(IllegalArgumentException::class.java) { PrivateDnsProbe(connectTimeoutMs = 0) }
        assertThrows(IllegalArgumentException::class.java) { PrivateDnsProbe(deadlineMs = 0) }
        assertEquals(853, PrivateDnsProbe.DOT_PORT)
    }

    private companion object {
        val LOOPBACK: InetAddress = InetAddress.getLoopbackAddress()
        const val PASSWORD = "spare-test"

        /** TLS with the self-signed test key (`dot-test.p12`, CN=localhost) as both identity and trust anchor. */
        fun context(): SSLContext {
            val keys = KeyStore.getInstance("PKCS12")
            PrivateDnsProbeTest::class.java.getResourceAsStream("/dot-test.p12")!!.use {
                keys.load(it, PASSWORD.toCharArray())
            }
            val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
                .apply { init(keys, PASSWORD.toCharArray()) }.keyManagers
            val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                .apply { init(keys) }.trustManagers
            return SSLContext.getInstance("TLS").apply { init(keyManagers, trustManagers, null) }
        }

        fun trusting(): SocketFactory = context().socketFactory
    }
}
