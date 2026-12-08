package network.spare.agent.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class BackoffTest {
    @Test
    fun socketBindStartsAtHalfASecondAndDoublesToThirtySeconds() {
        assertEquals(
            listOf(500L, 1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 30_000L),
            (1..8).map(Backoff.SOCKET_BIND::delayMs),
        )
        assertEquals(30_000L, Backoff.SOCKET_BIND.delayMs(Int.MAX_VALUE)) // no overflow, however long it fails
    }

    @Test
    fun invalidDelaysAreRefused() {
        assertEquals(7L, Backoff(7, 7).delayMs(3))
        assertThrows(IllegalArgumentException::class.java) { Backoff(0, 10) }
        assertThrows(IllegalArgumentException::class.java) { Backoff(10, 9) }
        assertThrows(IllegalArgumentException::class.java) { Backoff(1, Long.MAX_VALUE) }
        assertThrows(IllegalArgumentException::class.java) { Backoff.SOCKET_BIND.delayMs(0) }
    }
}

class BindRetryTest {
    private class Server : Closeable {
        var closes = 0

        override fun close() {
            closes++
        }
    }

    /** The socket name, held by another app for the first [heldFor] binds (DT-9). */
    private class Name(private val heldFor: Int) {
        var binds = 0

        fun bind(): Server {
            binds++
            if (binds <= heldFor) throw IOException("Address already in use")
            return Server()
        }
    }

    private fun retrying(backoff: Backoff, bind: () -> Server, delays: MutableList<Long> = ArrayList()) =
        BindRetry(backoff, bind) { failures, retryInMs, _ ->
            delays.add(retryInMs)
            assertEquals(delays.size, failures)
        }

    @Test
    fun keepsBindingWhileTheNameIsHeld() {
        val name = Name(heldFor = 40)
        val delays = ArrayList<Long>()
        val retry = retrying(Backoff(1, 4), name::bind, delays)
        val server = retry.run()!!
        assertEquals(41, name.binds)
        assertEquals(listOf(1L, 2L) + List(38) { 4L }, delays)
        assertEquals(0, server.closes)
        retry.close()
        retry.close()
        assertEquals(1, server.closes)
    }

    @Test
    fun everyKindOfFailureIsRetried() {
        val server = Server()
        val failures = listOf(
            IOException("Address already in use"), SecurityException("denied"), IllegalStateException(),
        )
        val seen = ArrayList<Exception>()
        var binds = 0
        val bind = {
            failures.getOrNull(binds++)?.let { throw it }
            server
        }
        val retry = BindRetry(Backoff(1, 1), bind) { _, _, e -> seen.add(e) }
        assertSame(server, retry.run())
        assertEquals(failures, seen)
    }

    @Test
    fun closeStopsAWaitingRetryAtOnce() {
        val name = Name(heldFor = Int.MAX_VALUE)
        val failed = CountDownLatch(1)
        val retry = BindRetry(Backoff(60_000, 60_000), name::bind) { _, _, _ -> failed.countDown() }
        val result = AtomicReference<Server?>(Server())
        val thread = Thread { result.set(retry.run()) }.apply { start() }
        assertTrue(failed.await(5, TimeUnit.SECONDS))
        retry.close()
        thread.join(5_000)
        assertFalse(thread.isAlive)
        assertNull(result.get())
        assertEquals(1, name.binds)
    }

    @Test
    fun aSocketBoundWhileClosingIsClosed() {
        val server = Server()
        lateinit var retry: BindRetry<Server>
        retry = retrying(Backoff(1, 1), { server.also { retry.close() } })
        assertNull(retry.run())
        assertEquals(1, server.closes)
    }

    @Test
    fun closedBeforeItRunsItNeverBinds() {
        val name = Name(heldFor = 0)
        val retry = retrying(Backoff(1, 1), name::bind)
        retry.close()
        assertNull(retry.run())
        assertEquals(0, name.binds)
    }
}
