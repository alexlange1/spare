package network.spare.agent.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class AcceptLoopTest {
    private class Connection : Closeable {
        var closes = 0

        override fun close() {
            closes++
        }
    }

    private fun thread(block: () -> Unit) = Thread(block).apply { isDaemon = true; start() }

    @Test
    fun repeatedAcceptFailuresBackOffAndASuccessResetsTheDelay() {
        val script = ArrayDeque(listOf<() -> Connection>(
            { throw IOException("EMFILE") }, { throw IOException("EMFILE") }, { throw IOException("EMFILE") },
            ::Connection,
            { throw IOException("EMFILE") },
        ))
        val handled = CopyOnWriteArrayList<Connection>()
        val delays = CopyOnWriteArrayList<Long>()
        lateinit var loop: AcceptLoop<Connection>
        loop = AcceptLoop(Backoff(1, 4), { script.removeFirstOrNull()?.invoke() ?: Connection().also { loop.close() } },
            handled::add) { failures, retryInMs, _ ->
            delays.add(retryInMs)
            assertEquals(if (delays.size <= 3) delays.size else 1, failures)
        }
        loop.run() // returns once closed
        assertEquals(listOf(1L, 2L, 4L, 1L), delays)
        assertEquals(1, handled.size)
        assertEquals(0, handled[0].closes)
    }

    @Test
    fun aFailingAcceptWaitsInsteadOfSpinning() {
        val accepts = AtomicInteger()
        val loop = AcceptLoop<Connection>(Backoff(100, 100), {
            accepts.incrementAndGet()
            throw IOException("Too many open files")
        }, { }) { _, _, _ -> }
        val runner = thread(loop::run)
        Thread.sleep(350)
        loop.close()
        runner.join(5_000)
        assertTrue("${accepts.get()} accepts in 350 ms", accepts.get() in 2..6)
    }

    @Test
    fun closeWakesALoopWaitingOutItsBackoffAtOnce() {
        val failed = CountDownLatch(1)
        val loop = AcceptLoop<Connection>(Backoff(60_000, 60_000), { throw IOException("broken socket") }, { }) { _, _, _ ->
            failed.countDown()
        }
        val runner = thread(loop::run)
        assertTrue(failed.await(5, TimeUnit.SECONDS))
        loop.close()
        runner.join(5_000)
        assertFalse(runner.isAlive)
    }

    @Test
    fun aConnectionAcceptedWhileClosingIsClosedNotHandled() {
        val late = Connection()
        val handled = CopyOnWriteArrayList<Connection>()
        lateinit var loop: AcceptLoop<Connection>
        loop = AcceptLoop(Backoff(1, 1), { late.also { loop.close() } }, handled::add) { _, _, _ -> }
        loop.run()
        assertEquals(1, late.closes)
        assertTrue(handled.isEmpty())
    }

    @Test
    fun aConnectionWhoseHandOverFailsIsClosedAndTheLoopGoesOn() {
        val first = Connection()
        val second = Connection()
        val accepted = ArrayDeque(listOf(first, second))
        val handled = CopyOnWriteArrayList<Connection>()
        val errors = CopyOnWriteArrayList<Exception>()
        lateinit var loop: AcceptLoop<Connection>
        loop = AcceptLoop(Backoff(1, 1), { accepted.removeFirstOrNull() ?: Connection().also { loop.close() } }, {
            if (it === first) throw IllegalStateException("no thread to serve it")
            handled.add(it)
        }) { _, _, error -> errors.add(error) }
        loop.run()
        assertEquals(1, first.closes)
        assertEquals(listOf(second), handled.toList())
        assertEquals(0, second.closes)
        assertEquals(listOf("no thread to serve it"), errors.map { it.message })
    }

    @Test
    fun closeOnFailureClosesOnlyWhenTheBlockThrows() {
        val kept = Connection()
        assertSame(kept, kept.closeOnFailure { it })
        assertEquals(0, kept.closes)
        val failing = object : Closeable {
            var closes = 0

            override fun close() {
                closes++
                throw IOException("close failed too")
            }
        }
        val error = assertThrows(IOException::class.java) { failing.closeOnFailure { throw IOException("bind: in use") } }
        assertEquals("bind: in use", error.message)
        assertEquals(listOf("close failed too"), error.suppressed.map { it.message })
        assertEquals(1, failing.closes)
    }
}
