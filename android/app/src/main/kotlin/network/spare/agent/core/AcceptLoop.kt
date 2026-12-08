package network.spare.agent.core

import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Accepts connections until [close] and hands each to [handle], which takes it over. A failed step (the accept, or
 * the hand-over) is retried after a [backoff] delay that grows with the failures in a row and resets after a
 * connection was handed over, so a server whose accept keeps failing (no file descriptor left, a broken socket)
 * waits instead of spinning; [close] wakes a waiting loop at once. A connection that is accepted while the loop
 * closes, or whose hand-over throws, is closed at once instead of being left to the garbage collector.
 */
class AcceptLoop<T : Closeable>(
    private val backoff: Backoff,
    private val accept: () -> T,
    private val handle: (T) -> Unit,
    private val onFailure: (failures: Int, retryInMs: Long, error: Exception) -> Unit,
) : Closeable {
    private val stop = CountDownLatch(1)

    private val closed: Boolean
        get() = stop.count == 0L

    /** Accept until [close]; blocks, so it runs on its own thread. Call it once. */
    fun run() {
        var failures = 0
        while (!closed) {
            try {
                accept().closeOnFailure { connection ->
                    check(!closed) { "closed while accepting" }
                    handle(connection)
                }
                failures = 0
            } catch (e: Exception) {
                if (closed) return
                val delayMs = backoff.delayMs(++failures)
                onFailure(failures, delayMs, e)
                stop.await(delayMs, TimeUnit.MILLISECONDS)
            }
        }
    }

    /** Stop accepting (also during a backoff wait). The caller closes the listening socket to end a waiting accept. */
    override fun close() {
        stop.countDown()
    }
}

/** Run [block] with this resource; if it throws, close the resource (a failed close is suppressed) and rethrow. */
inline fun <T : Closeable, R> T.closeOnFailure(block: (T) -> R): R {
    try {
        return block(this)
    } catch (e: Throwable) {
        try {
            close()
        } catch (closeError: Throwable) {
            e.addSuppressed(closeError)
        }
        throw e
    }
}
