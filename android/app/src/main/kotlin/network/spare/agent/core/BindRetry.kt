package network.spare.agent.core

import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Delays between retries: [firstMs] after the first failure, doubling after each further failure up to [maxMs]. */
class Backoff(private val firstMs: Long, private val maxMs: Long) {
    init {
        require(firstMs > 0) { "the first delay must be positive" }
        require(maxMs in firstMs..Long.MAX_VALUE / 2) { "maxMs must lie in firstMs..Long.MAX_VALUE / 2" }
    }

    /** The delay after [failures] failures in a row (1 for the first). */
    fun delayMs(failures: Int): Long {
        require(failures >= 1) { "failures count from 1" }
        var delay = firstMs
        var doublings = failures - 1
        while (doublings > 0 && delay < maxMs) {
            delay *= 2
            doublings--
        }
        return minOf(delay, maxMs)
    }

    companion object {
        /** Binding the agent socket: 0.5 s, doubling to 30 s. */
        val SOCKET_BIND = Backoff(firstMs = 500, maxMs = 30_000)

        /** Accepting on the bound socket after a failed accept: 50 ms, doubling to 5 s. */
        val ACCEPT = Backoff(firstMs = 50, maxMs = 5_000)
    }
}

/**
 * Binds a listening socket whose name another process may hold for a while, then holds it.
 *
 * The agent's socket name lives in the abstract namespace, which every app on the phone shares: any app can take
 * it while the agent is not listening, for example after the agent's process was killed (DT-9). A failed bind
 * therefore never stops the agent: [run] tries again after each [backoff] delay until [bind] succeeds or [close]
 * is called. The bound resource then belongs to this object, and [close] closes it, also when the bind completes
 * while [close] runs.
 */
class BindRetry<T : Closeable>(
    private val backoff: Backoff,
    private val bind: () -> T,
    private val onFailure: (failures: Int, retryInMs: Long, error: Exception) -> Unit,
) : Closeable {
    private val stop = CountDownLatch(1)
    private var bound: T? = null // guarded by this

    /**
     * Call [bind] until it returns, retrying after any exception; it never gives up on its own. Returns the bound
     * resource, or null once [close] was called. Blocks between attempts, so it runs on its own thread; call it once.
     */
    fun run(): T? {
        var failures = 0
        while (stop.count > 0) {
            val resource = try {
                bind()
            } catch (e: Exception) {
                val delayMs = backoff.delayMs(++failures)
                onFailure(failures, delayMs, e)
                stop.await(delayMs, TimeUnit.MILLISECONDS)
                continue
            }
            if (hold(resource)) return resource
            resource.close() // closed while it was binding
            break
        }
        return null
    }

    /** Stop retrying and close the bound resource, if any. Idempotent. */
    override fun close() {
        val resource = synchronized(this) {
            stop.countDown()
            bound.also { bound = null }
        }
        resource?.close()
    }

    @Synchronized
    private fun hold(resource: T): Boolean {
        if (stop.count == 0L) return false
        bound = resource
        return true
    }
}
