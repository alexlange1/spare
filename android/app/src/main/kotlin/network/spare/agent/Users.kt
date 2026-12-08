package network.spare.agent

import android.os.SystemClock
import android.os.UserHandle
import android.os.UserManager
import network.spare.agent.core.Protocol
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Android user ids from [UserHandle]s, using public API only (`getIdentifier` is a system API). */
object Users {
    private const val MAX_USER_ID = Int.MAX_VALUE / Protocol.PER_USER_RANGE

    /** The user id of [user]: the `n` with `getUserHandleForUid(n * 100000) == user`. */
    fun idOf(user: UserHandle): Int {
        val guess = user.hashCode() // AOSP returns the user id; verified below, never trusted blindly
        if (guess in 0..MAX_USER_ID && handleOf(guess) == user) return guess
        return (0..MAX_USER_ID).firstOrNull { handleOf(it) == user }
            ?: throw IllegalArgumentException("not a user handle")
    }

    private fun handleOf(id: Int): UserHandle = UserHandle.getUserHandleForUid(id * Protocol.PER_USER_RANGE)
}

/**
 * Which user is in the foreground, from the agent's point of view in user 0.
 *
 * The authoritative signal is `UserManager.isUserForeground()` for user 0 itself. The device owner
 * creates every other user and restricts user creation, so while a session is open "user 0 is not in
 * the foreground" means "the session user is". `DeviceAdminReceiver.onUserSwitched` callbacks ([onSwitched])
 * wake waiters immediately and name the user for status reports.
 */
class ForegroundUsers(private val userManager: UserManager, private val system: UserHandle) {
    private val lock = ReentrantLock()
    private val switched = lock.newCondition()

    @Volatile
    private var lastSwitchedTo: UserHandle = system

    /** Record a switch reported by the system. */
    fun onSwitched(user: UserHandle) {
        lastSwitchedTo = user
        lock.withLock { switched.signalAll() }
    }

    /** True if user 0 (the agent's own user) is in the foreground. */
    fun isSystemForeground(): Boolean = userManager.isUserForeground

    /** The foreground user's id (best effort when a switch callback was missed). */
    fun currentUserId(): Int = if (isSystemForeground()) Users.idOf(system) else Users.idOf(lastSwitchedTo)

    /** Wait up to [timeoutMs] for [condition], re-checking on every switch callback and every [POLL_MS]. */
    fun await(timeoutMs: Long, condition: () -> Boolean): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (true) {
            if (condition()) return true
            val remaining = deadline - SystemClock.elapsedRealtime()
            if (remaining <= 0) return false
            lock.withLock { switched.await(minOf(remaining, POLL_MS), TimeUnit.MILLISECONDS) }
        }
    }

    private companion object {
        const val POLL_MS = 100L
    }
}
