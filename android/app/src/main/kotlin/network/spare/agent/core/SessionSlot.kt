package network.spare.agent.core

/**
 * The phone's single session slot: at most one session is opening or open at any time (D7).
 *
 * A lease first [reserve]s the slot (while its throwaway user is being created), then [activate]s it
 * with its session state, or [abandon]s it on failure. Thread-safe.
 */
class SessionSlot<T : Any> {
    private sealed interface State
    private data object Empty : State
    private data class Opening(val leaseId: String) : State
    private data class Open<T>(val leaseId: String, val session: T) : State

    private var state: State = Empty

    /** Claim the slot for [leaseId]. Throws `session_open` if any session is opening or open. */
    @Synchronized
    fun reserve(leaseId: String) {
        if (state != Empty) throw AgentException(ErrorCode.SESSION_OPEN, "session_open")
        state = Opening(leaseId)
    }

    /** Turn the reservation of [leaseId] into an open session. */
    @Synchronized
    fun activate(leaseId: String, session: T) {
        check(state == Opening(leaseId)) { "slot is not reserved for this lease" }
        state = Open(leaseId, session)
    }

    /** Drop the reservation of [leaseId] after a failed start. No-op if the slot holds something else. */
    @Synchronized
    fun abandon(leaseId: String) {
        if (state == Opening(leaseId)) state = Empty
    }

    /** Run [block] on the open session of [leaseId] under the slot lock; `no_session` otherwise. */
    @Synchronized
    fun <R> withOpen(leaseId: String, block: (T) -> R): R = block(openSession(leaseId))

    /** Run [block] with the open session (any lease) under the slot lock, or return null if none is open. */
    @Synchronized
    fun <R> withCurrent(block: (T) -> R): R? {
        @Suppress("UNCHECKED_CAST")
        val open = state as? Open<T> ?: return null
        return block(open.session)
    }

    /** Run [block] on the open session of [leaseId], then free the slot; `no_session` if not open. */
    @Synchronized
    fun <R> close(leaseId: String, block: (T) -> R): R {
        val result = block(openSession(leaseId))
        state = Empty
        return result
    }

    /** Lease id of the opening or open session, or null. */
    @Synchronized
    fun leaseId(): String? = when (val s = state) {
        Empty -> null
        is Opening -> s.leaseId
        is Open<*> -> s.leaseId
    }

    private fun openSession(leaseId: String): T {
        @Suppress("UNCHECKED_CAST")
        val open = state as? Open<T>
        if (open == null || open.leaseId != leaseId) throw AgentException(ErrorCode.NO_SESSION, "no_session")
        return open.session
    }
}
