package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.PersistableBundle
import android.os.SystemClock
import android.os.UserHandle
import android.os.UserManager
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.PolicyPlan
import network.spare.agent.core.PolicyReport
import network.spare.agent.core.Preimages
import network.spare.agent.core.ReceiptBody
import network.spare.agent.core.ReceiptSequencer
import network.spare.agent.core.ServedClock
import network.spare.agent.core.SessionSlot
import network.spare.agent.core.SignedReceipt

/**
 * Renter sessions (D7, research brief 03 section 3): one throwaway ephemeral, non-admin user per lease,
 * phone-signed START/TICK/END receipts, `served_ms` measured with `SystemClock.elapsedRealtime()` only
 * while the session user is in the foreground, and at most one open session.
 *
 * Start and end run on the exclusive lane; ticks and switch callbacks may run concurrently with them.
 */
class SessionManager(
    private val dpm: DevicePolicyManager,
    private val admin: ComponentName,
    private val identity: IdentityKey,
    private val bridge: RenterBridge,
    private val foreground: ForegroundUsers,
) {
    /** Result of [start]: the throwaway user's id and the signed START receipt. */
    class Started(val userId: Int, val receipt: SignedReceipt)

    private class Active(val user: UserHandle, val receipts: ReceiptSequencer, val served: ServedClock)

    private val slot = SessionSlot<Active>()

    /** Create the session user, lock it down, switch to it and return the START receipt. */
    fun start(leaseId: String, gatewayNonce: String, minerHotkey: String): Started {
        val devicePub = identity.identity().devicePub
        slot.reserve(leaseId)
        var user: UserHandle? = null
        try {
            removeStaleUsers()
            val created = createUser(leaseId).also { user = it }
            val userId = Users.idOf(created)
            startInBackground(created)
            val report = bridge.applyRenterPolicy(created, leaseId)
            if (!report.hasAll(PolicyPlan.RENTER_CRITICAL_STEPS)) {
                throw AgentException(ErrorCode.INTERNAL, "renter_policy_incomplete")
            }
            if (!dpm.switchUser(admin, created)) throw AgentException(ErrorCode.INTERNAL, "switch_user_failed")
            if (!foreground.await(SWITCH_TIMEOUT_MS) { !foreground.isSystemForeground() }) {
                throw AgentException(ErrorCode.INTERNAL, "switch_timeout")
            }
            val receipts = ReceiptSequencer(leaseId, devicePub, minerHotkey, gatewayNonce)
            val receipt = sign(receipts.start(System.currentTimeMillis()))
            slot.activate(leaseId, Active(created, receipts, ServedClock()))
            slot.withCurrent { refreshForeground(it) }
            Log.i(TAG, "session $leaseId started in user $userId (${report.failed.size} renter policy failures)")
            return Started(userId, receipt)
        } catch (e: Exception) {
            slot.abandon(leaseId)
            user?.let(::teardown)
            throw e
        }
    }

    /** The TICK receipt numbered [seq] of the open session [leaseId] (the last one again if the host lost it). */
    fun tick(leaseId: String, seq: Long): SignedReceipt = sign(
        slot.withOpen(leaseId) { session ->
            refreshForeground(session)
            val served = session.served.servedMs(SystemClock.elapsedRealtime())
            session.receipts.tick(seq, System.currentTimeMillis(), served)
        },
    )

    /** The END receipt; switches back to user 0 and removes the session user. */
    fun end(leaseId: String): SignedReceipt {
        var user: UserHandle? = null
        val body = slot.close(leaseId) { session ->
            refreshForeground(session)
            user = session.user
            session.receipts.end(System.currentTimeMillis(), session.served.servedMs(SystemClock.elapsedRealtime()))
        }
        try {
            return sign(body)
        } finally {
            user?.let(::teardown)
            Log.i(TAG, "session $leaseId ended, served ${body.servedMs} ms")
        }
    }

    /** Called from `DeviceAdminReceiver.onUserSwitched` in user 0. */
    fun onUserSwitched(user: UserHandle) {
        foreground.onSwitched(user)
        slot.withCurrent { refreshForeground(it) }
    }

    /** Lease id of the opening or open session, or null. */
    fun openLeaseId(): String? = slot.leaseId()

    /** Re-apply the renter policy inside the open session's user, or null without an open session. */
    fun reapplyRenterPolicy(): PolicyReport? {
        val leaseId = slot.leaseId() ?: return null
        val user = slot.withCurrent { it.user } ?: return null
        return bridge.applyRenterPolicy(user, leaseId)
    }

    /** Switch to user 0 and remove every secondary user. Call only while no session is open. */
    fun removeStaleUsers() {
        val stale = dpm.getSecondaryUsers(admin)
        if (stale.isEmpty()) return
        Log.i(TAG, "removing ${stale.size} stale secondary user(s)")
        switchToSystem()
        stale.forEach(::removeUser)
    }

    private fun refreshForeground(session: Active) {
        session.served.setForeground(!foreground.isSystemForeground(), SystemClock.elapsedRealtime())
    }

    private fun sign(body: ReceiptBody): SignedReceipt = SignedReceipt(body, identity.sign(Preimages.receipt(body)))

    private fun createUser(leaseId: String): UserHandle {
        val extras = PersistableBundle().apply { putString(EXTRA_LEASE_ID, leaseId) }
        val flags = DevicePolicyManager.SKIP_SETUP_WIZARD or DevicePolicyManager.MAKE_USER_EPHEMERAL or
            DevicePolicyManager.LEAVE_ALL_SYSTEM_APPS_ENABLED
        return try {
            dpm.createAndManageUser(admin, USER_NAME, admin, extras, flags)
        } catch (e: UserManager.UserOperationException) {
            throw AgentException(ErrorCode.INTERNAL, "create_user_${e.userOperationResult}", e)
        } ?: throw AgentException(ErrorCode.INTERNAL, "create_user_failed")
    }

    private fun startInBackground(user: UserHandle) {
        val result = dpm.startUserInBackground(admin, user)
        if (result != UserManager.USER_OPERATION_SUCCESS) throw AgentException(ErrorCode.INTERNAL, "start_user_$result")
    }

    private fun teardown(user: UserHandle) {
        switchToSystem()
        removeUser(user)
    }

    private fun switchToSystem() {
        if (foreground.isSystemForeground()) return
        try {
            if (!dpm.switchUser(admin, null)) Log.w(TAG, "switch back to user 0 refused")
        } catch (e: SecurityException) {
            Log.w(TAG, "switch back to user 0 failed", e)
        }
        if (!foreground.await(SWITCH_TIMEOUT_MS) { foreground.isSystemForeground() }) {
            Log.w(TAG, "user 0 did not return to the foreground within $SWITCH_TIMEOUT_MS ms")
        }
    }

    private fun removeUser(user: UserHandle) {
        // An ephemeral user is usually gone already after the switch; false then is expected.
        val removed = try {
            dpm.removeUser(admin, user)
        } catch (e: SecurityException) {
            Log.w(TAG, "removeUser failed", e)
            false
        }
        Log.d(TAG, "removeUser(${Users.idOf(user)}) -> $removed")
    }

    companion object {
        private const val TAG = "SpareSession"
        private const val USER_NAME = "Spare session"
        private const val SWITCH_TIMEOUT_MS = 30_000L

        /** `adminExtras` key carrying the lease id into the profile owner's `onEnabled`. */
        const val EXTRA_LEASE_ID = "network.spare.agent.LEASE_ID"
    }
}
