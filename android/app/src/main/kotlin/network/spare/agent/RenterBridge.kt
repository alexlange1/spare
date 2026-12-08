package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.os.SystemClock
import android.os.UserHandle
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.PolicyReport
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Device-owner side of the cross-user channel to the profile-owner instance inside a renter user.
 *
 * `bindDeviceAdminServiceAsUser` works once both users are affiliated; the renter PO sets its
 * affiliation in `onEnabled` shortly after the user starts, so binding is retried until [BRIDGE_TIMEOUT_MS].
 * The bound [RenterPolicyService] applies the renter policy in its own user and replies with the report.
 * Blocking; never call on the main thread (binder callbacks are delivered there).
 */
class RenterBridge(private val context: Context, private val dpm: DevicePolicyManager, private val admin: ComponentName) {
    private val replies = HandlerThread("spare-bridge").apply { start() }

    /** Apply the renter policy inside [user] and return its report; `internal` error on timeout. */
    fun applyRenterPolicy(user: UserHandle, leaseId: String): PolicyReport {
        val deadline = SystemClock.elapsedRealtime() + BRIDGE_TIMEOUT_MS
        while (true) {
            attempt(user, leaseId, deadline)?.let { return it }
            if (SystemClock.elapsedRealtime() + RETRY_MS >= deadline) {
                throw AgentException(ErrorCode.INTERNAL, "renter_bridge_timeout")
            }
            Thread.sleep(RETRY_MS)
        }
    }

    private fun attempt(user: UserHandle, leaseId: String, deadline: Long): PolicyReport? {
        val binders = ArrayBlockingQueue<IBinder>(1)
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                binders.offer(service)
            }

            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        val bound = try {
            dpm.bindDeviceAdminServiceAsUser(
                admin, Intent(context, RenterPolicyService::class.java), connection, Context.BIND_AUTO_CREATE, user,
            )
        } catch (e: SecurityException) {
            Log.d(TAG, "bind refused (renter user not affiliated yet): ${e.message}")
            false
        }
        if (!bound) return null
        try {
            val binder = binders.poll(remaining(deadline), TimeUnit.MILLISECONDS) ?: return null
            return request(Messenger(binder), leaseId, deadline)
        } finally {
            context.unbindService(connection)
        }
    }

    private fun request(service: Messenger, leaseId: String, deadline: Long): PolicyReport? {
        val reports = ArrayBlockingQueue<PolicyReport>(1)
        val replyTo = Messenger(
            Handler(replies.looper) { msg ->
                if (msg.what == RenterPolicyService.MSG_APPLIED) reports.offer(RenterPolicyService.readReport(msg.data))
                true
            },
        )
        val message = Message.obtain(null, RenterPolicyService.MSG_APPLY).apply {
            this.replyTo = replyTo
            data = Bundle().apply { putString(SessionManager.EXTRA_LEASE_ID, leaseId) }
        }
        return try {
            service.send(message)
            reports.poll(remaining(deadline), TimeUnit.MILLISECONDS)
        } catch (e: RemoteException) {
            Log.d(TAG, "renter policy service died: ${e.message}")
            null
        }
    }

    private fun remaining(deadline: Long): Long = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0)

    private companion object {
        const val TAG = "SpareBridge"
        const val BRIDGE_TIMEOUT_MS = 30_000L
        const val RETRY_MS = 250L
    }
}
