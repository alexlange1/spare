package network.spare.agent

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.DeviceFacts
import network.spare.agent.core.PolicyReport

/**
 * Runs inside a renter user (where the agent is profile owner) and applies the renter policy on request of
 * the device owner in user 0 ([RenterBridge]). Not exported; reachable only through
 * `bindDeviceAdminServiceAsUser`, and it answers only messages sent by this app's own uid in another user.
 */
class RenterPolicyService : Service() {
    private val messenger by lazy { Messenger(Handler(Looper.getMainLooper(), ::handle)) }

    override fun onBind(intent: Intent): IBinder = messenger.binder

    private fun handle(msg: Message): Boolean {
        if (msg.what != MSG_APPLY) return false
        if (!DeviceFacts.sameApp(msg.sendingUid, Process.myUid())) {
            Log.w(TAG, "ignoring a request from uid ${msg.sendingUid}")
            return true
        }
        val report = try {
            PolicyEnforcer(this).applyRenter()
        } catch (e: AgentException) {
            Log.w(TAG, "renter policy refused: ${e.detail}")
            PolicyReport(emptyList(), listOf(e.detail))
        }
        val reply = Message.obtain(null, MSG_APPLIED).apply { data = writeReport(report) }
        try {
            msg.replyTo?.send(reply)
        } catch (e: RemoteException) {
            Log.w(TAG, "device owner went away before the reply", e)
        }
        return true
    }

    companion object {
        private const val TAG = "SpareRenterPolicy"
        const val MSG_APPLY = 1
        const val MSG_APPLIED = 2
        private const val KEY_APPLIED = "applied"
        private const val KEY_FAILED = "failed"

        fun writeReport(report: PolicyReport): Bundle = Bundle().apply {
            putStringArrayList(KEY_APPLIED, ArrayList(report.applied))
            putStringArrayList(KEY_FAILED, ArrayList(report.failed))
        }

        fun readReport(bundle: Bundle): PolicyReport = PolicyReport(
            bundle.getStringArrayList(KEY_APPLIED).orEmpty(),
            bundle.getStringArrayList(KEY_FAILED).orEmpty(),
        )
    }
}
