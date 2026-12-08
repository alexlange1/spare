package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.UserManager
import android.util.Log
import network.spare.agent.core.AgentException

/**
 * Boot recovery in user 0 (direct-boot aware; user 0 has no lock credential): re-assert the device-owner
 * policy, which keeps `ADB_ENABLED=1`, and start [AgentService]. A reboot ends any session, because session
 * users are ephemeral; the host sees a new `boot_id`.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in BOOT_ACTIONS) return
        val isSystemUser = context.getSystemService(UserManager::class.java).isSystemUser
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        if (!isSystemUser || !dpm.isDeviceOwnerApp(context.packageName)) return
        val pending = goAsync()
        Thread({
            try {
                PolicyEnforcer(context).applyDeviceOwner()
            } catch (e: AgentException) {
                Log.w(TAG, "boot policy refused: ${e.detail}")
            } catch (e: RuntimeException) {
                Log.e(TAG, "boot policy failed", e)
            } finally {
                pending.finish()
            }
        }, "spare-boot").start()
        AgentService.start(context)
    }

    private companion object {
        const val TAG = "SpareBoot"
        val BOOT_ACTIONS = setOf(Intent.ACTION_LOCKED_BOOT_COMPLETED, Intent.ACTION_BOOT_COMPLETED)
    }
}
