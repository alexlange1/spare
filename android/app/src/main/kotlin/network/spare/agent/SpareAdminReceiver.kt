package network.spare.agent

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.UserHandle
import android.os.UserManager
import android.util.Log
import network.spare.agent.core.AgentException

/**
 * Admin receiver for both roles of the app: device owner in user 0 (set with `dpm set-device-owner`) and
 * profile owner of every renter user (set by `createAndManageUser`).
 */
class SpareAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val isSystemUser = context.getSystemService(UserManager::class.java).isSystemUser
        when {
            isSystemUser && dpm.isDeviceOwnerApp(context.packageName) -> {
                Log.i(TAG, "device owner enabled")
                AgentService.start(context) // the service applies the device-owner policy off the main thread
            }
            dpm.isProfileOwnerApp(context.packageName) -> applyRenterPolicy(context)
        }
    }

    override fun onUserSwitched(context: Context, intent: Intent, newUser: UserHandle) {
        val runtime = AgentRuntime.get(context)
        if (runtime.isDeviceOwnerInSystemUser) runtime.sessions.onUserSwitched(newUser)
    }

    /** Defence in depth: lock the renter user down as soon as it starts; the DO's bridge applies it again. */
    private fun applyRenterPolicy(context: Context) {
        try {
            PolicyEnforcer(context).applyRenter()
        } catch (e: AgentException) {
            Log.w(TAG, "renter policy refused: ${e.detail}")
        }
    }

    companion object {
        private const val TAG = "SpareAdmin"

        fun component(context: Context): ComponentName = ComponentName(context, SpareAdminReceiver::class.java)
    }
}
