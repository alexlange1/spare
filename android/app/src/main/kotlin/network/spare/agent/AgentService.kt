package network.spare.agent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import java.io.IOException

/**
 * The agent's long-running foreground service (type `systemExempted`, allowed for device owners) in user 0.
 * It re-asserts the device-owner policy, removes stale session users and serves the host socket.
 * It refuses to run anywhere but as device owner in user 0.
 */
class AgentService : Service() {
    private var server: AgentServer? = null

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION_ID, notification())
        }
        val runtime = AgentRuntime.get(this)
        if (!runtime.isDeviceOwnerInSystemUser) {
            Log.w(TAG, "not the device owner in user 0; stopping")
            stopSelf()
            return
        }
        runtime.exclusive.execute(runtime::initialize)
        server = try {
            AgentServer(runtime.dispatcher).also { it.start() }
        } catch (e: IOException) {
            Log.e(TAG, "cannot bind the agent socket", e)
            stopSelf()
            null
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        server?.close()
        server = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent): IBinder? = null

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_MIN),
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(CHANNEL_NAME)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "SpareAgentService"
        private const val NOTIFICATION_ID = 1
        private const val CHANNEL_ID = "spare-agent"
        private const val CHANNEL_NAME = "Spare agent"

        /** Start (or keep) the service. Device owners may start foreground services from the background. */
        fun start(context: Context) {
            context.startForegroundService(Intent(context, AgentService::class.java))
        }
    }
}
