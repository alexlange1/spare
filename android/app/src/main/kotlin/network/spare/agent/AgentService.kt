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
import network.spare.agent.core.Backoff
import network.spare.agent.core.BindRetry
import network.spare.agent.core.Protocol

/**
 * The agent's long-running foreground service (type `systemExempted`, allowed for device owners) in user 0.
 * It removes stale session users, serves the host socket and re-asserts the device-owner policy.
 * It refuses to run anywhere but as device owner in user 0.
 *
 * Any app can take the abstract socket name while the agent is down (DT-9), so a failed bind never stops the
 * service: the leftover users go first (which stops their apps), then the bind is retried with
 * [Backoff.SOCKET_BIND] for as long as the service lives. The host trusts the agent only after it signs a fresh
 * nonce with `K_id`, which a squatting app cannot.
 */
class AgentService : Service() {
    private var listener: BindRetry<AgentServer>? = null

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
        val listener = BindRetry(
            Backoff.SOCKET_BIND,
            bind = { AgentServer.bind(runtime.dispatcher).also(AgentServer::start) },
            onFailure = { failures, retryInMs, error ->
                Log.w(TAG, "cannot bind @${Protocol.SOCKET_NAME} ($failures failures), retrying in $retryInMs ms: $error")
            },
        )
        this.listener = listener
        runtime.exclusive.execute {
            runtime.removeLeftoverUsers() // first: stops any app in a leftover user that holds the socket name
            Thread({ listener.run() }, "spare-bind").start()
            runtime.applyPolicy() // after the bind starts: its private DNS check can block for seconds
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        listener?.close()
        listener = null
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
