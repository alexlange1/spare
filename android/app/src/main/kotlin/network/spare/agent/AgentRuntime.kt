package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Process
import android.os.UserManager
import android.util.Log
import network.spare.agent.core.Dispatcher
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The agent's object graph in user 0, one per process. Built lazily by [get]; lives as long as the process.
 */
class AgentRuntime private constructor(context: Context) {
    private val app: Context = context.applicationContext
    private val dpm: DevicePolicyManager = app.getSystemService(DevicePolicyManager::class.java)
    private val userManager: UserManager = app.getSystemService(UserManager::class.java)
    private val strongBox = app.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    private val admin = SpareAdminReceiver.component(app)
    private val foreground = ForegroundUsers(userManager, Process.myUserHandle())

    val identity = IdentityKey(strongBox)
    val serial = SerialAttestor(dpm, admin, app.packageName, identity)
    val policy = PolicyEnforcer(app)
    val sessions = SessionManager(dpm, admin, identity, RenterBridge(app, dpm, admin), foreground)
    val device = DeviceState(app, dpm, admin, sessions, foreground, strongBox)

    /** One-at-a-time lane: key generation, user creation and switching, policy changes. */
    val exclusive: ExecutorService = Executors.newSingleThreadExecutor(named("spare-exclusive"))
    private val shared: ExecutorService = Executors.newFixedThreadPool(SHARED_THREADS, named("spare-shared"))

    /** Nonce signatures: one at a time, at most [NONCE_QUEUE] waiting; more are refused (`busy`). */
    private val nonces: ExecutorService = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(NONCE_QUEUE), named("spare-nonce"),
    )

    val dispatcher = Dispatcher(AgentOps(this).table(), exclusive, shared, nonces) { op, error ->
        Log.w(TAG, "op $op failed", error)
    }

    /** True when this process is the device owner running in user 0 (the only place the agent serves). */
    val isDeviceOwnerInSystemUser: Boolean
        get() = userManager.isSystemUser && dpm.isDeviceOwnerApp(app.packageName)

    /**
     * Remove the users a previous process left behind (none while a session is open). Removing a user stops its
     * apps, including one that took the agent's socket name while the agent was down. Exclusive lane.
     */
    fun removeLeftoverUsers() = asDeviceOwner("leftover user removal") {
        if (sessions.openLeaseId() == null) sessions.removeStaleUsers()
    }

    /** Re-assert the device-owner policy. Blocks on the private DNS check (bounded by its deadline). Exclusive lane. */
    fun applyPolicy() = asDeviceOwner("device-owner policy") { policy.applyDeviceOwner() }

    /** Run [block] only as the device owner in user 0, and log its failure instead of throwing. */
    private fun asDeviceOwner(step: String, block: () -> Unit) {
        if (!isDeviceOwnerInSystemUser) {
            Log.w(TAG, "not the device owner in user 0; $step skipped")
            return
        }
        try {
            block()
        } catch (e: Exception) {
            Log.e(TAG, "$step failed", e) // an executor thread must not take the process down
        }
    }

    companion object {
        private const val TAG = "SpareRuntime"
        private const val SHARED_THREADS = 4
        private const val NONCE_QUEUE = 4

        @Volatile
        private var instance: AgentRuntime? = null

        fun get(context: Context): AgentRuntime =
            instance ?: synchronized(this) { instance ?: AgentRuntime(context).also { instance = it } }

        private fun named(prefix: String): ThreadFactory {
            val count = AtomicInteger()
            return ThreadFactory { runnable -> Thread(runnable, "$prefix-${count.incrementAndGet()}") }
        }
    }
}
