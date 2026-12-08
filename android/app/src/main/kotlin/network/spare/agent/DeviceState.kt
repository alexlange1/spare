package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.UserManager
import android.util.DisplayMetrics
import android.view.Display
import network.spare.agent.core.AgentException
import network.spare.agent.core.DeviceFacts
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.JsonObject
import network.spare.agent.core.JsonValues
import network.spare.agent.core.Protocol
import java.io.File
import java.io.IOException

/** Facts for the `hello` and `status` ops. Never reports serial numbers or other identifiers. */
class DeviceState(
    private val context: Context,
    private val dpm: DevicePolicyManager,
    private val admin: ComponentName,
    private val sessions: SessionManager,
    private val foreground: ForegroundUsers,
    private val strongBoxAvailable: Boolean,
) {
    /** Result of `hello`: the contract fields plus `protocol`, `headless_system_user` and `multi_user`. */
    fun hello(): JsonObject = JsonValues.obj(
        "protocol" to Protocol.VERSION,
        "agent_version" to agentVersion(),
        "sdk_int" to Build.VERSION.SDK_INT,
        "manufacturer" to Build.MANUFACTURER,
        "brand" to Build.BRAND,
        "model" to Build.MODEL,
        "device" to Build.DEVICE,
        "product" to Build.PRODUCT,
        "android_release" to Build.VERSION.RELEASE,
        "os_patch_level" to DeviceFacts.patchLevelYyyymm(Build.VERSION.SECURITY_PATCH),
        "device_owner" to dpm.isDeviceOwnerApp(context.packageName),
        "id_attestation" to dpm.isDeviceIdAttestationSupported,
        "strongbox" to strongBoxAvailable,
        "boot_id" to bootId(),
        "screen" to screen(),
        "headless_system_user" to UserManager.isHeadlessSystemUserMode(),
        "multi_user" to UserManager.supportsMultipleUsers(),
    )

    /** Result of `status`. */
    fun status(): JsonObject {
        val battery = context.getSystemService(BatteryManager::class.java)
        val sticky = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = sticky?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = sticky?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val tenths = sticky?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE) ?: Int.MIN_VALUE
        return JsonValues.obj(
            "battery_pct" to DeviceFacts.batteryPct(level, scale),
            "charging" to battery.isCharging,
            "thermal_status" to context.getSystemService(PowerManager::class.java).currentThermalStatus,
            "temp_c" to DeviceFacts.temperatureC(tenths),
            "current_user" to foreground.currentUserId(),
            "users" to users(),
            "boot_id" to bootId(),
            "open_lease_id" to sessions.openLeaseId(),
        )
    }

    /** `/proc/sys/kernel/random/boot_id`: changes on every boot, so the host detects reboots. */
    fun bootId(): String = try {
        DeviceFacts.parseBootId(File(BOOT_ID_PATH).readText())
    } catch (e: IOException) {
        throw AgentException(ErrorCode.INTERNAL, "boot_id_unreadable", e)
    }

    private fun users(): List<Int> {
        val secondary = if (dpm.isDeviceOwnerApp(context.packageName)) dpm.getSecondaryUsers(admin) else emptyList()
        return (listOf(0) + secondary.map(Users::idOf)).distinct().sorted()
    }

    private fun screen(): JsonObject {
        val display = context.getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY)
            ?: throw AgentException(ErrorCode.INTERNAL, "no_default_display")
        val mode = display.mode
        return JsonValues.obj(
            "width" to minOf(mode.physicalWidth, mode.physicalHeight),
            "height" to maxOf(mode.physicalWidth, mode.physicalHeight),
            "density_dpi" to DisplayMetrics.DENSITY_DEVICE_STABLE,
        )
    }

    private fun agentVersion(): String = try {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: UNKNOWN_VERSION
    } catch (e: PackageManager.NameNotFoundException) {
        UNKNOWN_VERSION
    }

    private companion object {
        const val BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
        const val UNKNOWN_VERSION = "unknown"
    }
}
