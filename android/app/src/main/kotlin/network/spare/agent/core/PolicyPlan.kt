package network.spare.agent.core

/** A user restriction key (`UserManager.DISALLOW_*` value) and the first API level that knows it. */
data class Restriction(val key: String, val minSdk: Int)

/**
 * The policy set the agent enforces (research brief 03, sections 4, 5 and 9). Pure data, so the rules
 * that keep the host in control (never `no_debugging_features` on user 0) are unit-tested.
 *
 * Restrictions set by the device owner in user 0 are global; renter restrictions must be set by the
 * profile-owner instance inside the throwaway user, because DO restrictions outside the global lists only
 * apply to user 0.
 */
object PolicyPlan {
    /** Shared by the DO (user 0) and every renter PO, which makes renter users affiliated. */
    const val AFFILIATION_ID = "network.spare.agent/affiliation/v1"

    /** Breaks host adb when set on user 0, and blocks `adb install --user N` when set on a renter user. */
    const val NEVER_SET = "no_debugging_features"

    /** Strict DNS-over-TLS resolver for every user (the LAN resolver is blackholed for renters). */
    const val PRIVATE_DNS_HOST = "one.one.one.one"

    /**
     * The `Settings.Global` keys `DevicePolicyManager.setGlobalPrivateDnsModeSpecifiedHost` writes, which a device
     * owner may also set with `setGlobalSetting`, and the mode value of a specified host.
     */
    const val SETTING_PRIVATE_DNS_MODE = "private_dns_mode"
    const val SETTING_PRIVATE_DNS_SPECIFIER = "private_dns_specifier"
    const val PRIVATE_DNS_MODE_HOSTNAME = "hostname"

    /** `DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME`: what `getGlobalPrivateDnsMode` reports for it. */
    const val PRIVATE_DNS_MODE_PROVIDER_HOSTNAME = 3

    /**
     * True if the values read back after the write (`getGlobalPrivateDnsMode`, `getGlobalPrivateDnsHost`) show
     * strict private DNS on [host]. Anything else (off, opportunistic, another or no host) is not applied.
     */
    fun privateDnsApplied(mode: Int, appliedHost: String?, host: String): Boolean =
        mode == PRIVATE_DNS_MODE_PROVIDER_HOSTNAME && appliedHost == host

    /** `Settings.Global.STAY_ON_WHILE_PLUGGED_IN`: AC | USB | wireless. */
    const val STAY_ON_ALL_PLUGS = "7"

    /** OS updates install only between 03:00 and 05:00 local time (minutes after midnight). */
    const val UPDATE_WINDOW_START_MIN = 180
    const val UPDATE_WINDOW_END_MIN = 300

    /** Screen-off timeout inside a renter user (30 minutes). */
    const val RENTER_SCREEN_OFF_TIMEOUT_MS = "1800000"

    // Step names reported by policy_apply (and by the renter bridge).
    const val STEP_AFFILIATION = "affiliation"
    const val STEP_ADB_ENABLED = "setting:adb_enabled"
    const val STEP_STAY_ON = "setting:stay_on_while_plugged_in"
    const val STEP_PRIVATE_DNS = "private_dns"
    const val STEP_UPDATE_WINDOW = "system_update_window"
    const val STEP_CLEAR_DEBUGGING = "clear:$NEVER_SET"
    const val STEP_KEYGUARD_DISABLED = "keyguard_disabled"
    const val STEP_ALWAYS_ON_VPN = "vpn:always_on"
    const val STEP_SCREEN_OFF_TIMEOUT = "setting:screen_off_timeout"

    /** Renter steps without which a session must not start (the LAN filter protects the miner's network). */
    val RENTER_CRITICAL_STEPS = setOf(STEP_AFFILIATION, STEP_ALWAYS_ON_VPN)

    /** Global restrictions set by the device owner in user 0. */
    val DEVICE_OWNER_RESTRICTIONS = listOf(
        Restriction("no_factory_reset", 31),
        Restriction("no_safe_boot", 31),
        Restriction("no_add_user", 31),
        Restriction("no_user_switch", 31),
        Restriction("no_usb_file_transfer", 31),
        Restriction("no_physical_media", 31),
        Restriction("no_sms", 31),
        Restriction("no_config_mobile_networks", 31),
        Restriction("no_config_tethering", 31),
        Restriction("no_network_reset", 31),
        Restriction("no_airplane_mode", 31),
        Restriction("no_bluetooth", 31),
        Restriction("no_config_date_time", 31),
        Restriction("no_camera", 31),
        Restriction("no_unmute_microphone", 31),
        Restriction("no_system_error_dialogs", 31),
        Restriction("disallow_config_private_dns", 31),
        Restriction("no_change_wifi_state", 33),
        Restriction("no_add_wifi_config", 33),
        Restriction("no_wifi_direct", 33),
        Restriction("no_wifi_tethering", 33),
        Restriction("no_cellular_2g", 34),
        Restriction("no_ultra_wideband_radio", 34),
        Restriction("no_near_field_communication_radio", 35),
        Restriction("no_assist_content", 35),
    )

    /** Local restrictions set by the profile owner inside each renter user. */
    val RENTER_RESTRICTIONS = listOf(
        Restriction("no_outgoing_calls", 31),
        Restriction("no_config_vpn", 31),
        Restriction("no_config_wifi", 31),
        Restriction("no_config_location", 31),
        Restriction("no_share_location", 31),
        Restriction("no_remove_user", 31),
    )

    /** Device-owner restrictions supported at [sdkInt]. */
    fun deviceOwnerRestrictions(sdkInt: Int): List<String> = supported(DEVICE_OWNER_RESTRICTIONS, sdkInt)

    /** Renter restrictions supported at [sdkInt]. */
    fun renterRestrictions(sdkInt: Int): List<String> = supported(RENTER_RESTRICTIONS, sdkInt)

    /** Step name for setting a restriction. */
    fun restrictionStep(key: String): String = "restriction:$key"

    private fun supported(list: List<Restriction>, sdkInt: Int): List<String> =
        list.filter { sdkInt >= it.minSdk }.map { it.key }.also { keys -> check(NEVER_SET !in keys) }
}

/** Outcome of applying a policy set: step names that succeeded and that failed. */
data class PolicyReport(val applied: List<String>, val failed: List<String>) {
    /** True when none of [steps] failed or is missing. */
    fun hasAll(steps: Set<String>): Boolean = steps.all { it in applied }

    fun toJson(): JsonObject = JsonValues.obj("applied" to applied, "failed" to failed)

    operator fun plus(other: PolicyReport): PolicyReport =
        PolicyReport(applied + other.applied, failed + other.failed)

    /** The same report with every step name prefixed (e.g. `renter:`). */
    fun prefixed(prefix: String): PolicyReport = PolicyReport(applied.map { prefix + it }, failed.map { prefix + it })
}

/** Collects [PolicyReport] steps; each step runs once and its failure never stops the next one. */
class PolicyRecorder(private val onFailure: (step: String, error: Throwable) -> Unit) {
    private val applied = ArrayList<String>()
    private val failed = ArrayList<String>()

    /** Run [action]; it counts as applied when it returns true without throwing. */
    fun step(name: String, action: () -> Boolean) {
        val ok = try {
            action()
        } catch (e: Exception) {
            onFailure(name, e)
            false
        }
        if (ok) applied.add(name) else failed.add(name)
    }

    fun report(): PolicyReport = PolicyReport(applied.toList(), failed.toList())
}
