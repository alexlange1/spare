package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.app.admin.SystemUpdatePolicy
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.PolicyPlan
import network.spare.agent.core.PolicyRecorder
import network.spare.agent.core.PolicyReport
import network.spare.agent.core.PrivateDnsProbe

/**
 * Applies [PolicyPlan] through `DevicePolicyManager`. Every step is idempotent and independent: one failure
 * is reported and never stops the others.
 */
class PolicyEnforcer(private val context: Context) {
    private val dpm = context.getSystemService(DevicePolicyManager::class.java)
    private val admin = SpareAdminReceiver.component(context)
    private val dnsProbe = PrivateDnsProbe()

    /**
     * Device-owner policy in user 0: affiliation, global restrictions, adb kept on, stay awake on power,
     * strict private DNS and the OS update window. Blocks for at most the private DNS check's deadline
     * ([PrivateDnsProbe]): not on the main thread.
     */
    fun applyDeviceOwner(): PolicyReport {
        if (!dpm.isDeviceOwnerApp(context.packageName)) throw AgentException(ErrorCode.UNSUPPORTED, "not_device_owner")
        val recorder = recorder()
        recorder.step(PolicyPlan.STEP_AFFILIATION) { affiliate() }
        for (key in PolicyPlan.deviceOwnerRestrictions(Build.VERSION.SDK_INT)) {
            recorder.step(PolicyPlan.restrictionStep(key)) {
                dpm.addUserRestriction(admin, key)
                true
            }
        }
        recorder.step(PolicyPlan.STEP_CLEAR_DEBUGGING) {
            dpm.clearUserRestriction(admin, PolicyPlan.NEVER_SET)
            true
        }
        recorder.step(PolicyPlan.STEP_ADB_ENABLED) {
            dpm.setGlobalSetting(admin, Settings.Global.ADB_ENABLED, "1")
            true
        }
        recorder.step(PolicyPlan.STEP_STAY_ON) {
            dpm.setGlobalSetting(admin, Settings.Global.STAY_ON_WHILE_PLUGGED_IN, PolicyPlan.STAY_ON_ALL_PLUGS)
            true
        }
        recorder.step(PolicyPlan.STEP_PRIVATE_DNS) { setPrivateDns(PolicyPlan.PRIVATE_DNS_HOST) }
        recorder.step(PolicyPlan.STEP_UPDATE_WINDOW) {
            val window = SystemUpdatePolicy.createWindowedInstallPolicy(
                PolicyPlan.UPDATE_WINDOW_START_MIN, PolicyPlan.UPDATE_WINDOW_END_MIN,
            )
            dpm.setSystemUpdatePolicy(admin, window)
            true
        }
        return recorder.report().also { log("device owner", it) }
    }

    /**
     * Renter policy, applied by the profile-owner instance inside a renter user: affiliation (which unlocks
     * the DO-like PO powers), local restrictions, no keyguard, a long screen timeout and the always-on
     * LAN-blackhole VPN ([FilterVpnService]).
     */
    fun applyRenter(): PolicyReport {
        if (!dpm.isProfileOwnerApp(context.packageName)) throw AgentException(ErrorCode.UNSUPPORTED, "not_profile_owner")
        val recorder = recorder()
        recorder.step(PolicyPlan.STEP_AFFILIATION) { affiliate() }
        for (key in PolicyPlan.renterRestrictions(Build.VERSION.SDK_INT)) {
            recorder.step(PolicyPlan.restrictionStep(key)) {
                dpm.addUserRestriction(admin, key)
                true
            }
        }
        recorder.step(PolicyPlan.STEP_KEYGUARD_DISABLED) { dpm.setKeyguardDisabled(admin, true) }
        recorder.step(PolicyPlan.STEP_SCREEN_OFF_TIMEOUT) {
            dpm.setSystemSetting(admin, Settings.System.SCREEN_OFF_TIMEOUT, PolicyPlan.RENTER_SCREEN_OFF_TIMEOUT_MS)
            true
        }
        recorder.step(PolicyPlan.STEP_ALWAYS_ON_VPN) {
            dpm.setAlwaysOnVpnPackage(admin, context.packageName, false)
            true
        }
        return recorder.report().also { log("renter", it) }
    }

    private fun affiliate(): Boolean {
        dpm.setAffiliationIds(admin, setOf(PolicyPlan.AFFILIATION_ID))
        return true
    }

    /**
     * Strict private DNS on [host], once [host] completes a TLS handshake on port 853 (a strict resolver that does
     * not answer leaves every user without DNS). `setGlobalPrivateDnsModeSpecifiedHost` makes that check through
     * the framework's `PrivateDnsConnectivityChecker`, whose connect has no timeout, so it could hold the exclusive
     * lane or the boot receiver for minutes; [PrivateDnsProbe] bounds it, and the two global settings that method
     * writes are set directly (both are on the device-owner allowlist of `DevicePolicyManagerService`).
     * `setGlobalSetting` drops a key it does not allow without an error, so the step counts as applied only once
     * the values read back show it ([PolicyPlan.privateDnsApplied]).
     */
    private fun setPrivateDns(host: String): Boolean {
        if (!dnsProbe.reachable(host)) {
            Log.w(TAG, "private DNS host $host did not complete a TLS handshake in time")
            return false
        }
        dpm.setGlobalSetting(admin, PolicyPlan.SETTING_PRIVATE_DNS_SPECIFIER, host)
        dpm.setGlobalSetting(admin, PolicyPlan.SETTING_PRIVATE_DNS_MODE, PolicyPlan.PRIVATE_DNS_MODE_HOSTNAME)
        val mode = dpm.getGlobalPrivateDnsMode(admin)
        val applied = dpm.getGlobalPrivateDnsHost(admin)
        if (!PolicyPlan.privateDnsApplied(mode, applied, host)) {
            Log.w(TAG, "private DNS was not applied: the device reports mode $mode, host $applied")
            return false
        }
        return true
    }

    private fun recorder() = PolicyRecorder { step, error -> Log.w(TAG, "policy step $step failed", error) }

    private fun log(scope: String, report: PolicyReport) {
        Log.i(TAG, "$scope policy: ${report.applied.size} applied, failed: ${report.failed}")
    }

    private companion object {
        const val TAG = "SparePolicy"
    }
}
