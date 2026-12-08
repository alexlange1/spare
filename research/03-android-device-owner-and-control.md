# 03 — The on-phone "Spare agent" (device owner) and host control

Research brief, 8 Dec 2026. Scope: real Android phones (Android 12–16, API 31–36) on USB or Wi-Fi, no SIM, controlled by a miner host. Every API claim below was checked against **AOSP `main` source** (android.googlesource.com, fetched 8 Dec 2026) or the official reference pages unless it is marked **[unverified]**. AOSP `main` is ahead of shipped releases, so behaviour that changed recently has to be confirmed on a real Android 12 and a real Android 16 phone before launch.

---

## 0. Decisions in one screen

| Topic | Decision for v1 | Why |
|---|---|---|
| App shape | One APK, `network.spare.agent`, no third-party deps. It is the **device owner (DO)** in user 0 and, through `createAndManageUser`, the **profile owner (PO)** of every renter user. | DO is needed for serial ID attestation, user creation and global restrictions. The PO instance inside the renter user is needed for per-user policy such as the always-on VPN and keyguard. |
| SDK levels | `minSdk 31`, `targetSdk 36`, `compileSdk 36` | API 31 gives `setDevicePropertiesAttestationIncluded`. Every DO API used here exists at API 31, except `addUserRestrictionGlobally` (34), which we do not need. |
| Build | AGP **9.5.3** (latest stable), Gradle wrapper **9.9.3** (min 9.6.0), JDK 17+, built-in Kotlin (KGP 2.2.10 default) | Checked against Google Maven and services.gradle.org on 8 Dec 2026. |
| Renter isolation | A fresh **ephemeral, non-admin secondary user** per session (`SKIP_SETUP_WIZARD or MAKE_USER_EPHEMERAL`). The DO switches to it, then removes it after the session. | Ephemeral users are deleted on switch-away and on reboot, and non-admin users cannot open Developer options. |
| ADB safety | **Never** set `DISALLOW_DEBUGGING_FEATURES` on user 0. On the renter user, leave it **off** by default (see §4). The DO re-asserts `ADB_ENABLED=1` on every boot. | Verified in AOSP: the restriction only turns adb off when it is set on `USER_SYSTEM`. On a secondary user it blocks the *shell* from acting in that user, which would break `adb install --user N`. |
| Network filter | PO-in-renter-user calls `setAlwaysOnVpnPackage(admin, ownPkg, lockdown=false)`. v1 is a **split-tunnel blackhole** VPN: it routes only LAN/private ranges into the TUN and drops those packets. DNS is pinned with DO global private DNS. | No userspace TCP/IP stack is needed in v1, and it protects the miner's home LAN. A v2 full tunnel with lockdown is described in §5. |
| Screen + input | v1: **scrcpy-server v5.0.1** (pinned) launched over adb, used for H.264 video and the control socket. The host decodes the video and serves JPEG frames at 2–5 fps. Fallback is `adb exec-out screencap` (raw) plus `adb shell input`. | scrcpy uses shell privileges, so it needs no MediaProjection consent. 35–70 ms latency per the scrcpy README. |
| Host↔agent API | An **abstract-namespace `LocalServerSocket`** inside the agent, reached with `adb forward tcp:P localabstract:spare_agent`, and a peer-UID check (`uid == 2000 or 0`). | Unlike a 127.0.0.1 HTTP server, renter apps cannot drive it, because loopback is shared across Android users. |

---

## 1. Provisioning the device owner over ADB

### Command
```bash
adb install -r -t spare-agent-debug.apk           # -t only needed if android:testOnly="true"
adb shell dpm set-device-owner network.spare.agent/.SpareAdminReceiver
adb shell dpm list-owners                          # verify
```
Shell help on AOSP main (`DevicePolicyManagerServiceShellCommand.java`) shows `set-device-owner [ --user <USER_ID> | current *EXPERIMENTAL* ] [ --device-owner-only ] <COMPONENT>`. On phones, which are not headless (§3.6), the default user 0 is correct.

### Preconditions (from `DevicePolicyManagerService.checkDeviceOwnerProvisioningPreConditionLocked`, AOSP main)
For an **ADB** caller after setup has completed:
1. No DO is set yet (`STATUS_HAS_DEVICE_OWNER`), and user 0 has no profile owner.
2. **No extra users exist.** `nonTestNonPrecreatedUsersExist()` allows exactly 1 user (2 on headless devices). The error text is "Not allowed to set the device owner because there are already several users on the device." OEM features that create hidden users trigger this: Samsung Secure Folder and Dual Messenger, Xiaomi Second Space and Dual Apps, and Android 15 Private Space once it has been created. Remove them first (`adb shell pm list users`, `pm remove-user <id>`).
3. **No accounts**, unless every account authenticator declares the feature `android.account.DEVICE_OR_PROFILE_OWNER_ALLOWED`. The error is "…there are already some accounts on the device." The practical rule: run the setup wizard offline and skip Google sign-in. If an account was added, remove it in Settings. **Xiaomi quirk [unverified on current HyperOS]:** enabling "Install via USB" requires a Mi account sign-in, so sign out again before running `dpm`.
4. When an account exists, a non-`testOnly` admin is refused even if the accounts are "compatible" (DPMS line ~9754: "Non test-only owner can't be installed with existing accounts").

Outside ADB (QR or NFC provisioning), the DO can only be set before setup completes (`STATUS_USER_SETUP_COMPLETED`). For a miner fleet, ADB on a freshly reset phone is the simplest path.

### Removing the device owner
- `adb shell dpm remove-active-admin network.spare.agent/.SpareAdminReceiver` works **only if the APK declares `android:testOnly="true"`**. The shell help says: "the admin must have declared android:testOnly in the application in its manifest. This will also remove device and profile owners." `forceRemoveActiveAdmin` throws "Attempt to remove non-test admin" otherwise.
- A production (non-testOnly) DO can only be removed by the app itself, through `clearDeviceOwnerApp(pkg)` (deprecated since API 26 but still present), or by a factory reset (`wipeData`).
- **Recommendation:** build *debug* with `testOnly=true` (put it in `src/debug/AndroidManifest.xml`) so dev phones can be cleaned. Build *release* without it, and give the agent a host-only "release device" command that calls `clearDeviceOwnerApp` and then `wipeDevice`.

### Version differences, Android 12 to 16
- The ADB flow is unchanged on 12–16 for non-headless phones (same preconditions).
- Android 14 (API 34) added `addUserRestrictionGlobally`, the `MANAGE_DEVICE_POLICY_*` permissions for non-DO "policy holders", and the DevicePolicyEngine. None of this changes what a DO can do.
- Android 15 added Private Space. For DO devices, `DISALLOW_ADD_PRIVATE_PROFILE` defaults to `true` and the DO cannot clear it (UserManager reference), which suits us.
- `createAndManageUser` throws `SecurityException` on headless devices in `HEADLESS_DEVICE_OWNER_MODE_SINGLE_USER`. That does not apply to phones.
- **[unverified]** Android 16-specific DO changes: none that affect this design were found in the source read. Smoke-test on one Android 16 Pixel.

---

## 2. Hardware key attestation from the agent

### 2.1 DO path, which includes the serial (preferred)
`DevicePolicyManager.generateKeyPair(admin: ComponentName?, algorithm: String, keySpec: KeyGenParameterSpec, idAttestationFlags: Int): AttestedKeyPair?`. It was added in API 28 (from memory; always present at our minSdk 31).

Constants (AOSP `DevicePolicyManager.java`):
| Constant | Value | Who may use it |
|---|---|---|
| `ID_TYPE_BASE_INFO` | `1` | DO, PO, delegated cert installer, credential-management app: brand, device, product, manufacturer, model |
| `ID_TYPE_SERIAL` | `2` | DO, or PO on an org-owned device / affiliated user, or their cert-installer delegate |
| `ID_TYPE_IMEI` | `4` | same as SERIAL (not useful: no SIM, and IMEI is radio-bound) |
| `ID_TYPE_MEID` | `8` | same |
| `ID_TYPE_INDIVIDUAL_ATTESTATION` | `16` | DO, or PO on org-owned. **Only if keygen is in StrongBox**, and only if `isUniqueDeviceAttestationSupported()` |

Rules taken straight from the javadoc and source:
- If any ID flag is set, `keySpec` **must** carry an attestation challenge (`setAttestationChallenge`, ≤ 128 bytes), or `IllegalArgumentException` is thrown. SERIAL, IMEI or MEID imply BASE_INFO.
- **Must run off the main thread.** It "returns `null` when called from the main thread". It can take several seconds, is not thread-safe, and returns `null` if the thread is interrupted.
- Exceptions:
  - `SecurityException`: not DO/PO, or ID attestation requested by a non-DO.
  - `IllegalArgumentException`: empty alias, an algorithm spec that is not RSA/EC, or a missing challenge.
  - **`UnsupportedOperationException("Device does not support Device ID attestation.")`**: KeyChain returned `KEY_ATTESTATION_CANNOT_ATTEST_IDS`. This is the same failure as KeyMint's `ErrorCode::CANNOT_ATTEST_IDS`, which happens when the device lacks ID attestation or the factory ID blob was destroyed.
  - `StrongBoxUnavailableException`: `setIsStrongBoxBacked(true)` on a device without StrongBox.
  - Other KeyChain failures return `null`.
- The key lives in **KeyChain** (user 0). DPMS grants the calling UID access, and the public cert chain comes back in the result. Delete it afterwards with `dpm.removeKeyPair(admin, alias)` so keys do not pile up.
- Pre-checks: `dpm.isDeviceIdAttestationSupported()` (= `pm.hasSystemFeature("android.software.device_id_attestation")`) and `dpm.isUniqueDeviceAttestationSupported()` (= feature `android.hardware.device_unique_attestation`).

`AttestedKeyPair` (`keystore/java/android/security/AttestedKeyPair.java`): `getKeyPair(): KeyPair?` and `getAttestationRecord(): List<Certificate>` (leaf first).

```kotlin
// runs on a background executor only
fun attest(ctx: Context, challenge: ByteArray, strongBox: Boolean): List<ByteArray> {
    val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
    val admin = ComponentName(ctx, SpareAdminReceiver::class.java)
    val alias = "spare-att-" + System.nanoTime()
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challenge)          // <=128 bytes, from validator via host
        .setIsStrongBoxBacked(strongBox)
        .build()
    val flags = DevicePolicyManager.ID_TYPE_BASE_INFO or DevicePolicyManager.ID_TYPE_SERIAL
    try {
        val akp = dpm.generateKeyPair(admin, KeyProperties.KEY_ALGORITHM_EC, spec, flags)
            ?: error("generateKeyPair returned null")
        return akp.attestationRecord.map { it.encoded }   // DER, leaf first -> host -> validator
    } catch (e: StrongBoxUnavailableException) {
        return attest(ctx, challenge, strongBox = false)   // fall back to TEE
    } finally {
        runCatching { dpm.removeKeyPair(admin, alias) }
    }
}
```
`UnsupportedOperationException` must propagate as a structured error code such as `ID_ATTESTATION_UNSUPPORTED`. The validator then decides whether such a model is allowed (base-info-only), or is rejected.

### 2.2 Plain KeyStore path (no DO; no serial)
`KeyPairGenerator.getInstance("EC", "AndroidKeyStore")` with `KeyGenParameterSpec.Builder(...).setAttestationChallenge(c).setDevicePropertiesAttestationIncluded(true)` (API 31). It attests brand, device, manufacturer, model and product (matching `Build.*`). Per the javadoc, `generateKeyPair()` throws **`ProviderException`** "if device properties attestation fails or is not supported". The chain comes from `KeyStore.getCertificateChain(alias)`. The serial is **not** available on this path (`setAttestationIds` is `@SystemApi`/`@hide`). Use this as a **health check** that works even before DO provisioning, but keep it out of the validator's "genuine device" proof.

### 2.3 What the validator parses (for cross-reference with the attestation brief)
- Key attestation extension OID **`1.3.6.1.4.1.11129.2.1.17`**. Provisioning-info extension (RKP chains): **`1.3.6.1.4.1.11129.2.1.30`**.
- AuthorizationList tags: `rootOfTrust` 704, `attestationIdBrand` 710, `Device` 711, `Product` 712, **`Serial` 713**, `Imei` 714, `Meid` 715, `Manufacturer` 716, `Model` 717, `SecondImei` 723 (version ≥ 300).
- `RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED {Verified(0), SelfSigned(1), Unverified(2), Failed(3)}, verifiedBootHash OCTET STRING }`.
- attestationVersion: 100/200/300/400/500 = KeyMint 1–5. The record arrives as `ID_TYPE_SERIAL` → tag 713; only its hash is stored, per Spare design.
- Trust anchors: the Google RSA root (`SERIALNUMBER=f92009e853b6b045`), plus **a new ECDSA P-384 root "Key Attestation CA1" that began signing chains on 1 Feb 2026**. Validators must accept both. Get the JSON at `https://android.googleapis.com/attestation/root` and the revocation list at `https://android.googleapis.com/attestation/status` (keyed by lowercase-hex cert serial). Devices **launching** with Android 16 support **RKP only** (no factory keys). RKP certs are short-lived, so always check their validity periods. Google recommends its Kotlin verifier `github.com/android/keyattestation`.

---

## 3. Renter users

### 3.1 API (AOSP `DevicePolicyManager.java`)
```kotlin
fun createAndManageUser(admin: ComponentName, name: String, profileOwner: ComponentName,
                        adminExtras: PersistableBundle?, flags: Int): UserHandle?
// flags: SKIP_SETUP_WIZARD = 0x0001, MAKE_USER_EPHEMERAL = 0x0002,
//        LEAVE_ALL_SYSTEM_APPS_ENABLED = 0x0010   (MAKE_USER_DEMO = 0x0004 is @hide)
fun switchUser(admin, userHandle: UserHandle?): Boolean          // null = back to primary
fun startUserInBackground(admin, userHandle): Int                // USER_OPERATION_* code
fun stopUser(admin, userHandle): Int
fun removeUser(admin, userHandle): Boolean
fun logoutUser(admin): Int            // called by the affiliated PO *inside* the secondary user
fun getSecondaryUsers(admin): List<UserHandle>
fun isEphemeralUser(admin): Boolean   // PO-side check
fun setAffiliationIds(admin, ids: Set<String>)
```
- Failure mode (targetSdk ≥ 28): it throws `UserManager.UserOperationException` with `userOperationResult` set to `USER_OPERATION_ERROR_MAX_USERS` ("user limit reached"), `USER_OPERATION_ERROR_LOW_STORAGE` or `USER_OPERATION_ERROR_UNKNOWN`. It does not return `null`.
- `profileOwner` must be in the **same package** as `admin`, otherwise `IllegalArgumentException`. DPMS runs `installExistingPackageAsUser`, so our APK appears in the new user with no download. It makes our receiver PO there and delivers `adminExtras` to `onEnabled` on first start. **Put the session id and the affiliation id in `adminExtras`.**
- DPMS creates the user with `createUserEvenWhenDisallowed`, so **the DO may set `DISALLOW_ADD_USER` and still create users**. A user of type `USER_TYPE_FULL_SECONDARY` without `FLAG_ADMIN` is a **non-admin** user.
- Unless `LEAVE_ALL_SYSTEM_APPS_ENABLED` is passed, ManagedProvisioning's "non-required apps" are disabled in the new user. That gives a leaner, faster user, but some renters (app testers) may expect Chrome or Play. **Decision for v1:** pass `LEAVE_ALL_SYSTEM_APPS_ENABLED` so the renter gets a stock-looking phone. Revisit if user creation is slow.
- `removeUser`: DO-set restrictions never block the DO itself. `isAdminAffectedByRestriction` returns false when the restriction source is the DO/PO.
- Ephemeral semantics (flag javadoc): "Ephemeral users will be removed after switching to another user or rebooting the device." A reboot therefore always wipes the renter session. The host must treat a reboot during a session as an ended session.
- On first switch into a DO-created user, DPMS flags `NEW_USER_DISCLAIMER_NEEDED` and dispatches `ACTION_SHOW_NEW_USER_DISCLAIMER`. On phones the SystemUI handler for it may be absent; this is **[unverified]**. Screenshot the first switch on each model and auto-dismiss if a dialog appears.

### 3.2 Affiliation (required)
Affiliation gives the PO in the renter user its DO-like powers: `setKeyguardDisabled`, `setStatusBarDisabled`, `logoutUser`, and lock-task in that user. It also lets the DO reach its in-user instance with `bindDeviceAdminServiceAsUser`. Set the **same** id string in both places: the DO calls `setAffiliationIds(admin, setOf(AFF))` once in user 0, and the PO calls it in `onEnabled` inside the new user (`AFF` comes from `adminExtras` or a build constant).

### 3.3 Session lifecycle (the agent's job, triggered by the host)
1. `h = createAndManageUser(admin, "spare-<sid>", admin, extras, SKIP_SETUP_WIZARD or MAKE_USER_EPHEMERAL or LEAVE_ALL_SYSTEM_APPS_ENABLED)`
2. Optional pre-warm: `startUserInBackground(admin, h)` while the phone is idle. Do **not** `stopUser` a warmed ephemeral user, because stopping removes it.
3. PO `onEnabled` (inside user h) applies per-user restrictions (§4) and the always-on VPN (§5), sets affiliation, and calls `setKeyguardDisabled(admin, true)` plus `setResetPasswordToken(...)`. The token lets the PO clear a PIN the renter sets, through `resetPasswordWithToken`. Otherwise a renter PIN would lock the host out of the screen.
4. `switchUser(admin, h)`, then wait for `ACTION_USER_FOREGROUND` / `USER_UNLOCKED` and report "ready".
5. Session end: `switchUser(admin, null)` (back to user 0; ephemeral h is removed automatically), then `removeUser(admin, h)` as belt and braces. Verify with `pm list users`.

Host-side equivalents for debugging: `adb shell pm list users`, `am switch-user <id>`, `am stop-user <id>`, `pm remove-user <id>`, `pm get-max-users`.

### 3.4 Limits and timing
- Max users = `fw.max_users` system property, or the overlay `config_multiuserMaximumUsers` (`UserManager.getMaxSupportedUsers()`, @hide). `supportsMultipleUsers()` also requires `config_enableMultiUserUI`. **Gate each model with `adb shell pm get-max-users` ≥ 2.** Some budget phones ship with 1, which makes them **unusable** for Spare's isolation model. The running-users cap (`config_multiuserMaxRunningUsers`) shows up as `USER_OPERATION_ERROR_MAX_RUNNING_USERS` from `startUserInBackground`.
- Timing **[unverified, measure per model]**: expect roughly 2–6 s to create and 3–10 s to switch to a fresh user on mid-range hardware. The first start of a user runs package setup. Budget about 15 s of "provisioning" per session and exclude it from billed minutes. Pre-warming the next user during idle time hides most of it.

### 3.5 Why not just "clear app data"?
A user boundary wipes accounts, the clipboard, keystore keys, app installs, downloads and settings, with OS-level guarantees. Per-app cleanup misses state.

### 3.6 Headless system user mode
`UserManager.isHeadlessSystemUserMode()`: "the system user runs system services and some system UI, but it is not associated with any real person". It is used by Automotive and some tablets/foldables, not by phones. If a model reports `true`, the DO needs `<headless-system-user android:headless-device-owner-mode="affiliated"/>` in `device_admin.xml`, plus different user handling. **Reject HSUM devices in v1** (the agent reports the flag at enrollment).

---

## 4. User restrictions: scope when set by the DO, and the ADB question

### 4.1 Scope rule (AOSP `UserRestrictionsUtils.isGlobal`, verified)
A restriction set by the **device owner** is **global** (all users) if it is in `MAIN_USER_ONLY_RESTRICTIONS`, `GLOBAL_RESTRICTIONS` or `DEVICE_OWNER_ONLY_RESTRICTIONS`, or in `PROFILE_GLOBAL_RESTRICTIONS`. Every other restriction is **local to the user whose admin set it**. So per-user restrictions for the renter must be set by **the PO instance inside the renter user**.

| Restriction (string) | Set by | Scope | Notes |
|---|---|---|---|
| `DISALLOW_FACTORY_RESET` `no_factory_reset` | DO | **global** (main-user-only list) | non-admin users cannot reset anyway |
| `DISALLOW_SAFE_BOOT` `no_safe_boot` | DO | **global** | safe mode would disable the agent |
| `DISALLOW_ADD_USER` `no_add_user` | DO | **global** | the DO can still `createAndManageUser` |
| `DISALLOW_USB_FILE_TRANSFER` `no_usb_file_transfer` | DO | **global** | MTP/PTP only; adb push is unaffected **[verify on device]** |
| `DISALLOW_MOUNT_PHYSICAL_MEDIA` `no_physical_media` | DO | **global** | |
| `DISALLOW_SMS` `no_sms`, `DISALLOW_CONFIG_MOBILE_NETWORKS` | DO | **global** | moot without SIM, set anyway |
| `DISALLOW_CONFIG_TETHERING`, `DISALLOW_NETWORK_RESET`, `DISALLOW_AIRPLANE_MODE`, `DISALLOW_BLUETOOTH` | DO | **global** | |
| `DISALLOW_USER_SWITCH` `no_user_switch` | DO | **global** (DO-only) | the DO's own `switchUser` still works |
| `DISALLOW_CONFIG_PRIVATE_DNS` `disallow_config_private_dns`, `DISALLOW_CHANGE_WIFI_STATE`, `DISALLOW_ADD_WIFI_CONFIG`, `DISALLOW_WIFI_DIRECT`, `DISALLOW_WIFI_TETHERING`, `DISALLOW_CELLULAR_2G`, `DISALLOW_ULTRA_WIDEBAND_RADIO`, `DISALLOW_NEAR_FIELD_COMMUNICATION_RADIO` | DO | **global** (DO-only) | keeps the renter from breaking Wi-Fi |
| `DISALLOW_CONFIG_DATE_TIME`, `DISALLOW_CAMERA`, `DISALLOW_UNMUTE_MICROPHONE`, `DISALLOW_SYSTEM_ERROR_DIALOGS`, `DISALLOW_ASSIST_CONTENT` | DO | **global** | camera and mic: miner privacy (the phone sits in his room) |
| `DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY` | anyone | **global** (profile-global) | only if renters must not sideload |
| `DISALLOW_OUTGOING_CALLS` `no_outgoing_calls` | PO in renter user | local | emergency calls are always allowed (see §9) |
| `DISALLOW_CONFIG_VPN` `no_config_vpn` | PO in renter user | local | from API 31 it also clears a user-configured VPN |
| `DISALLOW_CONFIG_WIFI`, `DISALLOW_CONFIG_LOCATION`, `DISALLOW_SHARE_LOCATION` | PO in renter user | local | **location would reveal the miner's home**; see §9 |
| `DISALLOW_REMOVE_USER` | PO in renter user | local | stops the renter deleting the session user |
| `DISALLOW_INSTALL_UNKNOWN_SOURCES` | PO in renter user | local | per product policy |
| `DISALLOW_DEBUGGING_FEATURES` `no_debugging_features` | see 4.2 | local unless set on user 0 | |

### 4.2 Does `DISALLOW_DEBUGGING_FEATURES` break host ADB? (critical, verified in source)
- `UserRestrictionsUtils.applyUserRestriction`, case `DISALLOW_DEBUGGING_FEATURES`: "Only disable adb if changing for system user, since it is global". It writes `Settings.Global.ADB_ENABLED = "0"` and `ADB_WIFI_ENABLED = "0"` **only when `userId == UserHandle.USER_SYSTEM`**. Setting it on user 0 also makes `isSettingRestrictedForUser` refuse `ADB_ENABLED=1`. **So the DO must never set it on user 0, or the host loses the phone.**
- Set on a **secondary user**, the javadoc says it "blocks debugging for that user only, including starting activities, making service calls, accessing content providers, sending broadcasts, installing/uninstalling packages, clearing user data". adbd stays up, and `input`/`screencap`/scrcpy keep working, because input injection and SurfaceFlinger capture are display-level. But `adb install --user N`, `am start --user N`, `content … --user N` and `pm clear --user N` **fail**.
- Developer options are already unreachable for the renter. SettingsLib `DevelopmentSettingsEnabler.isDevelopmentSettingsEnabled()` returns `isAdmin && !hasRestriction && settingEnabled`, and the renter user is **non-admin**. The renter therefore cannot enable USB or wireless debugging, or open Developer options, even with the restriction unset.
- **Decision:** leave `DISALLOW_DEBUGGING_FEATURES` off on the renter user, so the host can install the renter's APKs with `adb install --user N`. Defence comes from (a) non-admin status, (b) `DISALLOW_USER_SWITCH` so the renter cannot switch to user 0, and (c) DO global restrictions. If a later threat model wants it on, route installs through the PO's own `PackageInstaller` session inside user N instead of adb.
- Self-heal: `ADB_ENABLED`, `ADB_WIFI_ENABLED` and `STAY_ON_WHILE_PLUGGED_IN` are in DPMS `GLOBAL_SETTINGS_ALLOWLIST`. On every boot the DO calls `dpm.setGlobalSetting(admin, Settings.Global.ADB_ENABLED, "1")`.

---

## 5. Network filter (always-on VPN)

### API
- `setAlwaysOnVpnPackage(admin, vpnPackage: String?, lockdownEnabled: Boolean)` and `setAlwaysOnVpnPackage(admin, vpnPackage, lockdownEnabled, lockdownAllowlist: Set<String>?)`. Both throw `PackageManager.NameNotFoundException`, `UnsupportedOperationException` (package not always-on capable), and `SecurityException`.
- Both apply **"for the current user"**, i.e. the caller's user. The VPN app must declare a `VpnService` guarded by `BIND_VPN_SERVICE`, target ≥ 24, and not opt out through the meta-data `android.net.VpnService.SUPPORTS_ALWAYS_ON` (`VpnService.SERVICE_META_DATA_SUPPORTS_ALWAYS_ON`). Consent is granted automatically and persists across reboot. From API 31, passing `null` only clears an admin-created config.
- Lockdown semantics: "System apps can always bypass VPN". When lockdown is on with an empty or null allowlist, only system apps bypass it. The allowlist is not updated on installs.
- **Per-user:** the PO **inside the renter user** calls it with its own package. User 0 (agent, host adb traffic) is untouched, and adbd's sockets are not subject to user-10 VPN UID ranges.

### v1 design: "LAN blackhole" split tunnel (~150 lines of Kotlin)
```kotlin
class FilterVpnService : VpnService() {
  private var tun: ParcelFileDescriptor? = null
  override fun onStartCommand(i: Intent?, f: Int, id: Int): Int {
    val b = Builder().setSession("Spare filter").setMtu(1500)
      .addAddress("10.111.0.1", 32).addAddress("fd00:5a7e::1", 128)
    listOf("10.0.0.0" to 8, "172.16.0.0" to 12, "192.168.0.0" to 16, "169.254.0.0" to 16,
           "100.64.0.0" to 10, "224.0.0.0" to 4).forEach { (a, p) -> b.addRoute(a, p) }
    b.addRoute("fc00::", 7)            // ULA; test fe80::/10 + ff00::/8 per device (may throw)
    tun = b.establish()                // null if not prepared; always-on via DO => prepared
    thread(name = "tun-drain") { drain(tun!!) }   // read + discard = blackhole
    return START_STICKY
  }
  private fun drain(pfd: ParcelFileDescriptor) {
    val inp = FileInputStream(pfd.fileDescriptor); val buf = ByteArray(32767)
    while (true) { if (inp.read(buf) < 0) break /* optionally count drops for telemetry */ }
  }
}
```
- Everything else uses the normal Wi-Fi route, so there is no userspace TCP stack and no throughput cost. Packets to the miner's router, NAS, printers and so on are dropped.
- DNS: the router's resolver is on the LAN, which is now blackholed. Fix it device-wide from the DO with `setGlobalPrivateDnsModeSpecifiedHost(admin, "one.one.one.one")` (strict DoT, from memory API 29) plus `DISALLOW_CONFIG_PRIVATE_DNS`. Alternatively use `addDnsServer("1.1.1.1")` on the VPN; whether a non-default-route VPN's DNS servers are used is **[unverified]**, so test it.
- Lockdown **off** in v1: with only private routes, lockdown semantics for unrouted traffic are a risk. The agent watches the VPN (`ConnectivityManager` per-user network callback, through the in-user PO) and **suspends the session** if the TUN is down.
- **[must test on device]** that VPN routes beat the Wi-Fi interface's directly-connected subnet route for user-N UIDs. Android's policy routing should prefer the VPN table, but this must be measured: from the renter user, `curl http://192.168.x.1` has to fail while `https://example.com` works.

### v2: full tunnel with policy and egress accounting
`addRoute("0.0.0.0",0)`, `addRoute("::",0)`, lockdown **on**, and a userspace stack (for example hev-socks5-tunnel, C, MIT) feeding a Kotlin SOCKS/forwarder. That enables port-25 blocking, per-session byte metering, domain policy and an optional egress via the miner's own IP. It costs a native library and roughly 5–15% throughput.

---

## 6. Remote control by the host

### 6.1 Raw ADB primitives (AOSP main)
- `adb shell input [<source>] [-d DISPLAY_ID] <command>`. Commands: `text <string>`, `keyevent [--longpress|--duration ms] <code…>`, `tap x y`, `swipe x1 y1 x2 y2 [ms]`, `draganddrop`, `motionevent DOWN|UP|MOVE|CANCEL x y`, `scroll`, `keycombination [-t ms] k1 k2`. There is **no `--user`**: injection goes to the display, and the foreground (renter) user owns display 0. `input text` is ASCII-only in practice (spaces as `%s`). For Unicode, use scrcpy text injection or set the clipboard through the in-user PO.
- `adb exec-out screencap [-p] [-d display-id]`. Raw output is a **16-byte header** (`u32 w, h, format, dataspace`, native little-endian) followed by `w*h*4` bytes (RGBA_8888). That is ~10.4 MB per frame at 1080×2400. PNG (`-p`) is compressed on-device and slow. AOSP main also has an undocumented `-j/--jpeg` flag; **do not rely on it** before checking it on shipped Android 16.
- `FLAG_SECURE` windows (banking, DRM) render **black** in screencap and scrcpy. Document this for renters.
- Rough throughput **[estimate, measure]**: raw screencap over USB 2.0 is ~0.25–0.5 s per frame (2–4 fps) plus host-side JPEG encode. PNG is ~0.5–1.5 s on-device. Each `adb shell input` call is ~30–100 ms.

### 6.2 scrcpy-server (recommended v1 transport; pin v5.0.1, released 8 Oct 2026)
Download the release asset `scrcpy-server-v5.0.1` (GitHub releases; its `versionName "5.0.1"`, compileSdk 36, minSdk 21). Server and client must match **exactly**, with no compatibility guarantees. The first CLI arg is the version string.
```bash
adb push scrcpy-server-v5.0.1 /data/local/tmp/scrcpy-server.jar
SCID=1a2b3c4d                       # 31-bit random, HEX (parsed with radix 16)
adb forward tcp:27183 localabstract:scrcpy_$SCID      # socket name = "scrcpy_%08x"
adb shell CLASSPATH=/data/local/tmp/scrcpy-server.jar app_process / \
  com.genymobile.scrcpy.Server 5.0.1 scid=$SCID tunnel_forward=true \
  video=true audio=false control=true video_codec=h264 max_size=1280 max_fps=15 \
  video_bit_rate=4000000 stay_awake=true cleanup=true
```
- Server option keys (from `Options.java`): `scid, log_level, video, audio, video_codec, max_size, video_bit_rate, max_fps, tunnel_forward, control, display_id, show_touches, stay_awake, screen_off_timeout, power_off_on_close, clipboard_autosync, cleanup, power_on, new_display, send_device_meta, send_frame_meta, send_dummy_byte, send_stream_meta, raw_stream, list_*`, and others.
- Handshake (forward tunnel): the host connects **video, then control** (audio disabled). The first socket receives **1 dummy byte**, then **64-byte device name** (UTF-8, NUL-padded). The video socket then sends a `u32` codec id (`h264` = `0x68323634`). After that come 12-byte **session packets** (byte0 MSB = 1, bytes 4–7 width, 8–11 height; re-sent on rotation) and **media packets**: a 12-byte header (byte0 bit7 = 0, bit6 = config, bit5 = key frame, remaining 61 bits = PTS; bytes 8–11 = `u32` size) followed by the Annex-B payload. Note: `doc/develop.md` on master still shows `4.0` in its examples, and the session-packet scheme is newer than older third-party clients.
- Control messages (big-endian, from `app/src/control_msg.c` and `ControlMessage.java`):
  - `0` INJECT_KEYCODE, 14 B: `type, action u8, keycode u32, repeat u32, metastate u32`.
  - `1` INJECT_TEXT: `type, len u32, utf8[≤300]`.
  - `2` INJECT_TOUCH_EVENT, 32 B: `type, action u8, pointerId u64, x i32, y i32, screenW u16, screenH u16, pressure u16 (fixed-point 0..1), actionButton u32, buttons u32`. Use pointer id `-2` (generic finger). The screen size must equal the current video size, or the server ignores the event.
  - `3` INJECT_SCROLL_EVENT, 21 B. `4` BACK_OR_SCREEN_ON. Also 5–7 panels, set/get clipboard, `START_APP`, `RESET_VIDEO`, and others.
- Host pipeline: PyAV/ffmpeg decodes H.264 and keeps the **latest frame** per phone. The gateway asks for a JPEG at 2–5 fps (agents), or relays H.264/WebRTC (v2 humans). README latency is "35~70ms".
- Security: in forward mode the device listens on an abstract socket. A renter app could race to connect, but the 31-bit random scid and an immediate host connect mitigate this. Restart the server per session with a new scid.

### 6.3 Appium UiAutomator2 (optional, for UI-tree access)
Versions: driver v10.7.0 (7 Dec 2026), server v10.6.6, Appium 4.0.2; driver 9+ needs Appium 4. Useful capabilities: `appium:userProfile` (run in the renter user id), `appium:systemPort` (default 8200), `appium:mjpegServerPort`. MJPEG settings: `mjpegServerFramerate` (default 10), `mjpegScalingFactor` (50), `mjpegServerScreenshotQuality` (50). It is heavy (Node host and an instrumentation APK per user), and its device HTTP port is on shared loopback. **v1 alternative:** `adb exec-out uiautomator dump /dev/tty` gives an XML accessibility tree for LLM agents (≈1–3 s **[estimate]**). Offer Appium as a renter-facing "bring your own Appium" mode in v2.

### 6.4 Recommendation
- **v1:** scrcpy-server for video and control (one long-lived process per phone; restarted per session), with the host serving JPEG snapshots at 2–5 fps plus tap, swipe, text and key over the control socket. Fallback when scrcpy fails is raw `screencap` with `input`. Accessibility tree comes from `uiautomator dump`.
- **v2:** pass the H.264 through to WebRTC for live human testers, plus scrcpy audio (`audio=true`, opus) and an Appium passthrough.

---

## 7. Host ↔ agent channel

**Pitfall:** the network namespace and loopback are **shared across Android users**. An HTTP server on `127.0.0.1:port` in the DO (user 0) is reachable by every renter app. Never expose control on TCP loopback.

**v1 design:** a `LocalServerSocket("spare_agent")` (abstract namespace) in the DO's foreground service, with a **peer-credential check**:
```kotlin
val server = LocalServerSocket("spare_agent")
while (true) {
  val s = server.accept()
  val uid = s.peerCredentials.uid
  if (uid != Process.SHELL_UID && uid != Process.ROOT_UID) { s.close(); continue } // 2000 / 0, public consts
  handle(s)   // newline-delimited JSON: {"id":1,"op":"attest","challenge":"..."}
}
```
Host side: `adb forward tcp:7310 localabstract:spare_agent`, then connect to `127.0.0.1:7310` on the **host**. Only adb-originated connections arrive with uid 2000, so renter apps (uid = userId·100000 + appId, appId ≥ 10000) are rejected.
- Operations: `status`, `attest(challenge)`, `session.create/switch/end`, `policy.apply`, `vpn.status`, `install(apk path in /data/local/tmp)`, `battery`, `reboot`.
- Defence in depth: the host also sends a per-device secret, written at enrollment with `adb shell content call`, or pushed and read once and then deleted.
- Fallbacks if the service is dead: `adb shell am broadcast -n network.spare.agent/.CmdReceiver -a network.spare.agent.CMD --es op status`. In the receiver, check `getSentFromUid()` (API 34+) or require a signature permission. Or use `adb shell content call --uri content://network.spare.agent.ctl --method status` and check `Binder.getCallingUid() == 2000` in `call()`. Both are fine for low-rate ops; the socket is for everything else.

---

## 8. Minimal Kotlin project (Dec 2026)

Versions verified 8 Dec 2026: AGP **9.5.3** (Google Maven; supports API ≤ 37; needs Gradle ≥ 9.6.0, Build-Tools 36.0.0, JDK 17). Gradle current is **9.9.3**. AGP 9 has **built-in Kotlin** on by default: **do not apply `org.jetbrains.kotlin.android`**, and the runtime KGP is 2.2.10 (latest standalone Kotlin is 2.5.0, released 2 Dec 2026). SDK: `platforms;android-36` (rev 2), `build-tools;36.0.0`. API 37.x platforms exist, but targeting 36 is enough for phones on Android 12–17.

```
agent-android/
  settings.gradle.kts  build.gradle.kts  gradle.properties  gradlew  gradle/wrapper/*
  app/build.gradle.kts
  app/src/main/AndroidManifest.xml
  app/src/main/res/xml/device_admin.xml
  app/src/debug/AndroidManifest.xml        # adds android:testOnly="true"
  app/src/main/kotlin/network/spare/agent/{SpareAdminReceiver,AgentService,FilterVpnService,BootReceiver}.kt
```
`settings.gradle.kts`
```kotlin
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories { google(); mavenCentral() }
}
rootProject.name = "spare-agent"; include(":app")
```
`build.gradle.kts` (root): `plugins { id("com.android.application") version "9.5.3" apply false }`

`app/build.gradle.kts`
```kotlin
plugins { id("com.android.application") }          // built-in Kotlin: no kotlin-android plugin
android {
  namespace = "network.spare.agent"
  compileSdk = 36                                   // new-DSL form: compileSdk { version = release(36) }
  defaultConfig { applicationId = "network.spare.agent"; minSdk = 31; targetSdk = 36
                  versionCode = 1; versionName = "0.1.0" }
  compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
  buildTypes { release { isMinifyEnabled = false } }
}
```
`gradle.properties`: `org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8`

`AndroidManifest.xml` (main)
```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED"/>
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <application android:label="Spare agent" android:allowBackup="false">
    <receiver android:name=".SpareAdminReceiver" android:exported="true"
              android:permission="android.permission.BIND_DEVICE_ADMIN">
      <meta-data android:name="android.app.device_admin" android:resource="@xml/device_admin"/>
      <intent-filter>
        <action android:name="android.app.action.DEVICE_ADMIN_ENABLED"/>
        <action android:name="android.app.action.PROFILE_PROVISIONING_COMPLETE"/>
      </intent-filter>
    </receiver>
    <receiver android:name=".BootReceiver" android:exported="false" android:directBootAware="true">
      <intent-filter>
        <action android:name="android.intent.action.LOCKED_BOOT_COMPLETED"/>
        <action android:name="android.intent.action.BOOT_COMPLETED"/>
      </intent-filter>
    </receiver>
    <service android:name=".AgentService" android:exported="false"
             android:foregroundServiceType="systemExempted"/>
    <service android:name=".FilterVpnService" android:exported="true"
             android:permission="android.permission.BIND_VPN_SERVICE">
      <intent-filter><action android:name="android.net.VpnService"/></intent-filter>
    </service>
  </application>
</manifest>
```
- `systemExempted` FGS is allowed for DO/PO apps (FGS types doc) and is not on Android 15's banned-from-`BOOT_COMPLETED` list.
- Debug overlay `src/debug/AndroidManifest.xml`: `<application android:testOnly="true" tools:replace="android:testOnly"/>`.

`res/xml/device_admin.xml`
```xml
<device-admin xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-policies><force-lock/><wipe-data/><reset-password/><limit-password/></uses-policies>
</device-admin>
```

**GitHub Actions** (`.github/workflows/agent-android.yml`). Action majors checked 8 Dec 2026: checkout v7.0.1, setup-java v6.3.0, gradle/actions v6.4.1, upload-artifact v7.0.2. `ubuntu-latest` ships an Android SDK with licenses accepted, and AGP downloads missing platform packages.
```yaml
name: agent-android
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    defaults: { run: { working-directory: agent-android } }
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-java@v6
        with: { distribution: temurin, java-version: '21' }
      - uses: gradle/actions/setup-gradle@v6
      - run: ./gradlew :app:assembleDebug --no-daemon --stacktrace
      - uses: actions/upload-artifact@v7
        with: { name: spare-agent-debug, path: agent-android/app/build/outputs/apk/debug/*.apk }
```
Wrapper generation, once: `gradle wrapper --gradle-version 9.9.3` (needs a local Gradle). Alternatively, run the workflow step `gradle/actions/setup-gradle` with `gradle-version: 9.9.3` and `gradle wrapper`, then commit `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.{jar,properties}`.

**Local build on the Mac (user-level Homebrew; no global SDK changes needed beyond brew):**
```bash
brew install openjdk@21                                  # Homebrew stable 21.0.13.1
brew install --cask android-commandlinetools            # cask version 15859902, zip ≈149 MB
export JAVA_HOME="$(brew --prefix openjdk@21)/libexec/openjdk.jdk/Contents/Home"
export ANDROID_HOME="$(brew --prefix)/share/android-commandlinetools"
yes | sdkmanager --licenses
sdkmanager "platforms;android-36" "build-tools;36.0.0" "platform-tools"   # ≈66 + 79 + 16 MB zips
./gradlew :app:assembleDebug
```
`/usr/bin/java` on macOS is only a stub. Download total is about 0.5 GB (JDK, cmdline-tools, SDK packages, Gradle distribution ~140 MB), and disk use is **~2–3 GB** including the Gradle/AGP dependency caches **[estimate]**. `platform-tools` provides `adb` for the miner host as well. `brew install --cask android-platform-tools` installs adb alone.

---

## 9. Fleet practicalities

**Keep awake:** the DO calls `setGlobalSetting(admin, STAY_ON_WHILE_PLUGGED_IN, "7")` (AC|USB|wireless; allowlisted). Per user, `setSystemSetting(admin, SCREEN_OFF_TIMEOUT, …)` (allowlisted), and scrcpy `stay_awake=true`. Doze does not engage while charging. Also run `adb shell dumpsys deviceidle whitelist +network.spare.agent` as belt and braces **[DO standby exemption unverified]**.

**Boot recovery:** a `directBootAware` `BootReceiver` (user 0 has **no lock credential**, so it auto-unlocks) re-applies the global restrictions, `ADB_ENABLED=1` and the stay-on setting. It starts `AgentService` (systemExempted FGS) and reports "rebooted; session lost". Ephemeral users are already gone at that point.

**ADB transport:**
- Prefer **USB through powered hubs** for v1. `adb tcpip 5555` does not survive reboot (`service.adb.tcp.port` is not persistent).
- Android 11+ Wireless debugging (`ADB_WIFI_ENABLED`) can be re-enabled by the DO through `setGlobalSetting` (allowlisted). Pairing keys persist, but the port is random: discover it with `adb mdns services` **[behaviour across reboot/network change unverified]**. Wi-Fi is a v2 option.

**OS updates:** the DO sets `setSystemUpdatePolicy(admin, SystemUpdatePolicy.createWindowedInstallPolicy(180, 300))` (03:00–05:00) and the host never schedules rentals in that window. Keep patching: `osPatchLevel` and `bootPatchLevel` are attested, and validators may require freshness.

**Battery and thermal:**
- Use the OEM charge cap: Pixel "Charging optimization / Limit to 80%", Samsung "Protect battery" (85% or 80% depending on One UI version) **[menu names per OS version unverified]**. Set it once in user 0 at enrollment.
- The agent polls `BatteryManager` and `ACTION_BATTERY_CHANGED` `EXTRA_TEMPERATURE` (tenths of °C), and `PowerManager.getCurrentThermalStatus()` (API 29). It goes **unavailable above THERMAL_STATUS_MODERATE or 42 °C** and drains sessions gracefully.
- Smart-plug power cycling is the fallback for phones without a cap. Inspect for battery swelling monthly.

**Model gate at enrollment (automated):** reject unless all of these pass:
- `pm get-max-users ≥ 2`
- `pm list features` contains `android.software.device_id_attestation`, `android.software.device_admin` and `android.software.managed_users`
- `UserManager.isHeadlessSystemUserMode()` is false
- a test `generateKeyPair` with `ID_TYPE_SERIAL` succeeds and the chain verifies to a Google root with `deviceLocked=true` and `verifiedBootState=Verified`

Record `android.hardware.strongbox_keystore` and `android.hardware.device_unique_attestation` as quality signals.

**Cheap model guidance [verify each with the gate above, not from memory]:**
- Pixel 6a / 7a / 8a / 9a: Titan M2 gives StrongBox, Google ships ID attestation, there are no OEM extra users, and the update window is long. These are the reference devices.
- Samsung A-series: usually multi-user capable on recent One UI, but **Knox/Secure Folder and "Dual Messenger" create users**, so remove them before `dpm`. StrongBox varies by model.
- Xiaomi/Redmi/POCO: Second Space and Dual Apps users, the "Install via USB" account requirement, aggressive battery killers, and "MIUI optimization" toggles that break `input` injection on some builds. **Treat as tier 2.**
- Phones launched with Android 16 use RKP-only attestation keys. That is better for validators, because keys are revocable per device and short-lived.

**Privacy and abuse items for the product decision:**
- **Location** (Wi-Fi scanning would expose the miner's home) → `DISALLOW_SHARE_LOCATION`/`DISALLOW_CONFIG_LOCATION` with location off in the renter user. Country-level targeting comes from the IP.
- **Camera and mic** → disable globally.
- **Bluetooth and NFC scanning** → disable.
- **Emergency calls** cannot be blocked by `DISALLOW_OUTGOING_CALLS`. On SIM-less phones whether 112/911 is reachable depends on the country. Flag it in the miner terms.

---

## 10. Open items to verify on hardware (first week of building)
1. `createAndManageUser`, `switchUser` and `removeUser` latency on Pixel 7a and one Samsung A-series. Also whether a "managed user" disclaimer appears.
2. The LAN-blackhole VPN actually blocks the directly connected subnet for user-N apps, and DNS still works with global private DNS.
3. `adb install --user N` and scrcpy against a non-admin ephemeral user, with `DISALLOW_DEBUGGING_FEATURES` unset and with it set (expected: install fails, input works).
4. Raw screencap fps vs. scrcpy decode fps over a USB 2.0 hub with 8 phones.
5. Whether `generateKeyPair` with `ID_TYPE_SERIAL` works right after `dpm set-device-owner` on Samsung and Xiaomi (some OEMs return `CANNOT_ATTEST_IDS`).
6. API levels quoted "from memory" (`setGlobalPrivateDnsModeSpecifiedHost` 29, `setAffiliationIds` 26, `stopUser`/`startUserInBackground`/`logoutUser` 28). All are ≤ 31, so minSdk 31 is safe regardless.

## Sources (accessed 8 Dec 2026)
- AOSP `main`, android.googlesource.com/platform/frameworks/base:
  - `core/java/android/app/admin/DevicePolicyManager.java`
  - `services/devicepolicy/.../DevicePolicyManagerService.java` and `DevicePolicyManagerServiceShellCommand.java`
  - `services/core/java/com/android/server/pm/UserRestrictionsUtils.java`
  - `core/java/android/os/UserManager.java` and `Process.java`
  - `packages/SettingsLib/.../DevelopmentSettingsEnabler.java`
  - `keystore/java/android/security/keystore/KeyGenParameterSpec.java` and `keystore/java/android/security/AttestedKeyPair.java`
  - `core/java/android/net/VpnService.java`
  - `core/java/android/content/pm/PackageManager.java`
  - `services/core/java/com/android/server/input/InputShellCommand.java`
  - `cmds/screencap/screencap.cpp`
- developer.android.com:
  - DevicePolicyManager and UserManager reference
  - `/privacy-and-security/security-key-attestation` (roots, 1 Feb 2026 ECDSA root, RKP-only for Android 16 launches, CRL)
  - `/develop/background-work/services/fgs/service-types`
  - `/build/releases/gradle-plugin` (AGP 9.5) and `/build/releases/agp-9-0-0-release-notes` (built-in Kotlin)
- source.android.com `/docs/security/features/keystore/attestation` (ID attestation, tags, OIDs, versions)
- github.com/Genymobile/scrcpy master: `doc/develop.md`, `app/src/control_msg.{h,c}`, `server/.../Options.java`, `DesktopConnection.java`, `ControlMessage.java`, `server/build.gradle`. Release v5.0.1 (8 Oct 2026).
- github.com/appium/appium-uiautomator2-driver docs (`capabilities.md`, `guides/mjpeg.md`), v10.7.0.
- Google Maven metadata (AGP), services.gradle.org (Gradle 9.9.3), GitHub releases API (Kotlin 2.5.0, Actions), dl.google.com repository2-3.xml (SDK package sizes), formulae.brew.sh (Homebrew versions).
