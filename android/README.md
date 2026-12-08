# Spare agent (`network.spare.agent`)

The on-phone half of Spare. One APK with no third-party dependencies that is the **device owner** in user 0
and the **profile owner** of every renter user. It holds the phone's hardware keys, builds every preimage it
signs, runs one throwaway user per lease and filters the renter's network.

The host talks to it over the protocol `spare-agent/1`, specified in `src/spare/protocol/agent.py`
(normative). Preimages follow `src/spare/protocol/attest.py` and `src/spare/protocol/receipts.py` byte for byte.

## Layout

| Path | What |
|---|---|
| `app/src/main/kotlin/network/spare/agent/core/` | Plain Kotlin, no Android imports, unit-tested on the JVM: JSON parser and canonical writer (byte-identical to `spare.crypto.canonical`), preimage builders, receipt sequencing, served-time clock, session slot, JSON-lines framing, pipelined dispatcher, policy plan, LAN ranges, socket bind retry and accept loop with backoff, private DNS (DNS-over-TLS) reachability probe with connect, read and overall timeouts |
| `.../agent/AgentService.kt` | Foreground service (type `systemExempted`) in user 0: removes leftover users, serves the socket (retrying the bind while its name is taken), re-applies policy |
| `.../agent/AgentServer.kt` | Abstract `LocalServerSocket` `spare-agent`, peer uid must be 2000 (adbd) or 0; the socket of a failed bind and of a refused connection is closed at once, and a failing accept backs off (50 ms doubling to 5 s) |
| `.../agent/AgentOps.kt` | The ten ops; slow ones on an exclusive lane, reads and ticks (asked for by seq, so a lost answer is sent again) on a shared lane, nonce signatures on their own lane with a queue of four (`busy` beyond) |
| `.../agent/IdentityKey.kt` | `K_id`: AndroidKeyStore EC P-256, `setAttestationChallenge(enroll_challenge)`, device properties, StrongBox with TEE fallback |
| `.../agent/SerialAttestor.kt` | `K_ser`: `DevicePolicyManager.generateKeyPair` with `ID_TYPE_BASE_INFO \| ID_TYPE_SERIAL`, then `removeKeyPair` |
| `.../agent/SessionManager.kt` | `createAndManageUser` (`SKIP_SETUP_WIZARD \| MAKE_USER_EPHEMERAL \| LEAVE_ALL_SYSTEM_APPS_ENABLED`), switch, receipts, `removeUser` |
| `.../agent/RenterBridge.kt`, `RenterPolicyService.kt` | DO to in-user PO channel (`bindDeviceAdminServiceAsUser`, needs affiliation) that applies the renter policy before the switch |
| `.../agent/PolicyEnforcer.kt` | Global DO restrictions and settings (strict private DNS once its host completes a TLS handshake on port 853 within the probe's timeouts), per-renter PO restrictions, always-on VPN |
| `.../agent/FilterVpnService.kt` | v1 split-tunnel VPN that blackholes private, link-local, CGNAT and multicast ranges |
| `.../agent/BootReceiver.kt` | Direct-boot receiver: re-asserts policy (`ADB_ENABLED=1`) and starts the service |
| `app/src/debug/AndroidManifest.xml` | `android:testOnly="true"` for debug builds |
| `tools/gen_golden_vectors.py` | Writes `app/src/test/resources/golden_vectors.json` from the Python reference |
| `tools/jvm-check.sh` | Runs the core unit tests and type-checks the app with `kotlinc`, without the Android SDK |
| `ci/build.yml` | GitHub Actions workflow; move to `.github/workflows/agent-android.yml` |

## Build

Requirements: JDK 17+ and an Android SDK with `platforms;android-36` and `build-tools;36.0.0`. Installing the
SDK means accepting Google's SDK license, which is the owner's decision (`sdkmanager --licenses`).
GitHub's `ubuntu-latest` runners ship an SDK with the licenses accepted.

On the owner's Mac (8 Dec 2026): the SDK is at `/opt/homebrew/share/android-commandlinetools`
(`brew install --cask android-commandlinetools`, then `sdkmanager "platform-tools" "platforms;android-36"`; only
the standard `android-sdk-license` is accepted), the JDK at `/opt/homebrew/opt/openjdk`. Set `ANDROID_HOME` and
`JAVA_HOME` to those before the commands below. The debug build and the 91 unit tests pass there.

```bash
cd android
./gradlew :app:testDebugUnitTest      # JVM unit tests (core + golden vectors)
./gradlew :app:lintDebug
./gradlew :app:assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
```

AGP 9.5.3 with built-in Kotlin, Gradle 9.9.3 (wrapper with checksum pinned), compileSdk 36, targetSdk 36,
minSdk 31. Do not apply `org.jetbrains.kotlin.android`. Release builds need a signing config, and the
release signing certificate digest must go into the validators' allowed `attestationApplicationId` list.

Without the SDK, `tools/jvm-check.sh <deps> <out> [android-all.jar]` compiles the core and runs its tests
with `kotlinc` and JUnit 4, and type-checks every source against Robolectric's `android-all` jar. That jar
also contains hidden APIs, so only the Gradle build against `android.jar` proves public-API use.

### Golden vectors

Two vector sets pin the Kotlin output to the Python reference:

- `tests/protocol/golden_vectors.json` (shared, `spare-golden/1`, owned by the protocol tests) is read by
  `SharedGoldenVectorsTest`. Gradle passes its path as `-Dspare.sharedGoldenVectors`.
- `app/src/test/resources/golden_vectors.json` adds 300+ random canonical-JSON cases (control characters,
  astral-plane keys, integer limits), values Python refuses, and RFC 6979 receipt signatures. It is
  regenerated from the repository root after any change to `spare.protocol` or `spare.crypto.canonical`:

  ```bash
  .venv/bin/python android/tools/gen_golden_vectors.py
  ```

  The output is deterministic, and CI fails if the committed file is stale.

## Provisioning a phone

Model gate first: `adb shell pm get-max-users` must be at least 2, `adb shell pm list features` must list
`android.software.device_admin`, `android.software.managed_users` and
`android.software.device_id_attestation`, and `hello` must report `headless_system_user: false`.

1. Factory-reset the phone. Run setup offline and skip the Google account. Enable Developer options and
   USB debugging.
2. Remove extra users and accounts. Samsung Secure Folder and Dual Messenger, Xiaomi Second Space and
   Dual Apps, and Android 15 Private Space all create users: `adb shell pm list users`, then
   `adb shell pm remove-user <id>`.
3. Install the agent and make it the device owner:

   ```bash
   adb install -r -t app/build/outputs/apk/debug/app-debug.apk   # -t: debug builds are testOnly
   adb shell dpm set-device-owner network.spare.agent/.SpareAdminReceiver
   adb shell dpm list-owners
   ```

   `onEnabled` starts `AgentService`, which opens the socket and applies the device-owner policy.
4. Reach the agent from the host:

   ```bash
   adb forward tcp:7310 localabstract:spare-agent
   printf '{"id":1,"op":"hello"}\n' | nc -w 2 127.0.0.1 7310
   ```

   The miner host does the same through `spare.phones.agent_client.AgentClient`, then calls `enroll`.
5. Set the OEM charge limit (Pixel "Limit to 80%", Samsung "Protect battery") once in user 0.

To remove a debug device owner: `adb shell dpm remove-active-admin network.spare.agent/.SpareAdminReceiver`.
A release (non-testOnly) device owner goes only with a factory reset.

## Behaviour notes

- **Pipelining.** Each request gets exactly one response with its id. `enroll`, `serial_attest`,
  `session_start`, `session_end` and `policy_apply` run one at a time in arrival order. `hello`, `identity`,
  `sign_nonce`, `session_tick` and `status` run concurrently, so a nonce never waits behind a user switch.
  A line that is not a JSON object with a usable `id` closes the connection, because there is no id to answer.
  Error responses carry the contract code in `error` and a short non-secret hint in `result.detail`.
- **Strict arguments.** Unknown request fields or arguments are `bad_args`. Hex values must be lower case,
  hotkeys SS58 and lease ids `ls_` plus 24 hex.
- **Sessions.** One session at a time (`session_open`). The renter user is created, started in the
  background and locked down by its PO through the bridge before the switch. The switch then has to complete
  before the START receipt is signed, so provisioning time is never billed. `served_ms` is
  `SystemClock.elapsedRealtime()` time while user 0 is not in the foreground, which means the session user is
  (the DO creates every user and `no_add_user` is set). Receipts have contiguous `seq`, non-decreasing
  `t_ms` and `served_ms`, and `t_ms >= start.t_ms + served_ms`. A wall clock stepped backwards is clamped
  forward.
- **Restarts.** A reboot ends a session: renter users are ephemeral, and `boot_id` changes. If only the agent
  process restarts, it switches back to user 0 and removes leftover users. The host then gets `no_session`
  and bills up to the last receipt.
- **Socket name.** `@spare-agent` is in the abstract namespace that every app shares, so any app, also one in a
  renter user, can take it while the agent is down. The service never stops over a failed bind: it first
  removes leftover users, which stops their apps, then binds, retrying after 0.5 s, doubling to 30 s, for as
  long as it runs (`BindRetry`, `Backoff.SOCKET_BIND`); the device-owner policy is re-applied after that,
  because its private DNS check can block. The host accepts whatever answers only after it signs a fresh
  nonce with `K_id`.
- **ADB safety.** `no_debugging_features` is never set, on user 0 or on renter users. The DO clears it and
  re-asserts `ADB_ENABLED=1` on every boot and every `policy_apply`.
- **`hello` extras.** Besides the contract fields it reports `protocol`. `headless_system_user` and `multi_user`
  are required since contract v1.2: the host's `AgentClient.hello` refuses a hello without them and the host
  refuses to enroll a phone in headless system user mode or without multi-user support. `os_patch_level` is an
  integer `YYYYMM`.

## To verify on hardware (research brief 03 section 10)

- `createAndManageUser`, `startUserInBackground`, `switchUser` and `removeUser` latency, and whether a
  managed-user disclaimer appears on the first switch.
- `bindDeviceAdminServiceAsUser` to `RenterPolicyService` once the renter PO is affiliated (non-exported,
  `BIND_DEVICE_ADMIN`-protected service).
- `no_user_switch` set globally still lets the DO's own `switchUser` work.
- The VPN's private routes beat the Wi-Fi subnet route for renter apps, and DNS works with strict private DNS.
- `generateKeyPair` with `ID_TYPE_SERIAL` right after provisioning on Samsung and Xiaomi.
- The attested app id of `K_id` matches the release signing certificate.
