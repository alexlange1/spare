# Spare architecture (v1.1)

Spare is a Bittensor subnet. Miners host racks of real Android phones. Renters (AI agents, AI labs, app
testers) rent a phone by the minute through an owner-run gateway (REST + MCP). Validators prove every
phone is genuine, run hidden test jobs, check the gateway's signed usage ledger against on-chain
commitments and buybacks, and set weights.

This document is the contract every module is built against. The research behind it is in `research/`
(briefs 01-06 and the critique `00-critique.md`); v1.1 folds in a three-lens contract review.
The code contracts live in `src/spare/protocol/`, `src/spare/config.py`, `src/spare/chain/adapter.py`,
`src/spare/chain/admin.py`, `src/spare/chain/keys.py` and `src/spare/phones/transport.py`.

## 1. Principles

1. **Real or simulated, same code path.** Every external boundary is an interface with a real and a
   simulated implementation. A simulated phone differs from a real one only in its trust anchor and speaks
   the same agent protocol.
2. **The phone builds what it signs.** Bundles, nonce answers and receipts are built by the phone (agent
   app) from typed arguments. There is no "sign these bytes" operation, so a miner cannot make its phones
   vouch for invented facts.
3. **Nothing is trusted that can be checked.** Phones prove themselves with hardware attestation. The
   gateway's usage claims are signed, Merkle-rooted, hash-chained, committed on chain with a deadline and
   co-signed by the phones. Buybacks are read from chain events.
4. **Deterministic scoring.** The scorer is a pure function of public inputs read at pinned blocks plus the
   validator's own probes, computed with exact arithmetic, so honest validators agree.
5. **Usage reward stays below the verifiable burn.** Even a miner colluding with the owner gets at most
   κ (< 1) times what was provably bought back and burned for its sessions.
6. **Never pay the owner UID.** Unearned usage emission goes to verified standby phones.
7. **Pseudonymous by design.** Miners are hotkeys, renters are API keys or wallets. Only technical data is
   kept. Serial numbers are seen by the gateway and permit-holding validators and stored as hashes; the
   `device_id` hash is for dedupe, not anonymity. Public data carries `device_pub` and weekly renter
   pseudonyms only.

## 2. Components

| Component | Process | Role |
|---|---|---|
| Gateway | `spare-gateway` (FastAPI) | Renter REST API and MCP server, lease broker, billing and payment rails, miner hub (miners dial in), relay fallback for validators, ledger writer, on-chain commitments, buybacks, public stats |
| Miner host | `spare-miner` | Runs next to the phones. Drives phones through `PhoneTransport` (adb + agent app, or simulated). Dials out to the gateway hub and to every validator's probe link. Writes its device-set commitment each attestation period |
| Validator | `spare-validator` | Serves the probe link, verifies bundles, dedupes devices, probes liveness, runs hidden test jobs as an ordinary renter, verifies the ledger chain against commitments, reads buybacks, scores, sets weights. Read-only status API |
| Fake chain | `spare-fakechain` | Dev only: one in-memory fake chain served over HTTP so a multi-process demo shares it |
| Agent app | Android APK `network.spare.agent` | Device owner on the phone. Holds the hardware keys, builds every signed preimage, creates a throwaway user per lease, applies restrictions and the network filter |
| Website | `web/` (Next.js 16) | Landing page, live network dashboard, docs, renter console |

```
 renter (REST / MCP)                 validators (act as renters for hidden jobs; serve /v1/probe)
        │                                   │                          ▲
        ▼                                   ▼                          │ probe link (bundles, nonces)
  ┌──────────────────────────── Gateway ─────────────────────────┐     │
  │ LeaseService ─ Billing/Rails ─ Ledger ─ Hub ─ Relay fallback  │──► chain: commitments, buybacks
  └───────────────────────────────▲───────────────────────────────┘     │
                                  │ hub (one outbound WebSocket)        │
                           ┌──────┴──────┐──────────────────────────────┘
                           │ Miner host  │──► chain: device-set commitments
                           └──────┬──────┘
                    PhoneTransport│ (AgentClient + adb, or AgentClient + SimAgent/SimScreen)
                         phones (K_id, K_ser hardware keys)
```

## 3. Key decisions

| # | Decision |
|---|---|
| D1 | **Yuma consensus with several validators.** The owner runs one validator; anyone with a permit can run another. Commit-reveal on in production (the SDK handles CR v4). Never copy weights. |
| D2 | **Cap without paying the owner.** The scorer returns `(usage_alloc, availability_frac, u_eff)`; v1 maps them to one weight vector `w = usage_alloc/E + (1-u_eff)·availability_frac`. A static emission-vector burn slot is set by the owner outside the scorer. |
| D3 | **Payment rails behind `PaymentRail`.** `fake` (mock/local only), `gamma` (TAO renters mint gamma, which buys and burns alpha atomically; the gateway credits by reading `gamma_spent` at a finalized block), `card` (Stripe Checkout, prepaid). Card revenue is bought back with `StakeBurn` from the published buyback coldkey. Per rail, validators scale usage caps by `s = min(1, verified_burn / (β × claimed revenue))`. |
| D4 | **Ledger.** A dedicated gateway signing key (sr25519) signs `b"spare/header/v1" + header_hash`. Every period has a header (also when empty), headers chain by `prev`. The owner hotkey commits `sp1|<period>|<header_hash>` for the latest closed period. A period is GOOD if a commitment covering it (directly or through a later header's `prev` chain) is in a block whose timestamp is ≤ `period_end + commit_deadline`. Two hashes for one period = fork = gateway fraud. |
| D5 | **Two hardware keys per phone.** `K_id`: persistent AndroidKeyStore EC P-256, device-properties attestation, app id = Spare agent. `K_ser`: fresh each attestation period via `DevicePolicyManager.generateKeyPair` with `ID_TYPE_BASE_INFO|ID_TYPE_SERIAL`; challenge = `serial_challenge(anchor_hash, miner_hotkey, SPKI(K_id), flags)`; deleted after use. `device_id` (private) and `device_pub` (public) as in `protocol/attest.py`. One `K_id` may never map to two `device_id`s (both rejected). |
| D6 | **Attestation freshness.** Anchor block = `attest_period × attest_period_blocks`; bundle valid for the current and previous period. `K_ser` verified as of the anchor block timestamp; `K_id` verified ignoring expiry (identical verdict on every validator). Between bundles validators send nonces that `K_id` signs. |
| D7 | **Usage verification.** The phone creates START, TICK (every `receipt_interval`) and END receipts itself, with `served_ms` from its monotonic clock, and refuses a second open session. Leaves carry `receipts_root`. Billable time = min(gateway-metered, highest valid receipt's `served_ms`). Validators verify receipts on sampled leaves (all in dev), their own hidden-job leases field by field (`LeaseClosed`), and recompute allocation on samples. Mismatch = gateway fraud (usage zero for the window). |
| D8 | **Topology.** Miner hosts dial out: to the gateway hub (leases, actions, frames) and to each validator's probe link `WS /v1/probe` (bundles, nonces). The gateway relays renter traffic and never decodes video. The gateway relay for bundles and nonces is a fallback. If neither path answers, a probe is UNKNOWN (excluded), so a gateway outage costs miners nothing on availability. |
| D9 | **Renter surface.** Lease handles on every device tool, mobile-mcp style tool names, JPEG ≤ 1024 px with a coordinate note, money as integer micro-USD, reservations, lease extension. MCP (`mcp>=2.3,<3`, `MCPServer`, stateless streamable HTTP at `/mcp`) and REST are thin wrappers over one `LeaseService`. |
| D10 | **One Python package** `src/spare` with subpackages. `android/` is a Gradle project. `web/` is Next 16. Interfaces with real and fake implementations: `ChainAdapter`/`ChainAdmin`, `PhoneTransport`, `PaymentRail`, trust anchors. |

## 4. Identifiers, money, time

- Hotkeys and coldkeys: SS58. `device_pub`, hashes, nonces: 64 lower-case hex, no `0x`.
- `lease_id`: `ls_` + 24 hex. Accounts `acct_` + 16 hex, API keys `spk_` + 40 hex (stored hashed).
- Money: integer micro-USD (`uusd`). 3 cents a minute = `30_000` uusd per minute. TAO amounts in rao.
- Signed integers stay within ±(2^53 − 1).
- Clocks: lease, ledger and period times use the **gateway clock**. Receipt `t_ms` is the phone's wall
  clock, checked with `clock_skew_tolerance_ms`. Chain deadlines use **block timestamps**, never a
  validator's clock. The host estimates the gateway offset from Ping/Pong (median of 5, RTT/2).
- Ledger period of a lease leaf: `end_ms // period_ms`. Attestation period: `block // attest_period_blocks`.
- Demand class (v1): the attested model slug (country is an unverified claim).

## 5. Signed objects

All signed or hashed JSON uses canonical JSON (`spare.crypto.canonical`: sorted keys, compact, UTF-8, no
floats). Hashes are SHA-256. Merkle trees follow RFC 6962 (leaf `SHA256(0x00‖d)`, node
`SHA256(0x01‖l‖r)`, empty `SHA256("")`).

| Object | Signer | Preimage (built by) |
|---|---|---|
| Bundle signature | `K_id` | `"spare/bundle/v1" ‖ anchor_hash ‖ miner_hotkey ‖ SPKI(K_ser)` (phone) |
| `K_ser` challenge | in chain | `SHA256("spare/serial/v1" ‖ flags ‖ anchor_hash ‖ miner_hotkey ‖ SPKI(K_id))` (phone) |
| `K_id` challenge | in chain | `SHA256("spare/enroll/v1" ‖ miner_hotkey)` (phone) |
| Nonce answer | `K_id` | `"spare/nonce/v1" ‖ nonce ‖ validator_hotkey ‖ device_pub` (phone) |
| Receipt | `K_id` | `"spare/receipt/v1" ‖ canonical(body)` (phone) |
| Leaf | (in root) | `canonical(leaf)`, ordered by `leaf_sort_key` |
| Header | gateway key | `"spare/header/v1" ‖ SHA256(canonical(header))` |
| Ledger commitment | owner hotkey | `sp1|<period>|<header_hash>` |
| Device-set commitment | miner hotkey | `sd1|<attest_period>|<count>|<root of sorted device_pubs>` |
| Trust message | owner coldkey | `spare-trust:gateway_key:<ss58>:buyback:<ss58>:<rev>` |

## 6. Attestation policy (gateway and validators)

Rules, each `enforce | shadow | off` (shadow first for new rules):

1. Chains: length 2-8, leaf first, all signatures valid, root pinned by SPKI SHA-256 to a Google root
   (`feb2ea75…` RSA, `3ee44512…` EC P-384) or, only when `allow_sim_root()` holds, to the Spare sim root.
2. `K_ser`: expiry enforced for RKP chains as of the anchor block timestamp, ignored for factory chains,
   never for the leaf. `K_id`: expiry ignored.
3. No certificate serial on Google's status list (SUSPENDED counts as REVOKED); a list older than
   `status_list_max_age` blocks new admissions.
4. Attestation extension only on the leaf; tolerant DER reader; unknown tags kept and flagged.
5. Security level TEE or StrongBox, equal for attestation and KeyMint.
6. `deviceLocked` and `verifiedBootState == Verified`.
7. Challenges exact. `K_id`: EC P-256, SIGN, origin GENERATED, app id = `network.spare.agent` with an
   allowed signing digest. `K_ser`: serial, model, manufacturer present; IMEI/MEID absent.
8. `osPatchLevel` within `max_patch_age_months` (24).
9. `K_ser` brand/model/manufacturer equal `K_id` device properties; the announced `DeviceSpec` must match.
10. Bundle signature by `K_id`; anchor checks (D6).

Dedupe: exactly one `device_pub` per `device_id` counts per period. Keeper = longest unbroken run of the
miner's `sd1` device-set commitments containing it (with verified bundles) ending now, then earliest
first-commit block, then lowest UID. A `K_id` seen with two `device_id`s is rejected (`KID_CONFLICT`).

## 7. Gateway

REST (`Authorization: Bearer spk_…`; errors are `ErrorBody` with `ERROR_STATUS`):

| Method and path | Body / result |
|---|---|
| `POST /v1/accounts` | → `AccountCreated` |
| `GET /v1/balance` | → `Balance` |
| `POST /v1/topups` | `TopupCreate` → `Topup` (`fake` credits instantly on dev networks) |
| `GET /v1/devices` | `?model&country&android_min` → `list[Offer]` |
| `POST /v1/leases` | `LeaseCreate` → `Lease` |
| `GET /v1/leases/{id}` | → `Lease`, or `LeaseClosed` once ended |
| `POST /v1/leases/{id}/extend` | `LeaseExtend` → `Lease` |
| `POST /v1/leases/{id}/actions` | `Action` → `ActionResult` |
| `GET /v1/leases/{id}/screenshot` | → `image/jpeg` |
| `POST /v1/leases/{id}/view-ticket` | → `ViewTicket` |
| `WS /v1/leases/{id}/stream` | first message `{"ticket"}`, then binary JPEG frames |
| `DELETE /v1/leases/{id}` | → `LeaseClosed` |
| `GET /v1/network/stats` | → `NetworkStats` |
| `GET /v1/ledger/head` | → latest closed period number and hash |
| `GET /v1/ledger/periods/{p}` | → `PeriodFile` |
| `GET /v1/ledger/periods/{p}/leaves/{i}/receipts` | → `list[Receipt]` |
| `GET /v1/ledger/periods/{p}/leaves/{i}/candidates` | → sorted `device_pub|idle_since_ms` strings |
| `GET /v1/trust` | → gateway key, buyback coldkey, owner trust message and signature |
| `WS /v1/hub` | miner hosts (btauth on the upgrade) |
| `GET /v1/relay/bundles`, `POST /v1/relay/nonce` | fallback for validators (btauth, permit) |
| `/mcp` | MCP server, same bearer key |
| `GET /healthz`, `/readyz`, `/metrics` | ops |

Allocation rule (published): among rentable devices that match, pick the longest idle; ties by the lowest
`SHA256(lease_id ‖ device_pub)`. Every leaf records the filter and a root over the candidates.

Billing: reserve `max_minutes × price` at lease start (renter balance must cover it; daily spend cap and
concurrency cap per renter). Bill `floor(billed_ms × price / 60_000)` with
`billed_ms = min(metered_ms, highest valid receipt served_ms)`; provisioning is not billed.

Reconnects (hub): see `protocol/hub.py`. Leases survive a host drop for `lease_reconnect_grace`; after
that they end `DEVICE_LOST` and bill up to the last valid receipt.

Periods: period P closes at `(P+1)·period + grace`. Every period gets a header and a commitment (oldest
first, one per block when catching up after a restart). Buybacks run every `buyback_interval_periods`.

## 8. Miner host

- Loads phones (`adb:<serial>`, or `SimPhoneSpec`s on dev networks), enrolls each (`K_id` persists in the
  phone; the SimAgent persists its key under the host's state dir), announces them.
- Dials the gateway hub and every validator probe link with btauth; reconnects with backoff.
- Each attestation period: reads the anchor block hash, asks each phone for `serial_attestation`, pushes the
  bundle on every link, and commits `sd1|…` for its device set.
- Leases: `start_session` → `LeaseReady`; `tick` every `receipt_interval` → `ReceiptPush`; actions with
  per-command deadlines; ends on `LeaseStop`, expiry, reboot (`boot_id` change) or loss.
- Optional public btauth endpoint (`public_listen`) advertised with `serve_endpoint`.

## 9. Device actions

`screenshot{max_size=1024, quality=75}`, `list_elements`, `tap{x,y}|{ref}`, `long_press`, `double_tap`,
`swipe{x1,y1,x2,y2}|{direction}`, `type_text{text,submit}`, `press_button`, `open_url`, `list_apps`,
`launch_app`, `stop_app`, `install_apk{url}` (slow: 300 s deadline). Results are typed (`ActionResult`).
No shell passthrough, SMS, calls, location mocking or screen recording in v1.

## 10. Validator scoring (pure function, exact arithmetic)

Window: the last `window_periods` settled periods. All chain reads are pinned to the window-end block
(the last block whose timestamp ≤ end of the window's last period + settlement). Prices are integers;
allocation uses `fractions.Fraction`; floats only for the final weights and display.

1. **Device eligibility:** verified bundle for the current or previous attestation period, not a
   duplicate, not `KID_CONFLICT`.
2. **Reliability per device** (keyed by `device_id`, so it follows the phone across hotkeys):
   `r = (passed + a) / (total + a + b)`, `a=9, b=1`. Hidden-job failures include `LeaseFailed`,
   `DEVICE_LOST` and `HOST_ERROR` on a hidden-job lease.
3. **Usage score:** leaves from GOOD periods only, for eligible devices with `r ≥ gate (0.9)` and at least
   `min_passes_for_usage` (1) passed hidden job: `S_m = Σ amount × dw(class)`.
4. **Caps:** `C_m = Σ_rail κ_rail × β_rail × s_rail × amount_m,rail` with
   `s_rail = min(1, verified_burn_rail / (β_rail × Σ claimed_rail))`; card burn = Σ `AddStakeBurn` by the
   buyback coldkey × TAO/USD; gamma burn = Δ `gamma_spent` at the service hotkey; fake counts only on dev
   networks. Defaults: card β 0.8 κ 0.95, gamma β 1.0 κ 0.95.
5. **Usage pool:** `U = min(Σ verified burn in TAO, u_max × E)`, `u_max = 0.9`, where `E` is the realized
   miner emission over the window from `EmissionSnapshot`s.
6. **Water-fill** `U` by `S` under caps → `A_m`; `u_eff = ΣA / E`.
7. **Availability:** `V_m = Σ_devices uptime × min(dw, class_weight_max=1.0) × r × f`, where uptime counts
   probes only for devices in that period's `available_root`, UNKNOWN probes excluded, and `f = 0.5` until
   the device's first passed hidden job.
8. **Weights:** `w = A/E + (1 − u_eff) × V/ΣV`. If `ΣV = 0` but some devices are eligible, spread
   `(1 − u_eff)` evenly over eligible devices; if nothing is eligible, set no weights. Usage is never
   normalized up.
9. **Demand weight:** from `DemandStat` (distinct renters): `dw = 1 + (dw_max − 1) × unmet/(served + unmet)`
   per class over the demand window, `dw = 1` if fewer than `demand_min_renters` (3) distinct renters,
   `dw_max = 1.5`.

Properties (Hypothesis): weights sum to 1 or no weights; Σ usage allocation ≤ min(verified burn, u_max·E);
any coalition's usage reward ≤ κ × its verified burn < its burn; dedupe deterministic under permutation;
bad periods zero only themselves; same inputs → identical weights.

## 11. Timing profiles

| Setting | prod | demo (localnet, 0.25 s blocks) | test (fake chain) |
|---|---|---|---|
| ledger period / grace | 3600 s / 120 s | 60 s / 8 s | 2 s / 0.5 s |
| end receipt timeout | 15 s | 5 s | 0.5 s |
| commit deadline | 600 s | 20 s | 1.4 s |
| settlement / window | 2 / 24 periods | 1 / 10 | 1 / 5 |
| attestation period | 7200 blocks | 1200 blocks | 40 blocks |
| receipt interval | 60 s | 5 s | 0.5 s |
| probe interval / timeout | 600 / 10 s | 15 / 5 s | 1 / 0.5 s |
| hidden job per device | 86400 s | 90 s | 20 s |
| weights interval | 360 blocks | 120 blocks | 8 blocks |
| buyback interval | 24 periods | 5 | 2 |
| reconnect grace / skew tol. | 30 s / 5 s | 10 s / 2 s | 1 s / 0.5 s |

`Timing` validates itself (probe timeout ≤ interval, grace ≥ end-receipt timeout, commit deadline > grace,
settlement outlasts grace + deadline, hidden-job interval ≥ 4 × action timeout). Localnet bootstrap sets `weights_set_rate_limit=0`,
raises the commitment space and turns commit-reveal off except in one test.

## 12. Safety rails

- Fake rail, sim trust root, dev key URIs, simulated phones and `status_list="none"` are refused by
  `Settings` unless the network is `mock` or `local`.
- `allow_sim_root()` additionally refuses the sim root on any chain whose genesis is Finney's or testnet's.
- Any coldkey in `SPARE_FORBIDDEN_COLDKEYS` (local `.env`, never committed) is refused for every role.
- Scripts never print mnemonics; logs never contain serials, mnemonics or API keys.

## 13. Repository layout

```
src/spare/
  config.py            settings, profiles, component configs, guards
  protocol/            wire models (devices, attest, leases, receipts, ledger, hub, agent, renter, status)
  crypto/              canonical JSON, Merkle (RFC 6962), sr25519 and P-256 helpers
  attestation/         tolerant DER reader, chain + policy verifier, roots, status list, sim CA + chains
  ledger/              leaf building, period files, receipt verification, pseudonyms
  scoring/             pure scoring functions
  chain/               adapter + admin interfaces, keys, bittensor adapter/admin, fake chain + server
  phones/              transport, agent client, sim agent + sim screen + SimPhone, adb phone
  gateway/             FastAPI app, lease service, billing + rails, hub, relay, ledger writer, MCP
  miner/               host fleet, hub + probe links, device-set commitments, status endpoint
  validator/           probe server, bundle checks, probes, hidden jobs, ledger checks, weights, status
tests/                 unit, property, integration, localnet
android/               device-owner agent app (Kotlin, Gradle)
web/                   website (Next.js)
scripts/               bootstrap, local stack, demo renter
```

## 14. Persistence (SQLite in `Settings.state_dir(component)`, WAL, one writer per process)

Idempotent upserts on natural keys; scores are recomputed from tables, never accumulated in counters.

- **Gateway:** accounts, api_keys (hash), balance_entries (append-only), topups, leases, reservations,
  receipts `(lease_id, seq)`, leaves, period_headers `(period)`, commitments `(period → block, status)`,
  buybacks `(block, idx)`, demand_events. Startup: end leases past the reconnect grace, close every ended
  period in order, commit the uncommitted ones oldest first.
- **Validator:** chain_cursor, commitments `(period → hash, block, ts)`, device_set_commitments, buyback
  events `(block, idx)`, bundle verdicts `(device_pub, attest_period)`, kid_bindings, probes `(nonce)`,
  hidden-job leases `(lease_id → LeaseClosed JSON, seed, outcome)`, period verdicts, weight sets.
- **Miner:** per phone the SimAgent key material (sim only), open leases with last receipt, outbox of
  unacknowledged receipts.

## 15. Observability

`GET /healthz` (alive) and `GET /readyz` (chain connected and caught up, hub connected) on the gateway,
validators and the miner status port. `GET /metrics` in Prometheus text. Logs are JSON lines with
`component, instance, event` and optional `lease_id, period, device_pub, miner_hotkey, reason`. Verdicts use
the shared enums `RejectReason`, `PeriodVerdict`, `ProbeOutcome`.
