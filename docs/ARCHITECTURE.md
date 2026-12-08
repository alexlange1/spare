# Spare architecture (v1)

Spare is a Bittensor subnet. Miners host racks of real Android phones. Renters (AI agents, AI labs, app
testers) rent a phone by the minute through an owner-run gateway (REST + MCP). Validators prove every
phone is genuine, run hidden test jobs, check the gateway's signed usage ledger against on-chain
commitments and buybacks, and set weights.

This document is the contract every module is built against. The research behind each decision is in
`research/` (briefs 01-06 and the critique `00-critique.md`).

## 1. Principles

1. **Real or simulated, same code path.** Every external boundary is an interface with a real and a
   simulated implementation. A simulated phone differs from a real one only in its trust anchor.
2. **Nothing is trusted that can be checked.** Phones prove themselves with hardware attestation and
   hardware-key signatures. The gateway's usage claims are signed, Merkle-rooted, committed on chain
   and co-signed by the phones. Buybacks are read from chain events.
3. **Deterministic scoring.** The scorer is a pure function of public inputs plus the validator's own
   probes, so honest validators agree.
4. **Self-renting always loses money.** Enforced by a per-receipt ceiling, not by hope.
5. **Never pay the owner UID.** Unearned usage emission goes to verified standby phones.
6. **Anonymous by design.** Miners are hotkeys, renters are API keys or wallets. Only technical data is
   kept. Serial numbers are seen only by validators and stored as hashes.

## 2. Components

| Component | Process | Role |
|---|---|---|
| Gateway | `spare-gateway` (FastAPI) | Renter REST API and MCP server, lease broker, billing and payment rails, miner hub (miners dial in), relay for validators, ledger writer, hourly on-chain commitments, buybacks, public stats |
| Miner host | `spare-miner` | Runs next to the phones. Drives phones through `PhoneTransport` (adb + agent app, or simulated). Dials out to the gateway hub over one signed WebSocket. Produces attestation bundles, receipts and nonce signatures. Optional public btauth endpoint for validators |
| Validator | `spare-validator` | Verifies attestation bundles, dedupes devices, probes liveness, runs hidden test jobs as an ordinary renter, verifies the ledger against chain commitments, reads buybacks, scores, sets weights. Serves a read-only status API |
| Agent app | Android APK `network.spare.agent` | Device owner on the phone. Holds the hardware keys, creates a throwaway user per lease, applies restrictions and the network filter, answers the host over an abstract local socket |
| Website | `web/` (Next.js 16) | Landing page, live network dashboard, docs, renter console |

```
 renter (REST / MCP)                    validators (btauth, also act as renters)
        │                                   │            ▲ reads ledger files, bundles
        ▼                                   ▼            │
  ┌──────────────────────────── Gateway ─────────────────────────────┐
  │ LeaseService ─ Billing/Rails ─ Ledger(sign, Merkle) ─ Hub ─ Relay │──► chain: commitments, buybacks
  └───────────────────────────────▲───────────────────────────────────┘
                                  │ one outbound WebSocket per miner host (btauth on upgrade)
                           ┌──────┴──────┐
                           │ Miner host  │──► chain: registration
                           └──────┬──────┘
                    PhoneTransport│ (adb + agent socket, or SimPhone)
                         phones (K_id, K_ser hardware keys)
```

## 3. Key decisions

| # | Decision |
|---|---|
| D1 | **Yuma consensus with several validators.** The owner runs one validator; anyone with a permit can run another. Commit-reveal on in production (the SDK handles CR v4). Never copy weights. |
| D2 | **Cap without paying the owner.** The scorer returns `(usage_alloc, availability_alloc, u_eff)`. v1 maps them into one weight vector: `w = usage_alloc/E + (1-u_eff)·availability_frac`. A two-mechanism mapping (mech0 usage, mech1 availability with a daily owner-set split) is a later option once the mech-split extrinsic is verified on localnet. A static emission-vector burn slot is set by the owner on chain, outside the scorer. |
| D3 | **Payment rails behind `PaymentRail`.** `fake` (dev and demo credits), `gamma` (TAO renters mint gamma, which buys and burns alpha atomically; the gateway credits by reading `gamma_spent`), `card` (Stripe Checkout, prepaid). Card revenue is bought back with `StakeBurn` from one published buyback coldkey. Validators sum two event kinds: gamma mints and `AddStakeBurn`. |
| D4 | **Ledger signing and commitment.** A dedicated gateway signing key (sr25519) signs leaves and period headers. The owner hotkey commits `sp1|<period>|<header_hash_hex>` with `Commitments.set_commitment` once per period. The owner coldkey signs a trust message naming the gateway key. Validators refuse to pay usage for a period whose header is missing, mismatched or unchained. |
| D5 | **Two hardware keys per phone.** `K_id`: persistent AndroidKeyStore EC P-256 key in user 0 with device-properties attestation, signs receipts, nonces and bundles. `K_ser`: fresh each attestation period, generated by `DevicePolicyManager.generateKeyPair` with `ID_TYPE_BASE_INFO|ID_TYPE_SERIAL`, challenge bound to the anchor block and to `SPKI(K_id)`, then deleted. `device_id` (private, validators only) = `SHA256("spare/device/v1"‖0‖manufacturer‖0‖model‖0‖serial)`. `device_pub` (public pseudonym) = `SHA256("spare/devpub/v1"‖SPKI_DER(K_id))`. |
| D6 | **Attestation freshness.** Once per attestation period (block-based) the host builds a bundle per phone. The challenge is derived from the anchor block hash, so any validator can check it. Between bundles each validator sends its own random nonce, which `K_id` signs. |
| D7 | **Usage verification.** `K_id` signs a start receipt, a tick every `receipt_interval`, and an end receipt per lease. Leaves carry `receipts_root`. Billable time = min(gateway-metered, receipt-covered). Validators verify receipts, compare their own hidden-job leases byte for byte, and treat any mismatch as gateway fraud (usage pool zero for the window). |
| D8 | **Topology.** Miner hosts dial out to the gateway hub. The gateway relays renter actions and frames and never decodes video. Validators reach phones through the gateway relay (hidden jobs must look like renters). Bundles and nonce signatures are self-authenticating, so a relay can withhold but not forge. Hosts may also serve a public btauth endpoint used when the gateway is down. |
| D9 | **Renter surface.** Lease handles (`lease_id`) on every device tool, mobile-mcp style tool names, JPEG at most 1024 px with a coordinate-mapping note, money as integer micro-USD, reservations at lease start. MCP (`mcp>=2.3,<3`, `MCPServer`, stateless streamable HTTP mounted at `/mcp`) and REST are thin wrappers over one `LeaseService`. |
| D10 | **One Python package** `src/spare` with subpackages. `android/` is a Gradle project. `web/` is Next 16. Interfaces with real and simulated implementations: `ChainAdapter`, `PhoneTransport`, `PaymentRail`, trust anchors. |

## 4. Identifiers, money and time

- Hotkeys and coldkeys: SS58 strings.
- `device_pub`: 64 lower-case hex chars. The only public device identifier.
- `device_id`: 64 hex chars, private to validators (and the gateway, which also verifies bundles).
- `lease_id`: `ls_` + 24 lower-case hex chars.
- Money: integer micro-USD (`uusd`). Default price 3 cents a minute = `30_000` uusd per minute.
- Time: integer milliseconds since the Unix epoch, UTC.
- Ledger period index: `floor(t_ms / period_ms)`.
- Attestation period index: `floor(block / attest_period_blocks)`; anchor block = `index * attest_period_blocks`.
- Demand class: `"<model_slug>|<country>"`, for example `pixel-8a|DE`.

## 5. Signed objects and canonical encoding

All signed or hashed JSON uses **canonical JSON**: keys sorted, separators `,` and `:`, UTF-8, no
floats (integers, strings, booleans, lists and objects only). For these value types this equals RFC 8785
(JCS). `spare.crypto.canonical.dumps()` raises on floats.

Hashes are SHA-256. Domain-separated preimages use ASCII tags.

| Object | Signer | Preimage |
|---|---|---|
| Attestation bundle signature | `K_id` (ECDSA P-256, SHA-256) | `"spare/bundle/v1" ‖ anchor_block_hash(32 B) ‖ miner_hotkey(ASCII) ‖ SPKI_DER(K_ser)` |
| Serial key challenge | in `K_ser` chain | `SHA256("spare/serial/v1" ‖ anchor_block_hash ‖ miner_hotkey ‖ SPKI_DER(K_id))` |
| Identity key challenge | in `K_id` chain | `SHA256("spare/enroll/v1" ‖ miner_hotkey)` at enrollment |
| Liveness nonce | `K_id` | `"spare/nonce/v1" ‖ nonce(32 B) ‖ validator_hotkey ‖ device_pub(ASCII hex)` |
| Receipt | `K_id` | `canonical(receipt_body)` |
| Ledger leaf | gateway key (sr25519) | leaf hash = `SHA256(0x00 ‖ canonical(leaf))` (RFC 6962), signed inside the header |
| Period header | gateway key (sr25519) | `canonical(header)`; `header_hash = SHA256(canonical(header))` |
| On-chain commitment | owner hotkey | ASCII `sp1|<period>|<header_hash_hex>` via `Commitments.set_commitment` |
| Trust message | owner coldkey | ASCII `spare-trust:gateway_key:<ss58>:<rev>` |

Merkle trees follow RFC 6962: leaf hash `SHA256(0x00 ‖ data)`, node hash `SHA256(0x01 ‖ left ‖ right)`,
empty tree hash `SHA256("")`. Inclusion proofs follow RFC 6962 audit paths.

## 6. Attestation (validators and gateway)

Admission policy for a bundle (verified "as of" the anchor block time for `K_ser`; `K_id` verified at
first sight and cached by SPKI hash):

1. Both chains: length 2-8, leaf first, every signature valid, root pinned by SPKI SHA-256 to a Google
   attestation root (RSA-4096 `feb2ea75…` or EC P-384 `3ee44512…`) or, only on `mock`/`local`
   networks with a non-production genesis hash, to the Spare simulation root.
2. Expiry enforced for RKP chains, ignored for factory chains, never for the leaf.
3. No certificate serial on Google's status list (treat SUSPENDED as REVOKED). A status list older than
   72 h blocks new admissions.
4. Attestation extension (OID `1.3.6.1.4.1.11129.2.1.17`) only on the leaf. Parsed with a tolerant DER
   reader (out-of-order tags and non-DER booleans accepted, unknown tags kept and flagged).
5. `attestationSecurityLevel == keyMintSecurityLevel ∈ {TrustedEnvironment, StrongBox}`.
6. `rootOfTrust.deviceLocked == true` and `verifiedBootState == Verified`.
7. Challenge exact match. `K_id`: EC P-256, SIGN purpose, origin GENERATED, app id = Spare agent
   package and signing digest. `K_ser`: serial, model and manufacturer present.
8. `osPatchLevel` not older than `max_patch_age_months` (default 24).
9. `K_ser` brand/model match the `K_id` device properties.
10. Bundle signature by `K_id` valid.

Policies roll out shadow first: each rule has `enforce | shadow | off`.

Dedupe: a `device_id` counts for one miner only. Keeper = earliest `anchor_block` of a valid bundle,
then lowest UID.

## 7. Gateway

REST (all JSON, `Authorization: Bearer spk_…` for renters):

| Method and path | Purpose |
|---|---|
| `POST /v1/accounts` | Create an anonymous renter account, returns the API key once |
| `GET /v1/balance` | Balance and reservations |
| `POST /v1/topups` | Start a top-up on a rail (`fake` grants credits in dev and demo) |
| `GET /v1/devices` | Rentable phones (filters: `model`, `country`, `android_min`) |
| `POST /v1/leases` | Rent (`device_pub` or filters, `max_minutes`) |
| `GET /v1/leases/{lease_id}` | Lease state |
| `POST /v1/leases/{lease_id}/actions` | One device action (see §9) |
| `GET /v1/leases/{lease_id}/screenshot` | Latest JPEG (`image/jpeg`) |
| `WS /v1/leases/{lease_id}/stream` | Live JPEG frames, one-time view ticket as first message |
| `POST /v1/leases/{lease_id}/view-ticket` | Short-lived ticket for the stream |
| `DELETE /v1/leases/{lease_id}` | Release, returns the final bill |
| `GET /v1/network/stats` | Public supply and usage stats for the website |
| `GET /v1/ledger/periods/{period}` | Public period file: header, signature, leaves |
| `GET /v1/ledger/periods/{period}/leaves/{index}/receipts` | Receipts of one leaf (validators) |
| `GET /v1/ledger/head` | Latest closed period |
| `GET /v1/trust` | Gateway key and the owner trust message |
| `WS /v1/hub` | Miner host connection (btauth on the upgrade) |
| `GET /v1/relay/bundles` | Current bundles (btauth, validator permit required) |
| `POST /v1/relay/nonce` | Liveness nonce relayed to a phone (btauth, validator permit) |
| `/mcp` | MCP server (stateless streamable HTTP, same bearer key) |

Allocation rule (published, deterministic): among rentable devices that match, pick the longest idle;
ties broken by the lowest `SHA256(lease_id ‖ device_pub)`.

Billing: at lease start reserve `max_minutes × price`. At the end bill
`floor(billed_ms × price_per_min / 60_000)` where `billed_ms = min(metered_ms, receipt_served_ms)`, and
release the rest. Provisioning time is not billed.

Ledger: one leaf per ended lease (and `adjustment` leaves for refunds and chargebacks, negative
amounts). A period closes `grace_s` after its end. The header chains to the previous header hash.

Buybacks: every `buyback_interval_periods`, convert `β × card_revenue` to TAO and `StakeBurn` from the
buyback coldkey. Gamma revenue is already burned at mint time.

## 8. Miner host

- Loads `PhoneTransport`s (adb serials or simulated phones) and enrolls each phone (creates `K_id` once).
- Dials `wss://<gateway>/v1/hub` with btauth on the upgrade request; reconnects with backoff.
- Announces devices, pushes a bundle per device every attestation period, serves leases, relays
  actions, emits receipts, signs nonces.
- Optional public FastAPI endpoint with btauth (`GET /v1/bundles`, `POST /v1/nonce`), advertised with
  `ServeAxon`, used by validators when the gateway is down.

## 9. Device actions

`screenshot{max_size=1024, quality=75}`, `list_elements`, `tap{x,y}|{ref}`, `long_press{x,y,duration_ms}`,
`double_tap{x,y}`, `swipe{x1,y1,x2,y2,duration_ms}|{direction}`, `type_text{text,submit}`,
`press_button{HOME|BACK|ENTER|RECENTS|VOLUME_UP|VOLUME_DOWN}`, `open_url{url}`, `list_apps`,
`launch_app{package}`, `stop_app{package}`, `install_apk{url}`.
No shell passthrough, SMS, calls, location mocking or screen recording in v1.

## 10. Validator scoring (pure function)

Inputs over the settled window: verified devices with dedupe, liveness probes, hidden-job results,
verified ledger leaves from good periods, buybacks in TAO, miner emission value `E` in TAO, TAO/USD,
demand weights.

1. Reliability per miner: `r = (passed + a) / (total + a + b)` with prior `a=9, b=1`.
2. Usage score per miner `S = Σ amount_uusd × dw(class)` over its leaves, zero if `r < gate (0.9)`.
3. Per-miner cap `C = Σ κ_rail × β_rail × amount_uusd`, converted to TAO. Defaults:
   `card: β=0.8, κ=1.2` (κβ = 0.96 < 1), `gamma: β=1.0, κ=0.95`, `fake: β=0.8, κ=1.2`.
4. Usage pool `U = min(buybacks_tao, u_max × E)` with `u_max = 0.9`.
5. Water-fill `U` by `S` under the caps → allocations `A`; `u_eff = ΣA / E`.
6. Availability per miner `V = Σ_devices uptime × min(dw, cw_max) × r`; fractions `α = V/ΣV`.
7. Weights `w = A/E + (1 - u_eff) × α`. If nothing is eligible, no weights are set.
8. Demand weight `dw = 1 + (dw_max - 1) × unmet/(served + unmet)` per class, `dw_max = 1.5` in v1.

Property tests: weights sum to 1; usage paid ≤ buybacks; a self-renter's usage reward ≤ κβ × spend <
spend; dedupe deterministic under permutation; a bad period zeroes its usage.

## 11. Timing profiles

| Setting | prod | demo | test |
|---|---|---|---|
| ledger period | 3600 s | 60 s | 2 s |
| settlement delay | 2 periods | 1 | 1 |
| scoring window | 24 periods | 10 | 5 |
| attestation period | 7200 blocks | 1200 blocks | 20 blocks |
| receipt interval | 60 s | 5 s | 0.5 s |
| liveness probe | 600 s | 15 s | 0.5 s |
| hidden job per device | 86400 s | 60 s | 1 s |
| buyback interval | 24 periods | 5 | 2 |
| demand window | 168 periods | 20 | 10 |

## 12. Safety rails

- Simulation trust root only on `mock` or `local` networks and only when the chain genesis hash is not
  Finney's or testnet's. A test asserts the validator refuses to start otherwise.
- Dev key URIs (`//Alice`, `//Spare/...`) only on `mock` or `local`.
- Any coldkey listed in `SPARE_FORBIDDEN_COLDKEYS` (local `.env`, never committed) is refused for every
  signing role.
- Scripts never print mnemonics.

## 13. Repository layout

```
src/spare/
  config.py            settings, profiles, network guards
  protocol/            wire models shared by every component
  crypto/              canonical JSON, Merkle (RFC 6962), sr25519 and P-256 helpers
  attestation/         tolerant DER reader, chain and policy verifier, roots, status list, sim chains
  ledger/              leaves, headers, period files, receipts verification
  scoring/             pure scoring functions
  chain/               ChainAdapter, bittensor adapter, fake in-memory chain
  phones/              PhoneTransport, simulated phone, adb phone, agent client
  gateway/             FastAPI app, lease service, billing, rails, hub, relay, ledger writer, MCP
  miner/               host fleet manager, hub client, optional public endpoint
  validator/           bundle checks, probes, hidden jobs, ledger checks, weights, status API
tests/                 unit, property, integration and localnet tests
android/               device-owner agent app (Kotlin, Gradle)
web/                   website (Next.js)
scripts/               local stack, localnet bootstrap, demo renter
```
