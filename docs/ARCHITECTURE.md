# Spare architecture (v1.3)

Spare is a Bittensor subnet. Miners host racks of real Android phones. Renters (AI agents, AI labs, app
testers) rent a phone by the minute through an owner-run gateway (REST + MCP). Validators prove every
phone is genuine, run hidden test jobs, check the gateway's signed usage ledger against on-chain
commitments and buybacks, and set weights.

This document is the contract every module is built against. The research behind it is in `research/`
(briefs 01-06 and the critique `00-critique.md`); v1.1 folds in a three-lens contract review, v1.2 the fixes
of the 8 Dec 2026 review (device ownership by proof, availability measured in time, card burns per miner,
refund debts, application acks, safety rails), v1.3 its second round (hidden jobs against a validator-served
check page with failures only the miner's, chain gaps and archive reads, keyed audits, checked refunds,
retention, metrics access, rate limits, burns re-checked at finality).
The code contracts live in `src/spare/protocol/`, `src/spare/config.py`, `src/spare/chain/adapter.py`,
`src/spare/chain/admin.py`, `src/spare/chain/keys.py` and `src/spare/phones/transport.py`.

## 1. Principles

1. **Real or simulated, same code path.** Every external boundary is an interface with a real and a
   simulated implementation. A simulated phone differs from a real one only in its trust anchor and speaks
   the same agent protocol. Its browser fetches validators' check pages (`/c/<token>`) over HTTP with a short
   timeout and shows a load error when that fails; every other URL renders offline.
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
   pseudonyms only. Bundles carry the serial chains: on plaintext `ws://` probe links (axons have no TLS) and
   the host's public HTTP endpoint they cross the network in clear text, unless `MinerConfig.plaintext_bundles`
   is false; then they go only over `wss://` links and validators read them from the gateway relay.

## 2. Components

| Component | Process | Role |
|---|---|---|
| Gateway | `spare-gateway` (FastAPI) | Renter REST API and MCP server, lease broker, billing, payment rails and refunds, miner hub (miners dial in), relay fallback for validators, ledger writer, on-chain commitments, buybacks, public stats |
| Miner host | `spare-miner` | Runs next to the phones. Drives phones through `PhoneTransport` (adb + agent app, or simulated). Dials out to the gateway hub and to every validator's probe link. Writes its device-set commitment each attestation period |
| Validator | `spare-validator` | Serves the probe link and the hidden-job check page (`GET /c/{token}`), verifies bundles, dedupes devices, probes liveness, runs hidden test jobs as an ordinary renter, verifies the ledger chain against commitments, reads buybacks and gamma spends, scores, sets weights. Read-only status API |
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
| D2 | **Cap without paying the owner.** The scorer returns `(usage_alloc, availability_frac, u_eff)`; v1 maps them to one weight vector `w = usage_alloc/E + (1-u_eff)·availability_frac`, less refund debts (§10.8). A static emission-vector burn slot is set by the owner outside the scorer. |
| D3 | **Payment rails behind `PaymentRail`.** `fake` (mock/local only), `gamma` (TAO renters mint gamma, which buys and burns alpha atomically; the gateway credits by reading every spend at its service hotkey in one query at a finalized block), `card` (Stripe Checkout, prepaid). Card revenue is bought back with `StakeBurn` from the published buyback coldkey, one burn per miner hotkey (`hotkey_ss58` = the miner) for β × that miner's gross positive card lease revenue since its last burn; amounts below the chain minimum carry over, refunds never lower a burn, and the buyback coldkey signs nothing else. Validators scale usage caps by `s = min(1, verified_burn / (β × claimed revenue))`: per miner for card (the burns naming it), per rail for the pooled rails (gamma, fake). |
| D4 | **Ledger.** A dedicated gateway signing key (sr25519) signs `b"spare/header/v1" + header_hash`. Every period has a header (also when empty), headers chain by `prev`. The owner hotkey commits `sp1|<period>|<header_hash>` for the latest closed period. A period is GOOD if a commitment covering it (directly or through a later header's `prev` chain) is in a block whose timestamp is ≤ `period_end + commit_deadline`. Two hashes for one period = fork = gateway fraud. |
| D5 | **Two hardware keys per phone.** `K_id`: persistent AndroidKeyStore EC P-256, device-properties attestation, app id = Spare agent. `K_ser`: fresh each attestation period via `DevicePolicyManager.generateKeyPair` with `ID_TYPE_BASE_INFO|ID_TYPE_SERIAL`; challenge = `serial_challenge(anchor_hash, miner_hotkey, SPKI(K_id), flags)`; deleted after use. `device_id` (private) and `device_pub` (public) as in `protocol/attest.py`. One `K_id` may never map to two `device_id`s (both rejected). |
| D6 | **Attestation freshness.** Anchor block of attestation period p = `max(1, p × attest_period_blocks)` (the genesis block has no timestamp); bundle valid for the current and previous period. `K_ser` expiry checked as of the anchor block timestamp (§6 rule 2); `K_id` verified ignoring expiry (identical verdict on every validator). Between bundles validators send nonces that `K_id` signs. |
| D7 | **Usage verification.** The phone creates START, TICK (every `receipt_interval`) and END receipts itself, with `served_ms` from its monotonic clock, and refuses a second open session. The host asks for each TICK by its `seq`: the phone issues it if it is the next one and resends the last one if its answer was lost, so a retry never leaves a gap. Leaves carry `receipts_root`. Billable time = min(gateway-metered, highest valid receipt's `served_ms`). Validators verify receipts on sampled leaves (all in dev), their own hidden-job leases field by field (`LeaseClosed`), and recompute allocation on samples. The sample is ranked by HMAC-SHA256 under a random key only the validator holds, so the gateway cannot predict it when it commits the period. Mismatch = gateway fraud (usage zero for the window). An audit the gateway does not answer while it serves its ledger head is withheld: its period is `file_unavailable` once settled, until answered, and gateway-fraud evidence (`withheld`) once it stays withheld for a whole window. |
| D8 | **Topology.** Miner hosts dial out: to the gateway hub (leases, actions, frames) and to each validator's probe link `WS /v1/probe` (bundles, nonces), where the validator speaks first with a signed `ProbeWelcome` and the host sends `Hello` and bundles only after it verified. Hub messages that change a lease (`LeaseReady`, `ReceiptPush`, `LeaseEnded`) carry an `outbox_id` and are answered with `Ack` after the gateway's database commit; WebSocket pings are liveness only. The gateway relays renter traffic and never decodes video. The gateway relay for bundles and nonces, then the host's optional public endpoint, are fallbacks. If no path reaches the host, a probe is UNKNOWN (excluded). A gateway outage costs miners nothing on availability: it adds neither up time nor admitted time (§10.7); only the hosts' reconnection after it counts. |
| D9 | **Renter surface.** Lease handles on every device tool, mobile-mcp style tool names, JPEG ≤ 1024 px with a coordinate note, money as integer micro-USD, reservations, lease extension. MCP (`mcp>=2.3,<3`, `MCPServer`, stateless streamable HTTP at `/mcp`) and REST are thin wrappers over one `LeaseService`. |
| D10 | **One Python package** `src/spare` with subpackages. `android/` is a Gradle project. `web/` is Next 16. Interfaces with real and fake implementations: `ChainAdapter`/`ChainAdmin` (including `gamma_spends` and `account_nonce`), `PhoneTransport`, `PaymentRail`, trust anchors. |

## 4. Identifiers, money, time

- Hotkeys and coldkeys: SS58. `device_pub`, hashes, nonces: 64 lower-case hex, no `0x`.
- `lease_id`: `ls_` + 24 hex. Accounts `acct_` + 16 hex, API keys `spk_` + 40 hex (stored hashed).
- Money: integer micro-USD (`uusd`). 3 cents a minute = `30_000` uusd per minute. TAO amounts in rao.
- Every integer of a header, leaf, buyback ref and demand stat stays within ±(2^53 − 1) (`MAX_SAFE_INT`). A
  period that cannot be encoded is a `PeriodBuildError` and is retried.
- Clocks: lease, ledger and period times use the **gateway clock**. Receipt `t_ms` is the phone's wall
  clock, checked with `clock_skew_tolerance_ms`. Chain deadlines use **block timestamps**, never a
  validator's clock. The host estimates the gateway offset from Ping/Pong (median of 5, RTT/2). A lease's
  `end_ms`, and with it its leaf's period, is never before the start of the oldest open ledger period, also
  when the wall clock steps back.
- Ledger period of a lease leaf: `end_ms // period_ms`. Attestation period: `block // attest_period_blocks`.
- Demand class (v1): the attested model slug (country is an unverified claim). Demand counts only requests by
  filter: a renter is served once its lease is ACTIVE, never at allocation; unmet is recorded only for a filter
  naming a model of which no phone was free, from a renter who could pay the full reservation, and never for a
  named `device_pub`.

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
| Probe welcome | validator hotkey | `"spare/probe-welcome/v1|" ‖ miner_hotkey ‖ "|" ‖ btauth nonce of the upgrade request ‖ "|" ‖ server_time_ms` (validator) |
| Gamma link | renter hotkey | `spare-link:v1:<account_id>:<nonce>:<expires_ms>` (gateway challenge) |

The header (`protocol/ledger.py`) carries, besides `root`, `prev` and `revenue_uusd` per rail (= the period's
net leaf amounts): `up_ms` (≤ `period_ms`, how long the gateway's ledger ticker ran), `available_root` (sorted
ASCII root over the entries `device_pub|admitted_ms|leases|failures`, §7 Availability) and `available_count`
(their number), the demand stats, `buybacks` (each `BuybackRef` names the miner hotkey of its burn),
`gamma_spent_cum_uusd` read at the finalized `gamma_block` (what the linked renter hotkeys spent at the service
hotkey, 10^3 gamma units per uusd, rounded down) and `gamma_revenue_cum_uusd` (the previous header's value plus
this period's gamma revenue).

## 6. Attestation policy (gateway and validators)

Rules, each `enforce | shadow | off` (shadow first for new rules). The verifiers never raise on malformed
input: every bad certificate, extension or bundle maps to a `RejectReason`.

1. Chains: length 2-8, leaf first, each certificate at most 16 KiB, all signatures valid, root pinned by SPKI
   SHA-256 to a Google root (`feb2ea75…` RSA, `3ee44512…` EC P-384) or, only when `allow_sim_root()` holds, to
   the Spare sim root pinned by `Settings.sim_root_spki_sha256` (`Settings.trust_anchors`: `google`, `sim` or
   `google+sim`).
2. `K_ser`: for RKP (and unrecognised) chains, expiry of the non-leaf certificates is checked as of the anchor
   block timestamp, and only expiry: a certificate issued after the anchor time is accepted, because `K_ser`
   is created after the anchor and its challenge commits to the anchor hash. Factory chains are exempt and
   the leaf is never checked. `K_id`: expiry ignored.
3. No certificate serial on Google's status list (SUSPENDED counts as REVOKED); a list older than
   `status_list_max_age` blocks new admissions. A `file://` list is as old as its modification time. A
   document with more than 1 % malformed entries is refused and the last good copy kept (fail closed).
4. Attestation extension only on the leaf; tolerant DER reader; unknown tags kept and flagged.
5. Security level TEE or StrongBox, equal for attestation and KeyMint.
6. `deviceLocked` and `verifiedBootState == Verified`.
7. Challenges exact. `K_id`: EC P-256, SIGN, origin GENERATED, app id = `network.spare.agent` with an
   allowed signing digest. `K_ser`: serial, model, manufacturer present; IMEI/MEID absent.
8. `osPatchLevel` within `max_patch_age_months` (24).
9. `K_ser` brand/model/manufacturer equal `K_id` device properties. The announced `DeviceSpec` must match the
   attested manufacturer, brand, model and model slug. Android release, SDK level, patch level and security
   level change with OTA updates or `K_id` placement; they are not compared, and offers and filters use the
   attested release.
10. Bundle signature by `K_id`; anchor checks (D6).
11. `rkp_required` (shadow by default): a model in `Settings.attestation_rkp_required_models` (default Pixel 6
    and later) must present RKP chains for `K_id` and `K_ser` (`RKP_REQUIRED`).

Ownership: an announcement claims its `device_pub` on the gateway hub or a validator probe link only if its
`K_id` chain verifies for the announcing miner hotkey and its leaf key is that `device_pub`. Unproven
announcements are host faults: they are ignored, never take, block or redirect a `device_pub`, and never close
the socket. Nonces for a phone (gateway relay, probe link) go only to the socket that proved it, for the hotkey
of its verified bundle. Validators keep spec rows per (`device_pub`, `miner_hotkey`) from proven announcements
only; a bundle whose identity does not prove its `device_pub` leaves only its rejection.

Intake bounds: at most 512 announced phones per hub socket and per probe link (`MAX_DEVICES_PER_HOST`);
`Hello` ≤ 4 MiB, `DeviceUpdate` ≤ 64 KiB and `BundlePush` ≤ 128 KiB, else the socket closes (1008). The gateway
takes bundles only from owned phones, for the previous, current or next attestation period with that period's
anchor block, checked before any chain read; an ok verdict stands for its period, and a phone gets at most 4
different bundles per period. Validators drop bundles outside [current − 2, current + 1], with a wrong anchor
block or over 128 KiB, before storing them.

Dedupe: exactly one `device_pub` per `device_id` counts per period. Keeper = longest unbroken run of the
miner's `sd1` device-set commitments containing it (with verified bundles) ending now, then earliest
first-commit block, then lowest UID. A `K_id` seen with two `device_id`s is rejected (`KID_CONFLICT`); only
records with a verified attestation period take part. Validators give the shadow reason `FACTORY_FANOUT` to
phones behind a factory batch key (SPKI of certificate 1) that backs more than
`ValidatorConfig.factory_fanout_max` (16) `device_id`s of one hotkey or appears under several hotkeys;
`ValidatorStatus.factory_batches` lists the counts. Enforcing it is a later decision.

## 7. Gateway

REST (`Authorization: Bearer spk_…`; errors are `ErrorBody` with `ERROR_STATUS`; request bodies are capped at
64 KiB, the Stripe webhook at 1 MiB, before they are read or authenticated):

| Method and path | Body / result |
|---|---|
| `POST /v1/accounts` | → `AccountCreated` |
| `GET /v1/balance` | → `Balance` |
| `POST /v1/topups`, `GET /v1/topups/{id}` | `TopupCreate` → `Topup` (`fake` credits instantly on dev networks) |
| `POST /v1/rails/gamma/challenge` | → `GammaChallenge` |
| `POST /v1/rails/gamma/link` | `GammaLinkRequest` → `GammaLink` |
| `POST /v1/stripe/webhook` | Stripe events (signature checked) |
| `GET /v1/devices` | `?model&country&android_min` → `list[Offer]` |
| `POST /v1/leases` | `LeaseCreate` → `Lease` |
| `GET /v1/leases/{id}` | → `Lease`, or `LeaseClosed` once ended |
| `POST /v1/leases/{id}/extend` | `LeaseExtend` → `Lease` |
| `POST /v1/leases/{id}/actions` | `Action` → `ActionResult` |
| `GET /v1/leases/{id}/screenshot` | → `image/jpeg` |
| `POST /v1/leases/{id}/view-ticket` | → `ViewTicket` |
| `WS /v1/leases/{id}/stream` | first message `{"ticket"}`, then binary JPEG frames (a browser `Origin` must be the gateway's own or in `GatewayConfig.allowed_origins`) |
| `DELETE /v1/leases/{id}` | → `LeaseClosed` |
| `GET /v1/network/stats` | → `NetworkStats` |
| `GET /v1/ledger/head` | → latest closed period number and hash |
| `GET /v1/ledger/periods/{p}` | → `PeriodFile` |
| `GET /v1/ledger/periods/{p}/available` | → sorted `device_pub|admitted_ms|leases|failures` strings |
| `GET /v1/ledger/periods/{p}/leaves/{i}/receipts` | → `list[Receipt]` |
| `GET /v1/ledger/periods/{p}/leaves/{i}/candidates` | → sorted `device_pub|idle_since_ms` strings |
| `GET /v1/trust` | → gateway key, buyback coldkey, owner trust message and signature |
| `WS /v1/hub` | miner hosts (btauth on the upgrade) |
| `GET /v1/relay/bundles`, `POST /v1/relay/nonce` | fallback for validators (btauth, permit) |
| `/mcp` | MCP server, same bearer key |
| `GET /healthz`, `/readyz`, `/metrics` | ops (`/metrics`: §15 access rule) |

Limits (`RATE_LIMITED`, 429): sign-ups per client address (an IPv6 address by its /64; 0.5/s, burst 20) and in
total (5/s, burst 100); per account top-ups (0.1/s, burst 5, checked before a Stripe Checkout session opens),
view tickets (1/s, burst 10) and gamma link requests (0.2/s, burst 10). The limiter tables forget a key once its bucket is full
again and keep at most 100 000 keys. A lease has at most 4 live view tickets (a new one replaces the oldest).
`GET /v1/network/stats` is served from a cache at most 5 s old (`generated_ms`).

Admission: a phone is rentable while it is owned (§6 Ownership), a bundle for the current or previous
attestation period verifies (anchor read from the chain by the gateway), its announced spec names the attested
device (§6 rule 9), no other phone with its `device_id` holds it (the keeper is the first phone ever admitted
for that `device_id`, persisted across restarts; another one is admitted only while the keeper is away), and
its host is connected and reports it available. Bundles that cannot be checked yet (no status list, anchor not
produced, chain error) wait and are re-verified each tick and after each status-list refresh; a missing status
list is retried every 5 s, backing off to 5 min. The relay serves verified bundles only. Offline phones without
a lease are forgotten after `lease_reconnect_grace`.

Allocation rule (published): among rentable devices that match, pick the longest idle; ties by the lowest
`SHA256(lease_id ‖ device_pub)`. Every leaf records the filter and a root over the candidates. A phone is
never allocated while a lease on it is unfinished (after a restart a lease can be ending before its host is
back), and a lease starts (`provision_ms`) no earlier than the phone's previous lease ended.

Billing: reserve `max_minutes × price` at lease start (renter balance must cover it; daily spend cap and
concurrency cap per renter). Bill `floor(billed_ms × price / 60_000)` with
`billed_ms = min(metered_ms, highest valid receipt served_ms)`; provisioning is not billed. Each arriving
receipt is checked against the last accepted one. The stop of a lease is never after its paid `expires_ms`, so
metered time is at most the paid minutes; the stop time and end reason are persisted when the ending starts. A
failed ending is retried with backoff (1 s doubling to 60 s), keeping its first stop and reason, and an ending
cut short by a restart is finished after it. A renter's first card top-up requests 3-D Secure.

Refunds: `charge.refunded` and `charge.dispute.created` take the money back once per payment intent, never more
than it credited: from the renter's card balance first (which includes the money open leases hold in
reservations), then as negative adjustment leaves on its card lease leaves, newest first, in the open period. A
dispute freezes the account. When a card lease of a frozen account ends, the part of its charge that the card
balance no longer covers is taken back as an adjustment leaf on that lease in the lease leaf's own period
(`ref_period` = `period`), never more than its amount.

Refund checks (validators): an adjustment leaf counts only against a card lease leaf of a GOOD period at its
`ref_period` with the same `miner_hotkey` and `device_pub`, and only while that lease's adjustments, in
(`period`, `adj_seq`) order, stay within its amount. Validators index the card lease leaves and card adjustments
of GOOD periods for 180 days; a lease older than the validator's first verified period, or older than 180 days,
counts as published. Ignored adjustments are counted per reason in `ValidatorStatus.ignored_adjustments`
(`not_card`, `no_lease`, `lease_mismatch`, `exceeds_lease`).

Gamma: an account has at most 5 open link challenges and 5 linked hotkeys
(`GatewayConfig.gamma_max_links_per_account`), and link requests are rate-limited per account.

Availability: every ledger tick credits `min(now − last tick, 2 tick intervals)` to the period's `up_ms`
(downtime is never credited) and the same admitted time to every phone admitted at that tick (verified and
connected, idle or leased); the counts are persisted. Each phone also counts the leases that ended on it in the
period (provisioning failures included) and those that ended `provisioning_failed` or `host_error`. A phone
with neither admitted time nor leases has no entry.

Reconnects (hub): see `protocol/hub.py`. Leases survive a host drop for `lease_reconnect_grace`; after
that they end `DEVICE_LOST` and bill up to the last valid receipt. `Welcome.open_leases` also keeps a lease
the gateway is ending if the host still runs it; right after `Welcome` the gateway re-sends `LeaseStop` for
those and `LeaseExpiry` for the other kept leases. A host-reported `EXPIRED` before
`expires_ms − clock_skew_tolerance` is a host fault. Provisioning leases found at a gateway restart end
`GATEWAY_SHUTDOWN`, which is not the phone's failure. A `LeaseReady` or `ReceiptPush` of a lease that is not
open is answered with `LeaseStop`, once per lease. Receipt watchdog: an active lease with a connected host and
no accepted receipt for 2 receipt intervals plus clock tolerance is warned about; after 3 it ends
`HOST_ERROR`, billed to the last valid receipt.

Relay: each validator gets one nonce in flight and 4 per probe interval per phone, else `RATE_LIMITED`.
`POST /v1/relay/nonce` answers `DEVICE_LOST` (410) only when the host is not connected, `DEVICE_REFUSED` (502)
when the phone did not sign and `ACTION_TIMEOUT` (504) without an answer. The relay waits max(1 s, 2 × probe
timeout) for the phone; validators wait 2 s longer, so a connected host that stays silent is a TIMEOUT probe and
only a relay that gives no answer at all is UNKNOWN.

Periods: period P closes at `(P+1)·period + grace`. Every period gets a header. The newest closed period is
committed; its `prev` chain covers the older uncommitted periods, which are not committed separately (status
`covered`). A refused commitment is retried with backoff (5 s doubling to 60 s), after `SpaceLimitExceeded`
not before the next tempo. The newest commitment is re-checked once its block is final; one a reorg dropped is
marked `retracted` (with the periods it covered) and committed again.

Buybacks: every `buyback_interval_periods` closed periods, burns are planned (one per miner hotkey owed at
least the chain minimum at the run's TAO/USD; the rest carries over) and sent by their own loop, each persisted
as pending with the head block and the buyback coldkey's nonce before it is submitted. An unknown outcome is
searched in the finalized blocks of its 128-block era and resubmitted only after that era passes without it.
On pruned blocks the nonce decides: advanced means included, never resent, alerted as `unlocated`. A burn
recorded at inclusion is re-checked once its block is final; one that a reorg dropped or moved goes back to
pending (found where it landed, or resent after its era; `retracted`).

## 8. Miner host

- Loads phones (`adb:<serial>`, or `SimPhoneSpec`s on dev networks), enrolls each (`K_id` persists in the
  phone; the SimAgent persists its key under the host's state dir), announces them, and re-reads a phone's spec
  after a reboot (OTA updates). An adb phone's agent must prove `K_id` (a fresh nonce signature) after every
  connect. The agent never gives its socket name up for good: `@spare-agent` is in the abstract namespace that
  every app shares, so after a (re)start the agent first removes leftover users, which stops their apps, then
  retries the bind (0.5 s doubling to 30 s) for as long as its service runs, and re-applies the device-owner
  policy without waiting for the bind.
- Dials the gateway hub and every validator probe link (from the metagraph's axons and
  `MinerConfig.validators`) with btauth; reconnects with backoff. On a probe link it verifies the validator's
  `ProbeWelcome` signature before sending `Hello` or bundles.
- Each attestation period: reads the anchor block hash, asks each phone for `serial_attestation`, pushes the
  bundle on every link, and commits `sd1|…` for its device set. A refused `sd1` is retried until the period
  ends, unless it is `HotKeyNotRegisteredInSubNet`.
- Leases: `start_session` → `LeaseReady` (the phone gets `provision_timeout − 2 s`; a `LeaseStop` during the
  start ends the session as soon as it started, `LeaseFailed`); `tick(seq)` every `receipt_interval` →
  `ReceiptPush`; a failed tick is retried every interval / 20 (at most 2 s) until 1.25 intervals after the last
  receipt, and an unconfirmed tick is fetched before the END receipt; actions with per-command deadlines;
  ends on `LeaseStop`, expiry, reboot (`boot_id` change) or loss. A session still open on the same boot after a
  host restart is adopted (`resume_session`).
- `LeaseReady`, `ReceiptPush` and `LeaseEnded` go through an outbox; a row is deleted only on the gateway's
  `Ack`, and the rest is replayed after `Welcome`.
- Nonces: each validator gets one at a time and 4 per probe interval per phone, on every path (`busy` or
  `rate_limited` beyond); on the phone, nonce signatures run on their own bounded lane (`busy` when it is full).
  Long-lived loops are supervised.
- Optional public btauth endpoint (`public_listen`, `POST /v1/nonce`, bodies ≤ 4 KiB) advertised with
  `serve_endpoint`.

## 9. Device actions

`screenshot{max_size=1024, quality=75}`, `list_elements`, `tap{x,y}|{ref}`, `long_press`, `double_tap`,
`swipe{x1,y1,x2,y2}|{direction}`, `type_text{text,submit}`, `press_button`, `open_url`, `list_apps`,
`launch_app`, `stop_app`, `install_apk{url}` (slow: 300 s deadline). Results are typed (`ActionResult`).
No shell passthrough, SMS, calls, location mocking or screen recording in v1.

## 10. Validator scoring (pure function, exact arithmetic)

Window: the last `window_periods` settled periods. All chain reads are pinned to the window-end block
(the last block whose timestamp ≤ end of the window's last period + settlement). Prices are integers;
allocation uses `fractions.Fraction`; floats only for the final weights and display.

Chain reading: reads of state a node discarded go to `Settings.chain_archive_endpoints`, else the SDK's archive
pool for the network (Finney's public archives; none for test and local), in every component. The validator's
chain scan reads the owner's commitment every step and every hotkey's once every
min(32, `attest_period_blocks` / 8) blocks, walking back through the records written in between. A block range it
cannot read is a recorded gap (`/readyz` `chain_history` false, `spare_validator_scan_gaps_total`); every
hotkey's newest commitment is still read, and the gap is read again once an archive serves it, or dropped once
it is older than the scoring window. A probe-link hotkey missing from the validator's metagraph copy refreshes
it at most once per max(2 s, block time).

Period verdicts (`PeriodVerdict`, D4): a period whose commit window [(P+1)·period, (P+1)·period +
commit_deadline] overlaps a gap is `unknown` instead of `missing_commit`, `late_commit` or `unchained`:
excluded like them, and nobody is blamed. It is judged again once the range is read.

1. **Device eligibility:** verified bundle for the current or previous attestation period, not a
   duplicate, not `KID_CONFLICT`.
2. **Reliability per device** (keyed by `device_id`, so it follows the phone across hotkeys):
   `r = (hidden_passed + real_ok + a) / (hidden_total + real_total + a + b)`, `a=9, b=1`. Hidden jobs are the
   validator's own, and only those that passed or failed count (aborted ones never do; "Hidden jobs" below).
   `real_total` and `real_ok` (= leases − failures) come from the available entries of the window's GOOD
   periods; failures are the ends with `provisioning_failed` or `host_error`.
3. **Usage score:** leaves from GOOD periods only, for eligible devices with `r ≥ gate (0.9)` and at least
   `min_passes_for_usage` (1) passed hidden job: `S_m = Σ amount × dw(class)`. Adjustment (refund) leaves count
   against their miner hotkey whatever the device's eligibility or gate, if they check out against the card
   lease index (§7 Refund checks).
4. **Caps:** `C_m = Σ_rail κ_rail × β_rail × s × amount_m,rail`. Card is scaled per miner:
   `s_card,m = min(1, burn_card,m / (β × claimed_card,m))`, where `burn_card,m` = Σ `AddStakeBurn` by the
   buyback coldkey naming m × TAO/USD and `claimed_card,m` = the net of all of m's card leaves in GOOD periods,
   eligible or not. Pooled rails: `s_rail = min(1, verified_burn_rail / (β_rail × Σ claimed_rail))`. Gamma burn
   = β × the window's GOOD gamma revenue, provided the cumulative claims hold: the headers'
   `gamma_revenue_cum_uusd` chains from the period before the window, the last one does not exceed its
   `gamma_spent_cum_uusd`, and that does not exceed the `GammaSpent` total at the service hotkey at the
   window-end block. A broken claim is gateway fraud (usage zero for the window); a missing period file means
   no gamma burn; `GammaMinted` does not count. Fake counts only on dev networks. Defaults: card β 0.8 κ 0.95,
   gamma β 1.0 κ 0.95.
5. **Usage pool:** `U = min(Σ verified burn in TAO, u_max × E)`, `u_max = 0.9`, where `E` is the realized
   miner emission over the window from the `EmissionSnapshot`s at the window's start and end blocks and at the
   emission stride blocks (`attest_period_blocks` / 10) between them, and no others, so `E` depends only on
   finalized chain state.
6. **Water-fill** `U` by `S` under caps → `A_m`; `u_eff = ΣA / E`.
7. **Availability:** `V_m = Σ_devices time × q × min(dw, class_weight_max=1.0) × r × f`.
   `time` = Σ `admitted_ms` / Σ `up_ms` over the window's GOOD periods (periods with `up_ms` 0 add nothing, and a
   GOOD period whose available set is not verified yet counts as `up_ms` 0; with Σ `up_ms` = 0 the device gets
   no availability). `q = OK / (OK + TIMEOUT + BAD_SIG)` over the known probes sent in GOOD periods in which the
   device was admitted (`q = 0` without any). A probe tries the probe link, the gateway relay, then the public
   endpoint: a relay answer `DEVICE_REFUSED` or `ACTION_TIMEOUT` is a TIMEOUT, and `DEVICE_LOST` or no reachable
   path is UNKNOWN, which never counts. `f = 0.5` until the device's first passed hidden job.
8. **Weights:** `w = A/E + (1 − u_eff) × V/ΣV`. If `ΣV = 0` but some devices are eligible, spread
   `(1 − u_eff)` evenly over eligible devices; if nothing is eligible, set no weights. Usage is never
   normalized up. Debts: a miner whose net amount on a rail is negative owes `κ × β × |net|` at TAO/USD; that
   debt divided by `E` is taken from its usage weight first, then from its availability weight, and goes to the
   availability weight of the miners without debt. A debt beyond the miner's weight is forgiven; there is no
   debt without a price or on gateway fraud.
9. **Demand weight:** from `DemandStat` (distinct renters, requests by filter only, §4):
   `dw = 1 + (dw_max − 1) × unmet/(served + unmet)` per class over the demand window, `dw = 1` if fewer than
   `demand_min_renters` (3) distinct renters, `dw_max = 1.5`.

Properties (Hypothesis): weights sum to 1 or no weights; Σ usage allocation ≤ min(verified burn, u_max·E);
any coalition's usage reward ≤ κ × its verified burn < its burn (on card the burns naming its hotkeys, so a
coalition without its own burn gets nothing on card; on pooled rails the pooled burn); dedupe deterministic
under permutation; bad periods zero only themselves; same inputs → identical weights.

### Hidden jobs

Each validator rents phones as an ordinary renter: one job per device per `hidden_job_interval`, up to 8 at
once and never two on one phone (with nothing to test it looks again within 60 s). It also tests phones it
reaches only through the gateway relay, with the screen of the gateway's offer. Each job is drawn from its seed:
`max_minutes` from {5, 10, 10, 15, 30}, a hold of 1 to 4 receipt intervals (at most half the lease) spread over
pauses, and a screenshot (JPEG at the screen's aspect), the check page and 1 to 3 taps or swipes in random order.

The check page is served by the validator at `<effective_challenge_base_url>/<token>` (`GET /c/{token}`,
`no-store`) while the job runs, 404 otherwise. It shows `Spare check <token>`, `Model: <attested model>`,
`Android: <attested release>`, `Screen: <w>x<h>` and `Code: <first 8 hex of HMAC-SHA256(secret, token)>`, with a
secret that never leaves the validator process. The job passes only if all five show within 4 action timeouts
plus the reconnect grace. The URL must reach the validator from the phones; for real phones it must be a public,
publicly resolvable address (the renter-user VPN drops private, link-local and CGNAT ranges, and private DNS is
strict). A job whose page was never loaded says so in its reason.

A job fails only when the miner is at fault: a lease that fails to start or ends `DEVICE_LOST`, `HOST_ERROR` or
`PROVISIONING_FAILED`; an action the phone failed or answered too late (the gateway's `ACTION_TIMEOUT`); a wrong
screenshot; or a check page that does not show. Any other gateway answer, a 5xx, or an unreachable or restarting
gateway aborts the job, which never counts, also when its lease ends `DEVICE_LOST` afterwards. `LEASE_NOT_ACTIVE`
while the lease is still open (host reconnecting) is retried for up to grace + end-receipt timeout + one action
timeout; the lease is polled every quarter grace during pauses. Validators wait longer than the gateway (§11), so
the gateway's answer for a silent phone always arrives first.

**Limitation (open, lead decision E.4).** A passed job proves that the attested phone's `K_id` signed the
lease's START, TICK and END receipts and that the miner's host answered every action in time, including a page
it had to fetch from the validator. It does not prove that the attested phone rendered the page or the
screenshot: the host runs the actions, so a modified host can fetch the page itself and answer from another
device or an emulator. Screenshot aspect and element texts are no evidence against a modified host.

**Planned defence (deferred until after the hackathon): `K_id`-signed screen evidence.**

| Step | Design |
|---|---|
| Agent | New op `screen_proof(lease_id, nonce)` on the exclusive lane. An AccessibilityService in the session user, enabled by the profile owner, captures the frame (`takeScreenshot`, API 30+); user 0 signs with `K_id` the typed preimage `"spare/screen/v1" ‖ lease_id ‖ validator_hotkey ‖ nonce ‖ SHA256(jpeg) ‖ foreground_package ‖ width ‖ height` (golden vector, Kotlin `Preimages` twin) |
| Renter action | `screenshot_proof{nonce}` returns the JPEG and the signature unchanged through host and gateway |
| Validator | The check page also shows the per-job code as large text or a QR code. The job asks for a proof with a fresh nonce and checks the signature against the verdict's identity SPKI, the `lease_id` and nonce, the browser package (system signing digest), width and height equal to the announced screen, and the code decoded from the image |
| Gateway (optional) | Samples proofs on ordinary leases |
| Limits | `FLAG_SECURE` windows render black; an always-on accessibility service is detectable by some apps; each TEE signature costs 20-60 ms; a leaked factory keybox (DT-6) still defeats it. Capture from a secondary user is to be verified on hardware first |

## 11. Timing profiles

| Setting | prod | testnet | demo (localnet, 0.25 s blocks) | test (fake chain) |
|---|---|---|---|---|
| ledger period / grace | 3600 s / 120 s | 600 s / 60 s | 60 s / 8 s | 2 s / 0.5 s |
| end receipt timeout | 15 s | 15 s | 5 s | 0.5 s |
| commit deadline | 600 s | 240 s | 20 s | 1.4 s |
| settlement / window | 2 / 24 periods | 2 / 36 | 1 / 10 | 1 / 5 |
| attestation period | 7200 blocks | 1800 blocks | 1200 blocks | 40 blocks |
| receipt interval | 60 s | 30 s | 5 s | 0.5 s |
| probe interval / timeout | 600 / 10 s | 300 / 10 s | 15 / 5 s | 1 / 0.5 s |
| hidden job per device | 86400 s | 3600 s | 90 s | 20 s |
| action timeout / provisioning | 15 / 30 s | 15 / 30 s | 8 / 16 s | 5 / 10 s |
| weights interval | 360 blocks | 360 blocks | 120 blocks | 8 blocks |
| buyback interval | 24 periods | 6 | 5 | 2 |
| demand window | 168 periods | 144 | 20 | 10 |
| reconnect grace / skew tol. | 30 s / 5 s | 30 s / 5 s | 10 s / 2 s | 1 s / 0.5 s |

Profiles per network: `mock` and `local` run any profile (default demo), `test` runs testnet (default) or
prod, `finney` only prod; `Settings` refuses other combinations. Testnet allows 3100 bytes of commitments per
hotkey per tempo, which a commitment every 60 s would overflow. Provisioning timeout =
`max(2 × action timeout, 10 s)` (`Timing.provision_timeout_s`); hosts give a session start 2 s less.
Validators wait 5 s past each of the gateway's waits (the provisioning timeout; an action's deadline plus 2 s; the
end-receipt timeout) and 2 s past the relay's, so the gateway's answer for a silent phone always arrives first. A
hidden job holds the phone 1 to 4 receipt intervals.
`Timing` validates itself (probe timeout ≤ interval, grace ≥ end-receipt timeout, commit deadline > grace,
settlement outlasts grace + deadline, hidden-job interval ≥ 4 × action timeout). Localnet bootstrap sets
`weights_set_rate_limit=0`, raises the commitment space and turns commit-reveal off except in one test.

## 12. Safety rails

- Fake rail, sim trust root, dev key URIs, simulated phones and `status_list="none"` are refused by
  `Settings` unless the network is `mock` or `local`.
- `allow_sim_root()` additionally refuses the sim root on any chain whose genesis is Finney's or testnet's.
- Every component (gateway, validator, miner host, bootstrap) checks the chain's genesis against its network
  right after connecting: `mock` and `local` refuse Finney's and testnet's genesis; `test` and `finney` require
  their own. Network `local` needs an explicit chain endpoint. `BittensorChain` decides MEV shielding after
  connecting: off only for `local` on a genesis that is not public.
- Any coldkey in `SPARE_FORBIDDEN_COLDKEYS` (local `.env`, never committed) is refused for every role,
  compared as public keys in any SS58 format, with `coldkeypub.txt` and with the coldkey that signs. A
  malformed entry is an error, and a wallet whose coldkey and `coldkeypub.txt` differ is refused.
- Scripts never print mnemonics; logs never contain serials, mnemonics or API keys.

## 13. Repository layout

```
src/spare/
  config.py            settings, profiles, component configs, guards
  obs.py               JSON logs, bounded Prometheus metrics
  protocol/            wire models (devices, attest, leases, receipts, ledger, hub, agent, renter, trust, status)
                       and the hidden-job check page texts (jobs)
  crypto/              canonical JSON, Merkle (RFC 6962), sr25519 and P-256 helpers
  attestation/         tolerant DER reader, chain + policy verifier, roots, status list, caches, sim CA + chains
  ledger/              leaf building, period files, receipt verification, commitment tracking, pseudonyms
  scoring/             pure scoring functions
  chain/               adapter + admin interfaces, keys, bittensor adapter/admin, fake chain + server
  net/                 btauth (signed HTTP and WebSocket upgrades), token buckets
  phones/              transport, agent client, sim agent + sim screen + SimPhone, adb phone
  gateway/             FastAPI app, lease service, billing + rails, refunds, hub, relay, ledger writer, buybacks, MCP
  miner/               host fleet, hub + probe links, device-set commitments, status endpoint
  validator/           probe server, bundle checks, probes, hidden jobs and their check page, ledger checks,
                       refund checks, weights, retention, status, loops
tests/                 unit, property, integration, localnet
android/               device-owner agent app (Kotlin, Gradle)
web/                   website (Next.js)
scripts/               bootstrap, local stack, demo renter
```

## 14. Persistence (SQLite in `Settings.state_dir(component)`, WAL, one writer per process)

Idempotent upserts on natural keys; scores are recomputed from tables, never accumulated in counters.

- **Gateway (schema 3):** accounts, api_keys (hash), balance_entries (append-only: credit, charge, refund),
  topups, reservations, leases (stop time and `stop_reason` persisted when the ending starts; indexes on
  `started_ms` and on `(ended_ms, billed_ms)` for the public stats, created on every open), receipts
  `(lease_id, seq)`, leaves, period_uptime and device_periods (the open periods' running up time and per-phone
  counts), available_sets (a closed period's rooted entries), period_headers `(period)`, commitments
  `(period → hash, block, status pending|committed|covered|retracted|failed)`, buyback_runs, buyback_burns
  `((run, hotkey) → amounts, status queued|pending|done|failed, submit_block, nonce, block, index)` (a done burn
  returns to pending when its finalized block does not hold it; meta `buyback_final_block` is the last block
  re-checked), buyback_owed, card_refunds, card_disputes, demand_events, gamma_links, stripe_events,
  device_keepers.
  Startup: end leases past the reconnect grace, finish endings with a persisted stop reason, end provisioning
  leases `GATEWAY_SHUTDOWN`, close every ended period in order and commit the newest; the buyback loop
  reconciles pending burns. Schemas 1 and 2 are migrated only without a closed period.
- **Validator (schema 5):** chain cursor, commitments `(period → hash, block, ts)`, device_set_commitments,
  buyback events `(block, idx)`, devices `(device_pub, miner_hotkey)` from proven announcements only (pruned
  after 3 attestation periods without a refresh), bundles (the work queue, pruned after 4 attestation periods),
  bundle verdicts `(device_pub, attest_period)` with their factory batch keys, kid_bindings, probes `(nonce)`,
  hidden-job leases `(lease_id → LeaseClosed JSON, seed, outcome)`, period files and verdicts, period_available
  `(period, device_pub, admitted_ms, leases, failures)`, leaf audits, withheld_audits, fraud evidence, scan_gaps,
  card_leases, card_adjustments and card_indexed (the refund index, §7), weight sets, and secrets in meta (the
  audit sample key). Schema 4 is migrated on open with nothing dropped; migrating from below schema 4 drops the
  stored period files and what was derived from them, so the ledger checks start over from the gateway's head.
  Retention, by age every ledger period (at most once a minute), counted back from the scoring window:

  | Data | Kept |
  |---|---|
  | snapshots, block timestamps, buyback events, gaps, commitment watch rows, weight sets | from one emission stride before the window's start block (the newest successful weight set always) |
  | period files, verdicts, available sets, audits, withheld audits, fraud evidence, `sp1` commitments | 2 × (window + settlement + 2) periods |
  | probes | the window (from the period before it) |
  | hidden jobs | 7 windows |
  | bundle verdicts, `sd1` commitments, `K_id` bindings | 64 attestation periods |
  | card lease index | 180 days |
  | stored bundles / announcements | 4 / 3 attestation periods (bundle service) |
- **Miner:** per phone the SimAgent key material (sim only), open leases with last receipt, outbox of
  `LeaseReady`, `ReceiptPush` and `LeaseEnded` until the gateway's `Ack`, device-set commitments.

## 15. Observability

`GET /healthz` (alive) and `GET /readyz` on the gateway (chain, ledger caught up, hub connected, `status_list`),
validators (chain caught up, gateway reachable, `loops`: no loop waiting for a restart, `chain_history`: no
unread block range) and the miner status port (chain, hub, phones, `attest`: the current or previous attestation
period done). `GET /metrics` in Prometheus text answers loopback clients only (403 otherwise) unless the
component's metrics token is set (`SPARE_GATEWAY__METRICS_TOKEN`, `SPARE_MINER__METRICS_TOKEN`,
`SPARE_VALIDATOR__METRICS_TOKEN`); then every client must send `Authorization: Bearer <token>` (constant-time
compare, 401 otherwise). Every metric keeps at most 1000 label combinations (the rest go to one `_overflow`
series), and host fault reasons are fixed codes (`unproven_announcement`, `early_expiry`, …). Logs are JSON lines
with `component, instance, event` and optional `lease_id, period, device_pub, miner_hotkey, reason`. Verdicts use
the shared enums `RejectReason` (including `rkp_required` and `factory_fanout`), `PeriodVerdict` (including
`unknown`), `ProbeOutcome`. The validator's surface also serves `GET /c/{token}` (§10 Hidden jobs).

Counters added in v1.2: `spare_gateway_lease_close_failures_total`, `spare_gateway_leaf_failures_total`,
`spare_gateway_period_build_failures_total`, `spare_gateway_receipts_stalled_total{action=warned|ended}`,
`spare_gateway_buybacks_total{outcome=done|unknown|unlocated|retracted|failed|no_price}` (`retracted` since
v1.3), commitment outcomes `covered` and `retracted`, `spare_validator_bundles_refused_total`,
`spare_validator_unproven_announcements_total` and `spare_validator_gamma_claims_total{result=ok|unchecked|fraud}`;
in v1.3: `spare_validator_scan_gaps_total` and `spare_validator_withheld_audits_total{kind=receipts|alloc}`. The
validator status shows per miner `uptime` (the admitted share of the gateway's up time, averaged over its
eligible devices), `burn_scales` and `usage_debt_uusd`, the flagged `factory_batches` and `ignored_adjustments`
(per reason); its `block` is the last block the chain scan saw (no chain read per request), and the document is
cached for 2 s. A hidden job's reason says when its check page was never loaded.
