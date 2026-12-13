# 00 — Principal-engineer critique of research briefs 01–06

> Brief 06 (website stack and house style) is not part of the public repository; the website it planned lives in
> `web/`. The proposal's HTML source named below is replaced by its submitted text, `docs/PROPOSAL.md`.

Written 8 Dec 2026 after reading all six briefs, the attestation prototype folder, `pyproject.toml`, the CP1 proposal text (`docs/spare_gdoc_v5.html`) and spot-checking the installed SDK in `.venv` (bittensor 11.3.7, mcp 2.3.0, fastapi 0.165.2, cryptography 51.0.1, httpx2 2.18.1 are installed). Nothing was installed and no wallet was touched.

## Summary

The briefs are strong on facts and weak on joins. Each one is internally careful, but they were written in parallel and disagree on the three things that hold the subnet together. They give different answers on who signs and commits the ledger. They describe three different buyback mechanisms. And they never settle where unused miner emission goes. One proposal claim is shown to be false by the briefs themselves: "self renting always loses money" (§1.1). Two gaps block implementation outright:

- How a home miner behind NAT is reached by the gateway and by validators.
- How a capped usage pool is expressed in weights. Weights always normalize to 1, so the cap needs a mechanism-split or burn design, not "leave it unspent".

The v1 demo is very achievable on localnet with simulated phones if it follows two rules. Every external dependency (chain, Android agent, payments) goes behind an interface with a real and a simulated implementation. Simulated phones differ from real ones **only** in their trust anchor.

---

## 1. Contradictions between briefs

| # | Topic | What the briefs say | Resolve to |
|---|---|---|---|
| 1.1 | **Self-renting** | Proposal: "usage rewards are capped at the day's buybacks … so self renting always loses money." 05 §4.3(d): with a 3× demand weight, a small self-renter on a scarce model can earn more than they paid, because the cap is on the **aggregate** pool and not on each receipt. Gamma (01 §5.3) burns **100%** of TAO revenue, so for TAO renters β = 1 and the hole is wider. | 05 is right. Add a **per-receipt ceiling**: usage reward for a session ≤ κ·β·price_paid, with r + κβ < 1. Demand weight only reallocates *within* that ceiling. Fix the proposal and site copy wording before publishing. |
| 1.2 | **Where unpaid emission goes** | 05 §4.1: "burn (owner UID) = 1 − usage − avail", copying Lium and Targon. 01 §0.4 and §9.3: emission sent to **owner hotkeys** now raises `MinerBurned` and **shrinks the subnet's TAO emission**. | 01 wins. Never weight the owner UID. See decision D2. |
| 1.3 | **Ledger commit: signer and call** | 01: legacy `Commitments.set_commitment` signed by the **owner hotkey**. It is free, takes ASCII `sp1\|hour\|root`, and the hotkey must be registered on the netuid. 04: a **dedicated gateway hotkey**, "not the owner's main hotkey", with the call left open. 05: `set_commitment_to` (channel API) from a "dedicated gateway hotkey". | `set_commitment` requires a registered hotkey, so a dedicated key costs a UID, pays the burn and can be pruned. `set_commitment_to` is **coldkey**-signed (01 §4b), so a hot gateway key cannot use it. Use two keys: the owner hotkey commits the roots, and a separate gateway **signing** key signs leaves and headers and is published in an owner-coldkey-signed trust message. See D4. |
| 1.4 | **Commitment payload size and format** | 05: "`Raw32` … Raw fields hold up to 512 bytes". 01 and the installed `intents/commitments.py:70`: `Raw0..Raw128`, and anything longer is `BigRaw` (≤ 512). 01 warns that binary payloads decode ambiguously; Chutes uses the `Sha256` variant. | Use ASCII under 128 bytes (01's format) **or** the typed `Sha256` variant. Never raw binary. 05's wording is imprecise; the fact itself is not disputed. |
| 1.5 | **How hours are chained** | 01: the previous root is a **leaf** of the next tree. 04: a separate `prev_header_hash` sits in a signed header and only the root is committed. | Use 04's header chain: it keeps the tree a pure function of the hour's records. Commit `H(header)` instead of the bare root, so the chain link is on chain too. |
| 1.6 | **Ledger leaf schema** | 04: one JCS JSON record per lease-hour segment, with no device signature. 05: the leaf includes `receipts_root` (device-signed receipts), `payment_ref_hash` and `renter_pseudonym_hash`, in "CBOR or JSON". | One schema in `spare/protocol`, JCS JSON. Use 04's fields plus 05's `receipts_root` and `payment_kind/payment_ref_hash`, plus a `kind` field for adjustment and refund leaves (negative). |
| 1.7 | **Device identity hash** | 02: `SHA-256("spare/device/v1"‖0‖manufacturer‖0‖model‖0‖serial)`, never IMEI. 05: `H(salt ‖ serial/IMEI ‖ verifiedBootKey)`. 04: `dev_<attestation-hash-prefix>`. | Use 02's formula. Adding the **verifiedBootKey** breaks dedupe: the same phone under another ROM or vbKey gets a new id. 02 also found an all-zero vbKey on a Pixel 9 Pro. A public "salt" adds nothing. The public ledger should carry a *different* pseudonym, `H("spare/devpub/v1" ‖ identity-key SPKI)`, never the serial hash (see 1.14). |
| 1.8 | **Persistent device key** | 02 §5.11 and 05 §4.3(a) need a long-lived hardware key that signs nonces and receipts. 03 §2.1's `attest()` **deletes** the key in `finally` (`removeKeyPair`). | Two keys (D5): a throwaway DO/KeyChain key for serial ID attestation, and a persistent AndroidKeyStore identity key in user 0 that signs receipts and nonces. |
| 1.9 | **Attestation challenge origin** | 02: derived from a block hash. It is publicly checkable, so one attestation serves every validator. 03: "challenge from validator via host". Proposal: "Each phone signs a fresh validator challenge every day". | 02 for the daily attestation bundle. Per-validator freshness comes from cheap nonce signatures by the identity key, with no new keygen (D6). |
| 1.10 | **TAO payment and buyback mechanism** | 01: gamma (`MintGamma` buys and burns alpha atomically; the gateway reads `gamma_spent`), plus `StakeBurn` (`add_stake_burn`) for card revenue. 04: scan `Balances.Transfer` to a deposit address, link the sender coldkey or a remark memo, and keep a hot refund wallet. 05: copy the Chutes autostaker, chunked `add_stake` via `MevShield.submit_encrypted`, then `burn_alpha`. | Gamma for TAO, `StakeBurn(shielded=True)` for card revenue (D3). That leaves exactly two on-chain event types for validators to sum: `GammaMinted` and `AddStakeBurn`. Transfer scanning becomes the fallback only if the localnet gamma oracle path fails. |
| 1.11 | **Hidden test jobs vs the `synthetic` flag** | 04: the ledger record has `synthetic`, kept private, so **the gateway knows** which sessions are tests. 05 and the proposal: validators rent through ordinary public accounts that the gateway cannot tell apart. | They cannot both be true. The gateway must not know. Drop `synthetic` from the gateway DB. Each validator keeps its own list of test lease ids. |
| 1.12 | **Screen path and who decodes** | 03: the miner host decodes H.264 and serves JPEG at 2–5 fps. 04: the gateway relays and does not decode, with JPEG WebSocket frames. 06: the gateway relays **H.264** to the browser (WebCodecs, Tango packages). | Both, by consumer: the host produces JPEG for MCP `screenshot`, and raw H.264 access units are relayed unchanged for the console. The gateway never decodes (D9). |
| 1.13 | **API names** | 04: `/v1/leases`, `rent_device`, `list_elements`, `release_device`. 06: `/v1/sessions`, `rent_phone`, `ui_tree`, `release_phone`. | Use 04's names. 04 is the API brief and its tool set is the more complete one. 06's docs must take them from the generated OpenAPI and tool list, not from memory. |
| 1.14 | **"Serial kept only as a hash"** | Proposal and 02 §7. But the attestation leaf cert carries `attestationIdSerial` (tag 713) **in clear ASCII**. Every party that receives the chain sees the raw serial. | Attestation bundles go only to permit-holding validators over btauth. They are never published, never in the ledger, and never on the website. Reword the claim to "only validators see the serial; it is stored as a hash". |
| 1.15 | **Camera and hardware tests** | 03 §4.1 disables camera and mic **globally** (miner privacy). 02 §7 wants hidden jobs that "exercise real hardware (camera, sensors, SIM/radio, GPU)". 04 offers `has_sim` filters and SIM offers. Proposal: no SIM at launch. | v1: camera, mic and SIM are off. Hidden jobs use sensors (accelerometer noise, light), GPU timing, network egress and timing only. Remove `has_sim` from v1. |
| 1.16 | **Location** | 03: location off in the renter user (`DISALLOW_CONFIG_LOCATION`). 04: a `set_location` mock-location tool. | Mock location needs a "mock location app" chosen in Developer options, which a non-admin user cannot open. Drop `set_location` from v1. |
| 1.17 | **Appium** | The proposal promises "a standard Appium endpoint" for teams leaving Firebase. 03 defers Appium to v2. 06 has an Appium docs page. | Not in v1 or the 22 Dec demo. Do not publish the docs page until Appium exists. |
| 1.18 | **Reliability numbers on the site** | 06's `/network` reads per-miner `reliability` from the **gateway**. But reliability is a **validator** measurement (05 §4.3e), and the gateway's view would be the owner's opinion. | The site shows chain incentive per UID plus validator-published scores, from a public read-only validator endpoint. Gateway stats cover supply and minutes only. |
| 1.19 | **Pinned dependencies** | `pyproject.toml`: `mcp>=1.10`, `pyasn1`/`pyasn1-modules`, `httpx`, `bittensor==11.3.7`. 04: `mcp>=2.3,<3` (2.x is a breaking change, and the SDK uses `httpx2`). 02: no pyasn1, use the hand-written DER reader. 01: pin 11.3.8. | Edit `pyproject.toml`: `mcp>=2.3,<3`, `bittensor==11.3.8`, drop pyasn1*, add `httpx2`. Note that the project `.venv` is Python **3.12**, while 01 suggests 3.14. 3.12 is fine; do not churn it. |
| 1.20 | **Renter pseudonym window** | 04: `HMAC(pepper, renter ‖ day)` rotates daily. 05 §4.4: demand caps each renter's contribution over a 7-day average. | Validators cannot cap per renter across days with a daily pseudonym. Make the window 7 days (`‖ iso_week`), or have the gateway publish per-renter-capped demand aggregates inside the hourly file. |
| 1.21 | **Gateway-down availability path** | 05 §4.6: validators probe the miner's rack controller **directly** with btauth. 03 and 04 assume every renter path goes through the gateway, and nobody designs the inbound miner endpoint. | See missing item 3.1 and decision D8. |

Minor issues:
- 03 says IMEI is "radio-bound / not useful without SIM". IMEI exists without a SIM. The real reason not to use it is 02's brute-force and privacy argument.
- 06 uses "1,284 phones online in 23 countries" as example copy. It must never ship as a literal.

---

## 2. Claims that look unverified, outdated or wrong, and how to check them

Ordered by how much depends on each one.

| Claim (brief) | Why doubt it | How to check (cheapest first) |
|---|---|---|
| **AttestationApplicationId contains the Spare agent's package and signing cert** (02 §5.10) | **Probably wrong on the DO path.** `DevicePolicyManager.generateKeyPair` has **KeyChain** generate the key, and KeyChain runs as the system uid. The attested app id is then likely the system uid's package list, not `network.spare.agent`. 02's fixtures come from ordinary app keys. | Read AOSP `KeyChainService.generateKeyPair` and `DevicePolicyManagerService.generateKeyPair` for the uid used. Confirm on the first real phone. The two-key design (D5) removes the dependency either way: the app's own AndroidKeyStore key carries the agent app id. |
| Gamma works on localnet: TAO/USD oracle via `sudo_set_tao_usd_price_oracle` + `feed_tao_usd_price` (01 §5.3, UNVERIFIED) | The whole TAO rail (D3) rests on it. `mint_gamma` also takes `min_amount_out` and `daily_spend_cap` (installed `calls.py:363`), which 01 does not mention. | Spike script on localnet: set oracle, feed price, `MintGamma`, `SpendGamma`, read `gamma_spent` at a finalized block, decode the `GammaMinted` event. Half a day. |
| Burn-slot alpha does not count toward `MinerBurned` (01 §9 open question) | D2 depends on it. | Read `MinerBurned` writes in `pallets/subtensor/src` (storage exists in installed `_generated/storage.py:216`). Then on localnet, set weights to the owner UID versus using the burn slot, and read `MinerBurned`. |
| Mechanism emission split is owner-settable once per 7,200 blocks; 2 mechanisms by default (01 §9.5) | D2 uses the split as the daily cap lever. | Find the extrinsic name in `_generated/calls.py` (`sudo_set_mechanism_emission_split` or similar) and its rate-limit storage; exercise it on localnet. |
| drand commit-reveal and MEV-shielded `BurnedRegister` work on a single-node localnet in OrbStack (01 §8) | drand needs internet. Shielded calls need a `NextKey`. | Run 01's dev loop once with commit-reveal on. If it fails, unit tests use `commit_reveal_weights_enabled=False` and one integration test runs on testnet. |
| `SubnetBuybackRateLimitExceeded` enforcement (01 §5.1) | Could block daily buyback batching. | grep the runtime; then call `StakeBurn` twice in one block on localnet. |
| `Commitments.set_commitment`: free, ~31 writes per tempo, refused when the owner sets a mech0/ch0 burn (01 §4) | 04 and 05 both flag commit-burn storage as unknown. | Read `CommitBurnConfig` and `MaxSpace` live on testnet. On localnet, write 30 commitments in one tempo. Fast blocks make a tempo 90 s, so on the demo profile the ledger period must be ≥ 1 per tempo budget. |
| Alice is sudo on localnet (01 §7) | Dev-chain convention, not executed. | First line of the spike script: `Sudo.key` storage read. |
| `client._substrate.events()` field shapes (01, 04) | A private attribute. Shapes differ between `ScaleObj` and dict. | Decode one block on localnet, pin a fixture, and wrap it in a single `chain/events.py` adapter. |
| `System.Remarked` carries `{sender, hash}` (04 §4.2) | Standard frame_system, but not seen on Subtensor. | Only matters if the transfer-scan fallback is used. Defer. |
| Play Integrity `MEETS_DEVICE_INTEGRITY` holds inside a DO-created **ephemeral secondary user** with `LEAVE_ALL_SYSTEM_APPS_ENABLED` | **Not covered by any brief, yet it is the proposal's core value claim** ("apps like Uber and Stripe check Google's device integrity verdict"). DO-managed devices and non-primary users may get different verdicts or different Play Store behaviour. | Day 1 on the first real Pixel: install a Play Integrity test app in the renter user and read the verdict. If it fails, the value proposition changes, so this goes first. |
| VPN private-range routes override the directly connected Wi-Fi subnet for user-N UIDs; DNS works with global private DNS (03 §5) | Android policy routing is subtle. | Device test (03 §10.2). **The Android Emulator supports DO, multi-user and VpnService**, so it can be tested there before phones arrive. |
| User create, switch and remove latency of 2–6 s / 3–10 s (03 §3.4) | An estimate. | Emulator gives a lower bound. Pixel gives the real figure. |
| scrcpy-server 5.0.1 wire format (session packets, 12-byte media header) (03 §6.2) | 03 itself notes `doc/develop.md` still shows 4.0. | Pull the release, run against the emulator, and parse the packets in a test. Pin the server jar by sha256. |
| Tango `@yume-chan/scrcpy` 2.3.0 / decoder 2.5.3 work with our packet shape (06 §8) | Tango versions track specific scrcpy option sets. | We re-frame packets in the gateway, so only the **decoder** matters. Feed it Annex-B units captured from the emulator in a browser test. |
| RKP attestation keys "are per app" (02 §7) | Contradicts 02's own dedupe signal: "same RKP cert[1] key under two hotkeys = same phone". | Keep cert[1] reuse as a soft flag only, never a reject, until fleet data exists. |
| Claude Code MCP limits (`MAX_MCP_OUTPUT_TOKENS=25000`, "v2.1.283") and `claude mcp add --header` syntax (04, 06) | Changes often. | Check the current Claude Code docs when writing the docs page; test with the real CLI against the local gateway. |
| Stripe API version `2026-11-18.endive`, `ui_mode: "hosted_page"`, `HTTPXClient` using httpx2 (04 §4.1) | Names shift between versions. | Not needed for the v1 demo (fake payment provider). Check against stripe-python 17.1 source when wiring test mode. |
| Next 16 Route Handler `revalidate` semantics (06 §6) | 06 flags it itself. | `next build` output shows whether the route is static, ISR or dynamic. |
| Proposal market facts used as site copy (Google $5→$12/h in April 2027, Firebase Test Lab closing 30 Sep 2027, Gemini, Gartner −25%) | No brief re-verified them, and the site repeats them. | Re-open each source link in the proposal before the landing page ships; keep a `sources.md` with access dates. |
| Lium, Chutes and Targon details (05) | Read from repos on 8 Dec; they inform design, not code. | No action. |

---

## 3. Missing information that blocks implementation

**3.1 Miner reachability (network topology).**
- Home miners sit behind NAT. 01 has miners `ServeAxon` an ip:port, which assumes they can accept inbound connections.
- Nobody specifies how the gateway reaches a phone for a renter session, or at what bandwidth. H.264 at 4 Mb/s × 1,000 phones is 4 Gb/s through the owner.
- Nobody specifies how validators reach miners when the gateway is down.
- Blocks: the miner host, the gateway's device registry and the relay. Proposed answer in D8.

**3.2 Money flow to miners.**
- Do miners receive a cash share `r` of card revenue (Lium pays 95%), or only emissions?
- The proposal's "$130/month per phone" equals gross revenue at 3¢ × 10% use. That only works if miners get ~100% of revenue in cash *or* emissions are worth that much, and the proposal also says "most of what renters pay buys back the token".
- β (the buyback fraction for card revenue) is never fixed. With gamma, β = 1 for TAO by construction.
- Blocks: the scorer, the κ ceiling and the economics copy.

**3.3 Turning the cap into weights.** Yuma normalizes every weight row, so "unspent" usage weight cannot exist; it must land on some UID. Emission-vector burn plus recycle is limited to ≤ 0.33 and the miner slot to ≥ 0.33. A day with tiny buybacks therefore cannot burn the excess. Blocks: the validator's weight writer. See D2.

**3.4 Hidden-job specification.** No brief defines any of these:
- What a test job does on the phone.
- How the validator decides pass or fail.
- How it is made indistinguishable from paid work. A validator APK installed on every test is itself a fingerprint.
- How validators target **specific miners** when `list_devices` deliberately hides miner identity.
- How validators fund accounts without the funding trail (a TAO deposit from a known validator coldkey, a gamma deposit hotkey) revealing them to the gateway.
- The budget. At 1,000 phones × 1 test/day × 3 min × 3¢, each validator pays about $90 a day.

Blocks: the validator.

**3.5 Allocation fairness.** The gateway decides which phone serves each renter, and that decides who earns usage pay. Nothing lets validators check that allocation is not rigged toward the owner's friends. Minimum v1: a published, deterministic allocation rule (cheapest matching, then longest idle, ties broken by `H(lease_id ‖ device_pub)`) and an hourly published "available set" snapshot inside the ledger file, so a validator can recompute a sample.

**3.6 Wire protocols.** No schemas exist for:
- host ↔ agent (ops listed in 03 §7, no message shapes)
- miner ↔ gateway (session start and stop, frame relay, input)
- validator ↔ miner (attestation bundle fetch, liveness nonce)
- receipts
- the ledger file format and its URL layout

05 rightly says to make them a versioned package with a committed JSON-Schema snapshot. Blocks parallel work.

**3.7 Time constants and the demo profile.** Real values are a ledger hour of 3,600 s, settlement delay of 24–48 h, daily attestation, a 7-day demand window and tempo 360 × 12 s. On a fast-block localnet (0.25 s blocks) a demo would show nothing for a day. Every period must be a config value with a `demo` profile:
- ledger period 60 s
- settlement 2 periods
- attestation every 5 min
- tempo set by sudo

Nobody has specified this.

**3.8 Simulated-phone contract.** No brief defines what a simulated phone must emulate to exercise production code paths. See §5.

**3.9 Keys and trust anchors.** Undefined so far:
- The agent's release signing cert digest, needed for attestationApplicationId.
- The owner trust-message format and the place it is published.
- Who holds the owner hotkey on the gateway host.
- How validators learn the gateway signing key.
- The `version_key` policy.

**3.10 Renter Google accounts and abuse policy.** Can a renter sign into a Google account inside the ephemeral user (Play Store, Play Integrity)? If yes, mass Google account creation is the obvious abuse, and it is banned in the copy but not prevented in code. If no (`DISALLOW_MODIFY_ACCOUNTS`), many apps cannot be installed from Play. A product decision is needed; it changes the PO policy set.

**3.11 Refunds, chargebacks and settlement.** 04 writes negative balance entries. 05 wants negative leaves before payout. The leaf `kind`, how a refund in hour H+30 adjusts the miner pay of hour H, and the settlement window that makes this possible are not designed.

**3.12 Website inputs.** The logo pick, the domain and the Vercel project name. The source of validator-published stats (1.18) is also unset. These do not block the build, but they block the deploy.

---

## 4. The 10 most important technical decisions

### D1. Consensus and validator topology
Options:
- (a) **Null consensus**, with the owner as the only weight-setter. Simple, but one key controls emission and the seat can be lost to a bigger staker.
- (b) **Yuma3** with several independent validators, each running hidden jobs.
- (c) Lium-style: one validator, the others copy an endpoint.

**Recommendation: (b).** Commit-reveal on in production. The scorer must be a **pure deterministic function** of public inputs: the ledger files, chain buyback events, attestation verdicts, and that validator's own test results. Honest validators then agree closely and vtrust stays high. The localnet demo runs the owner validator plus a second independent validator, which proves the protocol is not single-validator. Never build (c).

### D2. Turning "usage pool capped at buybacks" into weights without paying the owner UID
Options:
- (a) Remainder to the owner UID, as Lium and Targon do. Rejected: the `MinerBurned` penalty.
- (b) Two mechanisms: mech0 is usage, mech1 is availability. **The owner sets the mech0/mech1 emission split once a day** (01: changeable once per 7,200 blocks, about a day) from a deterministic formula over the previous day's on-chain buybacks. Inside each mechanism, weights normalize purely by the score. Validators check the split against the formula and report any deviation publicly.
- (c) Use the emission-vector burn slot as the slack. It is capped at 0.33, so it cannot absorb a large shortfall alone.
- (d) Weight a "sink" UID with an unspendable coldkey. This games the rule and may be closed.

**Recommendation: (b) + (c).** A static burn slot (e.g. 0.15) acts as the floor of burned emission. The daily mech split implements the cap, and the excess flows to verified standby phones in mech1. Inside mech0, apply 05's **per-receipt ceiling κ** (default κ = 1, β = 0.8 for cards, β = 1 for gamma) and a u16 eligibility floor for verified phones (05 §4.1.4).
- Precondition: verify the `MinerBurned` and mech-split semantics on localnet in week 1. If the split extrinsic is not as described, fall back to a single mechanism. Usage weights are then computed as `min(usage_score, cap)` and the slack goes to availability scores pro rata, which is the same economics in one vector.
- Make the scorer output `(usage_vector, availability_vector, cap_fraction)` so either chain mapping works without touching scoring.

### D3. TAO payment rail and buybacks
Options:
- (a) gamma (`MintGamma`/`SpendGamma`, `gamma_spent`)
- (b) deposit-address transfer scanning with linked coldkeys and remarks, plus a hot refund wallet
- (c) Chutes-style chunked `add_stake` + `burn_alpha`

**Recommendation:**
- TAO renters use (a). Every TAO rental is an atomic buy-and-burn, there is no hot wallet and no per-deposit attribution problem, and validators can read `GammaMinted` and `gamma_spent` from chain.
- Card revenue uses `bt.StakeBurn(..., shielded=True)` from **one published buyback coldkey**, in random chunks under a slippage limit (05's autostaker idea, but with the native atomic extrinsic).
- Validators sum exactly two event types (`GammaMinted` + `AddStakeBurn` from that coldkey) per UTC day.
- Keep (b) behind the same `PaymentRail` interface as a fallback only. Note for the economics copy: gamma burns 100% of TAO revenue, so the owner earns no TAO from TAO renters.

### D4. Ledger signing, commitment and keys
**Recommendation:**
- A separate gateway **signing key** (sr25519, hot) signs each leaf and each hour header.
- The **owner hotkey**, which is registered and needs no extra UID, commits `sp1|<period>|<hex(H(header))>` to `Commitments.set_commitment` once per period. The format is ASCII and under 128 bytes.
- The **owner coldkey** signs, offline, a trust message `spare-trust:gateway_key:<ss58>:<rev>`, in the Lium validator_trust style. It is published in the repo and served by the gateway, and validators verify it against `SubtensorModule.SubnetOwner`.
- Tree: RFC 6962 SHA-256 (04). Hours are chained in a signed header (04), with sr25519 over `SHA256(header)`.
- Validators **refuse to pay** usage for a period whose root is missing, mismatched or unchained, and send it to slack (05: Chutes' unenforced commitments). The test suite must assert this; it is the one check most likely to be "temporarily" disabled.
- The owner hotkey on the gateway host can commit, serve, and set the service URL, but cannot move funds. That is an acceptable risk for v1.

### D5. Device identity and on-phone keys
**Recommendation: two hardware keys per phone.**
1. **Identity key** `K_id`: AndroidKeyStore, generated by the agent in user 0 (StrongBox if available, else TEE). EC P-256, PURPOSE_SIGN, `setDevicePropertiesAttestationIncluded(true)`. It persists. Its attestation chain carries the agent's own app id and signing-cert digest. It signs every receipt, liveness nonce and session heartbeat.
2. **Serial key** `K_ser`: `dpm.generateKeyPair(..., ID_TYPE_BASE_INFO|ID_TYPE_SERIAL)` with challenge `= SHA256(block_challenge ‖ SPKI(K_id))`, then deleted. Its chain proves the serial and binds it to `K_id`: both are produced by the same attested, locked, Verified OS.

Then:
- `device_id = SHA256("spare/device/v1"‖0‖manufacturer‖0‖model‖0‖serial)` is used **privately** by validators for dedupe.
- `device_pub = SHA256("spare/devpub/v1"‖SPKI(K_id))` is the public pseudonym in the ledger and on the site.
- Dedupe keeper: the earliest block in which `device_pub` appears in the miner's committed device-set root, then the lowest UID. This is deterministic and never first-seen (05).
- A phone without ID-attestation support goes in a lower tier or is excluded (02 §7).

### D6. Attestation freshness
**Recommendation:**
- Once per attestation period (daily in prod, 5 min in demo), the miner produces a **bundle** per phone: both chains, with the challenge derived from the block hash at height h (02 §5.8), plus the requested ID flags folded into the preimage.
- Any permit-holding validator fetches the bundle over btauth (never public, see 1.14) and verifies it **as of h** (RKP expiry, 02 §5.4).
- Between bundles, each validator sends its own random nonce, which `K_id` signs in under 2 s. That is cheap, per validator, and proves the phone is live right now without keygen.
- Revocation is re-checked against stored chain serials on every `/attestation/status` refresh. A stale list older than 72 h stops new admissions.

### D7. Verifying usage claims
**Recommendation:** adopt 05 §4.3's five layers, made concrete.
- The agent signs a receipt with `K_id` at session start, every 60 s (demo: 5 s) and at the end: `"spare-receipt/1" ‖ lease_id ‖ device_pub ‖ miner_hk ‖ seq ‖ t ‖ gateway_nonce`.
- The gateway includes `receipts_root` in the leaf.
- Validators verify every receipt signature for sampled leaves (all leaves in demo). They check their own test leases byte-for-byte, and that each period's TAO-paid total ≤ the `gamma_spent` delta.
- Usage pay for a day ≤ that day's on-chain buybacks (D2), and each session ≤ κ·β·price.
- The gateway never learns which leases are tests (1.11).
- Billable minutes = the minimum of gateway-metered and receipt-covered minutes.

### D8. Network topology (miner ↔ gateway ↔ validator)
Options:
- (a) Miners expose inbound endpoints (axon ip:port). This fails behind home NAT.
- (b) **The miner host dials out** to the gateway with one persistent, btauth-authenticated WebSocket (Chutes-style), multiplexing control, receipts and video per phone.
- (c) WebRTC or a TURN mesh.

**Recommendation: (b) for v1.**
- The gateway relays sessions. It relays H.264 untouched and never decodes.
- Validators reach miners **through the gateway relay** for hidden jobs (they must look like renters anyway). For attestation bundles and liveness nonces, they use the miner's optional public btauth endpoint if it is served, or else a gateway-mirrored path.
- Bundles and nonce signatures are self-authenticating, so a relaying gateway can only **withhold**, not forge. Withholding is visible to every validator and is treated as gateway fault, not miner fault.
- Plan for a regional relay tier in v2 when bandwidth matters.

### D9. Renter API surface and screen transport
**Recommendation:**
- Adopt 04 wholesale: lease handles, the tool names, JPEG ≤ 1024 px with a coordinate-mapping text, integer µUSD, reservations, `mcp>=2.3,<3` stateless mounted at root.
- The miner host produces JPEG snapshots from its decoded latest frame, because the host has the decoder and the gateway should not.
- The console gets the H.264 relay with a 1-byte type + 8-byte pts framing defined in `spare/protocol`.
- MCP and REST are thin wrappers over one `LeaseService`.
- Generate the docs' API and tool tables from code (OpenAPI plus the MCP tool list) so 1.13 cannot recur.

### D10. Repo shape, language and simulation boundary
**Recommendation:**
- Keep the existing single Python package `src/spare` (hatch) with subpackages: `protocol`, `ledger`, `attestation`, `chain`, `scoring`, `gateway`, `validator`, `miner`, `sim`.
- One package is faster to build and test than 05's multi-package uv workspace. Split later if images get heavy.
- `agent-android/` is a separate Gradle project. `web/` is Next 16 as in 06.
- Every external boundary is an interface with a real and a sim implementation:

| Interface | Real implementation | Sim / fake implementation |
|---|---|---|
| `ChainAdapter` | localnet, testnet, finney | in-memory fake |
| `PhoneTransport` | adb + scrcpy + agent socket | `SimPhone` |
| `PaymentRail` | gamma, Stripe | fake |
| `TrustAnchors` | Google SPKI pins | sim root, **refused unless `network in {local, mock}`**, enforced in code and tested |

---

## 5. Riskiest parts, and how v1 de-risks them on localnet with simulated phones

The guiding rule: **a simulated phone must be indistinguishable from a real one to every component except the trust-anchor check.** It speaks the real host↔agent protocol, produces structurally real attestation chains (02's `fakechain.py`, which is byte-identical in shape to Pixel chains) under a sim root, signs receipts with a software P-256 `K_id`, and renders a screen that reacts to input. The miner host, gateway, validator, ledger and scorer then run **unchanged production code**. Swapping in a Pixel changes only `PhoneTransport=adb` and `TrustAnchors=google`.

| Risk | Why it is risky | v1 de-risking |
|---|---|---|
| **R1. Chain integration surprises** (gamma oracle, drand on localnet, MEV shield, `MinerBurned`, mech split, commitment budget) | Each is unverified (§2). One failure reshapes D2 or D3. Docker/OrbStack is not running. The memory notes say the Mac's disk is nearly full (01 says 35 GiB free). The image pull needs network. | Day 1: one **chain spike script** that runs each unverified call on `subtensor-localnet:v498` and prints pass/fail. Every chain call lives in `chain/` behind `ChainAdapter`, with an in-memory fake for unit tests. Commit-reveal is off in unit tests and on in one integration test. Pin the image by digest. Check free disk before pulling. |
| **R2. Economics bugs** (cap, κ ceiling, demand weight, slack routing) | Bugs here are exploited for money and are hard to see in a demo. | `scoring/` is pure functions with **Hypothesis property tests**: weights sum to 1; usage pay ≤ buybacks; for any self-renter, reward ≤ κβ·spend < spend; dedupe is deterministic under permutation; a missing root zeroes usage. Demand weight max 1.5× behind a config, shadow-logged (05). |
| **R3. Ledger determinism** | Validators must recompute byte-identical roots; floats, key order or Unicode differences break consensus. | One `ledger/` module shared by gateway and validator. RFC 6962 test vectors. Golden JCS vectors committed. Integers and ASCII only in leaves. A test that a validator rejects a tampered leaf, a skipped hour and a wrong prev-hash. |
| **R4. Attestation verifier** (false rejects of real phones, false accepts of fakes) | Real phone diversity is unknown. A strict parser bricks genuine phones; a lax one admits keyboxes. | Port 02's prototype as is (tolerant DER reader). Vendor Google's testdata chains as frozen-clock golden fixtures. Synthetic negative cases from `fakechain.py`. Hypothesis fuzzing on the DER reader with size and element caps. Shadow → enforce flags per policy rule (05 §4.1.3) so a bad rule can be relaxed without a release. |
| **R5. Sim root leaking into production** | A test trust anchor accepted on finney would let anyone mint "phones". | The sim root is loaded only when `network ∈ {local, mock}` **and** the chain genesis hash is not finney's or testnet's. A test asserts that the validator refuses to start with sim anchors on finney config. Sim bundles carry `attestationSecurityLevel=1` but chain to the sim root, so they fail `UNTRUSTED_ROOT` everywhere else. |
| **R6. Android agent unknowns** (DO path, KeyChain app id, user switching, VPN, scrcpy) | No phones before the 22 Dec target, and the agent cannot be proven without hardware. | Build the APK and run its JVM unit tests in CI. **Use the Android Emulator** (it supports device owner, multiple users, VpnService and scrcpy) to test everything except hardware trust. The emulator's software-root chain is accepted only in a `local-emulator` trust profile. That turns 03's open items 1–4 into automated tests before any phone arrives. On the first real Pixel, run the Play Integrity check (§2) first, then serial ID attestation and KeyChain app id. Installing JDK, SDK and emulator is roughly 3–6 GB: check the disk, and it needs the user's go-ahead because installs are outside this brief's scope. |
| **R7. Hidden jobs that are not hidden** | A fingerprintable test (same APK, same script, a known funding source) lets miners pass tests and fail customers. | v1 test jobs use only the public tool surface: open URL, tap the element with text X, read a nonce the validator's own web page rendered, timing checks. Scripts are randomized per job from a seed. Validators use ordinary renter accounts through the gateway. In the demo, each validator's account is funded by the fake rail. On mainnet, funding linkability is an accepted, documented risk for v1. |
| **R8. Gateway as a single point of trust and failure** | The owner both sells and meters. An outage zeroes usage pay. | D4 (refuse unrooted periods), D7 (device-cosigned receipts and self-checks) and D8 (self-authenticating bundles). The availability pool is paid from validator-side liveness checks even when the gateway is down. A demo scenario kills the gateway mid-period and shows validators zeroing that period's usage and continuing availability pay. |
| **R9. Streaming performance** | H.264 relay, JPEG encode on the host, and WebCodecs in the browser are all unmeasured. | The sim phone emits a real H.264 stream (PyAV encoding its rendered frames) so the relay and the browser decoder are exercised end to end without a phone. Fall back to JPEG frames over the same WebSocket if WebCodecs is unsupported. Measure tap-to-pixel latency in the demo and log it. |
| **R10. MCP and SDK churn** | mcp 2.x is young, and bittensor 11 moves weekly. | Pin exact versions. A CI smoke test boots the gateway and drives `rent → screenshot → tap → release` with the official MCP client (04 §1.6) against sim phones. One adapter module per private SDK attribute (`_substrate`). |
| **R11. Time scale** | Real periods are hours or days, which would leave the demo empty. | A `profile=demo` config (§3.7): 60 s ledger period, 2-period settlement, 5 min attestation, sudo-set short tempo. The same code runs with `profile=prod`. |

**Suggested v1 demo script (all on one Mac, no phones):**
1. Start localnet and register the subnet: netuid 2, start call, gamma enabled, oracle fed.
2. Register 1 owner, 2 validators and 3 miners (one dishonest).
3. Each miner host runs 2–4 `SimPhone`s through the real `PhoneTransport` protocol. The dishonest miner runs one cloned phone (same serial under two hotkeys), one emulator-rooted fake (untrusted root) and one phone that drops 30% of sessions.
4. The gateway lists offers. An MCP client (Claude Code) mints gamma, rents, takes a screenshot, taps, types and releases.
5. Each period, the ledger root is committed on chain.
6. Validators verify bundles, run hidden jobs, check receipts and roots, compute the D2 split, and set weights.
7. The `/network` page and the console show it live.
8. Expected result: the honest miners earn; the clone, the fake and the unreliable phone get nothing from usage; killing the gateway zeroes one period's usage pay.

**Week-1 verification spikes, in order:**
1. Localnet chain spike (R1).
2. `MinerBurned` and mech-split semantics (D2).
3. Gamma end to end (D3).
4. Emulator: DO, user switching, VPN and scrcpy (R6).
5. First real phone: Play Integrity in the renter user, then serial ID attestation, then the KeyChain app id (§2, rows 1 and 10).
