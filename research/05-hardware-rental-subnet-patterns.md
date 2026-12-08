# 05: Lessons from existing hardware and compute rental subnets

Research brief for Spare. For internal engineering only. Written 8 Dec 2026.

Every fact below was read from source or docs on 8 Dec 2026. The source and its date are given next to each fact. "Unverified" marks anything I could not confirm from a primary source.

## 0. Sources read, and what state they were in

| Project | Repo read (HEAD date) | Notes |
|---|---|---|
| Lium / SN51 | `Datura-ai/lium-io` (`Datura-ai/compute-subnet` now redirects here), pushed 2026-12-08 | Monorepo: `neurons/validators`, `neurons/miners`, `neurons/executor`, `datura/`, `lium_protocol/`, `watchtower/` |
| Lium auditor | `Datura-ai/sn51-auditor`, pushed 2026-04-12 | 82-line script |
| Chutes / SN64 | `chutesai/chutes-api` (**archived** 2026-09-03, the last public snapshot), `chutesai/chutes-audit` (2026-09-14), `chutesai/chutes-miner` (2026-12-06) | `rayonlabs/*` now redirects to `chutesai/*` |
| Targon / SN4 | `manifold-inc/targon`, pushed 2026-12-05 | Rewritten in Go. Miners run TargonOS. Validators call the owner's "tower" service |
| Subnet template | `opentensor/...` redirects to `RaoFoundation/bittensor-subnet-template`, **archived** 2026-07-10 | Deprecation notice: "superseded by Bittensor 11"; the v10 Axon/Dendrite/Synapse stack was removed |
| Bittensor SDK | PyPI `bittensor` latest is **11.3.8** (2026-12-03). Source read from a local install of 11.3.7 | Lium still pins `bittensor==10.5.0` (`neurons/validators/pyproject.toml`). Targon's `weights-api` uses the v10-style `bt.AsyncSubtensor` |
| SN27 (Neural Internet) | `neuralinternet/SN27` returns 404 (private or removed). Docs read at `neuralinternet/docs` (2025-12-11) | Only background on hashcat proof-of-work |

## 1. Architecture of each subnet

### 1.1 Lium (SN51): the owner runs the only validator and brokers the rentals

There are three tiers (README, 2026-12-08):

- **Executor**, called a "node" in the docs (`neurons/executor`). It runs on each GPU host. The validator gets in over **SSH**, with a key that the miner installs. Renter pods run under **Sysbox** (`sysbox-runc`). A TDX confidential-VM variant lives in `dstacktee/`.
- **Miner**, called a "provider coordinator" (`neurons/miners`). It runs on a small CPU box, or Lium hosts it as the "Central Provider Server". It holds the hotkey, lists the executors to the validator, and installs the validator's SSH key on them.
- **Validator** (`neurons/validators`). Every 15 minutes it asks each miner for its nodes and checks each node over SSH: hardware, GPU, network, ports and Sysbox. It **creates and removes renter pods for the platform**, reports to the platform over a WebSocket (`lium_protocol`), and sets weights.

How rentals are brokered:
- The owner's platform (lium.io) sells the rentals.
- It drives the validator over a versioned WebSocket protocol. `lium_protocol` v2.19.0 has 30 validator→backend message types and 20 backend→validator types.
- Pod creation goes platform → validator → executor over SSH.
- Renters SSH directly into the pod.

How money flows:
- The renter pays the provider's own per-GPU-hour price.
- The platform pays the provider's share to their coldkey once a day.
- Per the penalties doc, the provider keeps 95% of the rental price.

**Decentralization is gone in practice.**
- README, 2026-12-08: "Subnet 51 has one validator, operated by the Lium team." It also says: "Nodes accept checks only from the validator hotkeys compiled into the node image, so a second copy of `neurons/validators` cannot check nodes on mainnet."
- Other validators run `sn51-auditor`. That script GETs `https://lium.io/api/latest-set-weights` and sets those exact uids and weights on chain. Its own README puts "auditing" in scare quotes.
- **So in SN51 a validator copies the owner's weights. Nothing is audited.**

How a node decides which validator to trust (`datura/datura/validator_trust.py`):
- It trusts the validator named in a line signed by the **subnet owner coldkey**: `lium-validator:<validator ss58>:<revision>`.
- The owner coldkey is read from chain storage `SubtensorModule.SubnetOwner` on public RPC nodes. The storage prefix is `0x658faa38…bd16`.
- A message with a higher revision replaces the one held. If anything fails, the node keeps the last good message.
- This lets the validator key rotate without a new release.

Hardware verification (`neurons/validators/src/services/task/checks/`, about 80 check modules):
- VerifyX and a matmul benchmark.
- NVML, procfs and sysfs GPU identity cross-checks (`gpu_identity.py`).
- NVIDIA-signed GPU identity (`assets/nvidia_device_identity_ca.pem`; commit 2686e964 of 2026-10-19, first in shadow mode).
- A host hardware fingerprint the provider "cannot fake from inside" (33671b1e, 2026-10-19).
- Port probes, Sysbox presence and the image digest (`executor_image.py`).
- Validator job scripts are obfuscated (`miner_jobs/obfuscator.py`). Nuitka, pyarmor and pyinstaller are validator dependencies.
- **Lesson:** a validator that is open source but obfuscates its probes depends on obscurity. Spare's hardware attestation does not need that.

Collateral: there is an EVM collateral contract (`services/collateral_status.py`). Its docstring now says the collateral "has no score effect". One technical gotcha from it: Frontier `eth_call` with an unknown block hash answers from *pending* state. Lium therefore reads contract storage with Substrate `state_getStorage` at a finalized block hash.

### 1.2 Chutes (SN64): owner validator, per-hour audit exports, and "lite validators"

How it works (`chutes-miner` README, 2026-12-06; `chutes-api`):
- The miner runs a k3s control plane: miner API, the `gepetto` scheduler, Postgres, Redis and a registry proxy. GPU workers attach to it.
- The miner's API holds a **WebSocket to the validator**, opened from the miner side. Miners "allocate servers to validators".
- The network is now **TEE-exclusive**. GPU workers are Intel TDX CVMs provisioned by `sek8s`, with an attestation service on NodePort `30443`.
- The legacy **GraVal** check is "deprecated and blocked". GraVal was CUDA matmul or encryption work seeded by device info. A weekly update dated August 2026 described its removal.

The owner's API (`api.chutes.ai`) is the whole product. Users pay there, and it schedules and bills instances. Paying users can buy compute "billed_to" a user through private chutes.

Revenue goes to buybacks (`api/autostaker.py`):
- TAO payments are staked into SN64 alpha in random chunks. The constants are `MAX_STAKE_PER_ITERATION_TAO = 25` and `MAX_SLIPPAGE_PERCENT = 0.003`.
- The extrinsics are sent through `MevShield.submit_encrypted`, which uses ML-KEM-768 with `MevShield.NextKey`.
- The bought alpha is then destroyed with `SubtensorModule.burn_alpha`.
- **Spare's buyback service should copy this pattern.**

How validators check the owner's usage claims (`audit_exporter.py`, `chutes-audit/audit.py`):
1. Every hour the owner exports `instance_audit` and `compute_history` as JSON and uploads it to S3.
2. The design is to hash the report and commit the sha256 on chain. The call is `Commitments.set_commitment` with `info = {"fields": [[{"Sha256": "0x…"}]]}`.
3. Auditors download each report and check its sha256 against `Commitments.CommitmentOf(netuid, hotkey)` at that block. They then rerun the **same SQL** (`INSTANCES_QUERY`) and set weights.

**Both halves of step 2 are switched off in the public code.**
- In `chutes-api/audit_exporter.py` the `set_commitment` call is commented out, followed by `# XXX temp bandaid`. The exporter just records the current block number.
- In `chutes-audit/audit.py` the integrity check is commented out: `# XXX temporarily disabling commitment checks`.
- **Lesson:** an on-chain commitment that nobody enforces gives no protection, and nobody may notice it is off. Spare's validators must **refuse to score** an hour whose root is missing or wrong. They must not skip it silently.

Chutes also tells outside validators to delegate by child hotkey instead of running a validator. Its README says running one needs "fairly extensive infrastructure", and the owner validator's take is 0%.

### 1.3 Targon (SN4): independent validators, but they depend on the owner's service

How it works (repo 2026-12-05, `docs/miner/miner.md`):
- Miners install **TargonOS**, a signed OS that attests on every boot, uses LUKS storage, and runs in Intel TDX or AMD SEV-SNP.
- The miner process (config `nodes: [{ip}]`, plus `min_stake` so only staked validators get node lists) returns its node IPs to validators.
- The validator (Go, `internal/validator`) does the following:
  - Fetches the miner's nodes.
  - POSTs `{"nonce"}` to `http://<node>:8980|8080/api/v1/evidence`, with **Epistula** signed headers.
  - Checks that the evidence echoes its nonce.
  - Sends the evidence to the **owner's tower** (`/api/v1|v2/verify-attestation`) to be verified.
- The nonce is `hex(sha256(validator_ss58)[:16]) + uuid4hex` (`internal/attest/nonce/nonce.go`), so it is bound to the validator.
- Duplicates are removed by the attested `CVMID` (`callbacks/cvms.go`): `if c.NodeIds[userData.CVMID] { err = "duplicate node id found" }`.
  - **Gotcha:** this runs inside concurrent goroutines, so whichever miner wins the race keeps the node. Different validators can disagree, and validator trust (vtrust) suffers.

How payment works: there are no rentals in scoring. Targon pays per **attested card**, priced by **auctions** that the owner publishes at `tower.targon.com/api/v2/auctions`. Each auction lists `target_cards`, `target_price`, `max_price` (cents per hour) and `min_cluster_size`, plus a `burn_distribution`. The formula is in §2.3.

The hotkey lives in a separate `weights-api` container (FastAPI, `bt.AsyncSubtensor(...).set_weights(..., wait_for_inclusion=True, period=64, max_attempts=1, mev_protection=False)`). It **exits the process** on any error so that it reconnects.

### 1.4 Common pattern and how Spare differs

All three subnets pay miners from a **USD target converted into an emission share**, with **burn as the slack**. In all three the owner's central service is the source of truth: Lium's platform and shared config, Chutes' API database, Targon's tower. None of them lets validators independently verify *revenue*.
- Lium makes the rented pool small (7.5%), so whether the rentals are real hardly matters.
- Chutes pays for instance uptime that its own scheduler assigns.
- Targon pays only for capacity.

Spare wants to pay for **paid minutes**. That is harder to verify than any of these, so the ledger design in §4 is the core of Spare's integrity. Copying any one of these designs would not be enough.

## 2. Scoring formulas actually in use

### 2.1 Lium (`neurons/validators/src/incentive/`, 2026-12-08)

The emission split, quoted from the docs (docs.lium.io/providers/rewards/emission, read 2026-12-08):
- **Rented pool: 7.5%.** It is split by `mining_score`, which comes from GPU model rate × count (`DefaultIncentive`: `mining_share = 1 - burn_share`).
- **Unrented (idle) pool plus burn: 92.5%.** The ceiling is the `total_burn_emission` value in `lium.io/api/v1/shared-config`. The burn goes to owner UID 47.

Idle pay is denominated in USD and converted to an emission share (`rental_price.py::_share_for_rental_cost`):

```python
# TEMPO = 360, SECONDS_PER_BLOCK = 12, FIXED_RATIO = 0.50 (miners' share of subnet emission)
epoch_subnet_emission_usd = TEMPO * tao_price * alpha_rate          # alpha_rate in TAO/block
share = rental_cost_usd_per_hour * (TEMPO * SECONDS_PER_BLOCK) / 3600 / FIXED_RATIO / epoch_subnet_emission_usd
rental_share = min(share_raw, total_burn_emission)                  # capped by owner-config ceiling
burn_share   = total_burn_emission - rental_share - unbucketed_share
incentive_i  = rental_share * gpu_count_i * effective_rate_i / total_rental_cost
```

How the idle pool is diluted:
- Each `(base_model, gpu_count_bucket)` has a cap (`MAX_UNRENTED_GPUS_BY_TYPE`). The multiplier is `min(count, cap) / count`, so a full tier is shared pro rata.
- A node is eligible for idle pay only if it passes all of these gates:
  - disk ≥ 1.5 × VRAM
  - RAM ≥ 0.5 × VRAM
  - price at or below a soft limit
  - GPU power-cap capability
  - Sysbox
  - an up-to-date image
  - Discord connected and e-mail confirmed (anti-sybil friction)

Penalties (docs.lium.io/providers/rewards/penalties):
- A rental that breaks costs the provider **24 hours of the rental price × 95%**, however short the rental was.
- That money is taken from future fees as debt.
- Penalty coverage over the last 14 days feeds a reliability score.
- Bans (by hotkey, coldkey or GPU UUID) are applied by hand. "Keys we link to one owner are scored together."

Settlement is delayed (`core/settlement.py`, DAH-4001; `SETTLEMENT_MODE` off/shadow/enforce):
- The backend holds every cycle's vector for about a day. The validator submits the *settled* vector per tempo (`get_settled_weights(tempo_index, tempo)`).
- If a node is inactive when its idle pay settles, that pay is held for another day, then lost if the node is still inactive.
- `share_moved()` measures half the L1 distance between the live and settled vectors.

Weight cadence and safety (`clients/subtensor_client.py`):
- Weights are set when `block - LastUpdate[uid] >= tempo`.
- The first cycle after a restart is skipped as a warm-up.
- Scores are summed across cycles and persisted in Redis (`miner_scores`).
- `version_key = major*10000 + minor*100 + patch`.
- Any hotkey that had a live executor gets at least u16 weight 1 (`_apply_eligibility_floor`), so a node earning 0 is not deregistered.

### 2.2 Chutes (`metasync/constants.py`, `shared.py`, last public snapshot 2026-09-03)

The score is time-weighted compute units over a **1-day** window (it was 7 days until the spec of 2026-04-13):

```
score(miner) = Σ_instances Σ_history_segments overlap_seconds × compute_multiplier   → normalized
```

What goes into it:
- `compute_multiplier` includes the base rate, urgency, TEE, private chutes and the bounty boost. The startup period counts at 0.3×.
- An instance counts only if it is billed to a user, ran at least 1 hour, or was terminated validly.

Bounty boost (current constants): `BOUNTY_BOOST_MIN = 1.1`, `BOUNTY_BOOST_MAX = 1.5`, `BOUNTY_BOOST_RAMP_MINUTES = 180`, `BOUNTY_BOOST_DECAY_HOURS = 5`.

Cadence (scoring-window spec, 2026-04-13):
- Weights are set **at the top of each UTC hour**, after a 150-block `LastUpdate` safety check, with a 15-minute retry budget.
- The owner and every auditor use the same clock so that their vectors match (vtrust).
- The spec notes that with a 1-day window, each hour of outage costs about 4.2% of the score.

### 2.3 Targon (`internal/validator/callbacks/weights.go`, `callbacks.go`, 2026-12-05)

```go
emi := alphaOut/1e9 * .41 * 360 * taoPrice * movingPrice   // miner pool in USD per tempo
pool := TargetPrice * TargetCards                           // cents/hour per auction
perMiner := min(pool/cardsLive, MaxPrice)
incentive := perMiner * 1.2 * cards / (emi * 100)           // 1.2 = hours per tempo (360 × 12 s)
// if Σ incentive > 1: scale all down; else remainder (u16) → burn_distribution UIDs (default UID 28)
```

### 2.4 Commit-reveal and the SDK

Bittensor 11.3.7, read from the installed source:
- `bt.set_weights(netuid, {uid: w}, wallet=..., hotkey=..., version_key=...)` does the clipping, normalizing and u16 quantizing itself. It **picks plaintext or timelocked commit-reveal automatically**, checks registration and the rate limit first, and **raises** `ChainError`.
- `CommitWeights` forces the timelocked path through `commit_timelocked_mechanism_weights`. `DEFAULT_COMMIT_REVEAL_VERSION = 4`, and no reveal call is needed.
- The legacy template was SDK v10: EMA `alpha=0.1`, `epoch_length=100` blocks, `process_weights_for_netuid` followed by `convert_weights_and_uids_for_emit`. It is archived.

None of the three subnets explicitly turns commit-reveal on in code.
- Lium and Chutes call `set_weights` or the raw extrinsic, and Lium also depends on `bittensor-commit-reveal`.
- Commit-reveal mostly stops *weight copying*. That threat barely exists when the honest weights are public anyway, which they are in Lium's endpoint and Chutes' exports.

## 3. What went wrong, and how it was fixed

| When | Subnet | Problem | Fix (source) |
|---|---|---|---|
| 2024-11-08 | SN51 | Miners faked their machine specs | PR #76 "fix: cheating machine spec" (commit 5c5f90d2) |
| 2025-01-31 | SN51 | A cheating executor kept its verified count | Hotfix a70b035b "clear verified count when cheating" |
| 2025-03/04 | SN51 | A cheating miner (DAH-1179) | PRs #325 and #332 (merged 2025-04-09) |
| 2025-03-14 / 03-18 | SN64 | Miners inflated invocations, gamed the unique-chute score, and relayed requests | bc931290 "Negate invocations with confirmed reports". 4f3c6217 "code checking for custom chutes to prevent abuse… check if miners are relaying requests". Invocation-based scoring was later dropped entirely for instance compute time (spec 2026-04-13) |
| 2025-11-03 | SN64 (and Affine SN120, which runs on Chutes) | "Affine exploit": miners tampered with the runtime of the instances they hosted | 3b3e3b0f lists the failure modes in the validator's own checks: "PYTHONPATH check… was a failure mode in our validation" and "verification token check… use correct return value key". Fixes: strict `LD_PRELOAD` checks, netnanny hash plus an egress daemon, "invalidate responses if no usage data", bytecode hashing ("inspecto") |
| 2026-02-03 | SN64 | **Boost farming**: miners repeatedly deleted and recreated instances to re-earn bounty and urgency boosts | fc4954a9 "Reduce opportunities to game boosts": `THRASH_WINDOW_HOURS = 3`, `THRASH_PENALTY_HOURS = 3`, `BOUNTY_COOLDOWN_SECONDS = 600`, max boost cut from 4.0 to 2.5, decay from 8 h to 5 h. The current constants are 1.1 to 1.5 |
| 2026 (undated) | SN64 | On-chain hash commitments of the audit exports switched off ("XXX temp bandaid") | Not fixed in the public code |
| 2026-08-21 | SN51 | Idle executors ran foreign GPU workloads while being paid idle pay | f4bc18b5 (DAH-2735): ownership gate, "drop the spoofable executor-image allowlist", rolled out shadow-first |
| 2026-10-19 | SN51 | Faked or swapped GPU UUIDs, and host fingerprints faked from inside the box | 2686e964: NVIDIA-signed GPU identity. 33671b1e: host fingerprint |
| 2026-10-27 | SN51 | Duplicate executors | e8a00ecc: enforced always (`DUPLICATE_EXECUTOR_DRY_RUN` removed) |
| 2026-11-02 | SN51 | Self-renting | d106e26d: `self_rent: bool` added to protocol 2.1.0 (`RentedExecutor.self_rent`, "the renter is the node's own operator"). A node under a self-rent or untrusted-renter rental earns nothing extra (`incentive/eligibility.py`) |
| 2026-11-23 | SN51 | 13 cheat checks were still behind feature flags | 111b324c: all enforced and their flags removed |
| 2026-07 / 2026-08 | SN51 | Registry mirrors served old executor images (DAH-3419: 99 of 493 nodes) | Watchtower now pulls `image@digest` only and falls back to `registry-1.docker.io/<image>@<digest>` |
| 2025 / 2026 (per third parties) | SN4 | Weight copying | Third-party pages say validators must attest real hardware since "Oct 27". I could not verify this from Manifold sources |

Background on SN27 (from its docs only, because the repo is private): it used a hashcat proof-of-work ("Proof of GPU"). Proof-of-work only shows throughput. It cannot tell which device did the work, so the work can be outsourced. This is why every compute subnet moved to signed identity (NVIDIA certs, TDX quotes). Android key attestation is Spare's equivalent and is the right choice.

I found no public post-mortem write-ups. The commit messages above are the best primary evidence available. The Crucible Labs "dealing with subnet exploits" page returned 404.

## 4. Recommendations for Spare

### 4.1 Copy these

1. **USD-denominated pay, capped and converted to an emission share, with burn as the slack.** All three subnets do this. Spare's version:
   ```
   usage_share  = min(Σ weighted_usage_usd → share, buyback_share_cap)
   avail_share  = min(Σ standby_usd → share, avail_cap)
   burn (owner UID) = 1 − usage_share − avail_share
   ```
   Use Lium's conversion (`usd_per_hour × tempo_seconds/3600 / miner_ratio / epoch_emission_usd`), with the TAO and alpha prices **read from chain**. Targon reads `SubnetMovingPrice` and `SubnetAlphaOutEmission`. Do not take prices from a gateway API. Lium falls to a share of 0 when the price feed fails.
2. **A versioned wire protocol with a committed JSON-Schema snapshot and a CI gate.** This is `lium_protocol`: semver, `python -m … schema --check`, and change fragments. Spare needs one for gateway↔validator, validator↔miner and ledger leaf formats.
3. **Shadow-first rollout for every new anti-cheat check**: off, then shadow, then enforce. Pair it with per-node reason codes that miners can see (Lium's `ZeroIncentiveReason` and its incentive-log lines).
4. **A u16 eligibility floor** for any miner with a verified phone, so honest miners earning 0 are not deregistered.
5. **Delayed settlement.** Hold each day's usage vector for at least 24–48 h before it becomes weights. Card chargebacks and refunds then show up as negative leaves before the money is paid out (Lium DAH-4001).
6. **Owner-signed trust messages for things that rotate**, such as the validator allow-list, the gateway signing key and APK digests. Use the format `spare-<kind>:<value>:<revision>`, signed by the **subnet owner coldkey**, with the owner read from `SubtensorModule.SubnetOwner` and the highest revision winning. This is Lium's `validator_trust.py`.
7. **Pull updates by digest.** Docker images are pulled as `@sha256:` and APK updates are pinned by signing-cert and file hash. This is Lium's watchtower, and it applies equally to the device-owner agent's self-update.
8. **A buyback executor** that buys in random chunks below the slippage threshold, sends through MEV Shield `submit_encrypted`, and calls `burn_alpha`. Use a **dedicated, published buyback coldkey** so validators can sum the burns from chain (Chutes autostaker).

### 4.2 Avoid these

- **Lium's "one validator, the rest copy an endpoint".** Yuma consensus becomes meaningless, and a single compromised key controls emissions.
- **Phones that accept checks only from a compiled-in validator.** Use an owner-signed validator allow-list with stake gating at most, and let any validator with a permit do attestation challenges. Targon gates node lists by `min_stake`.
- **Chutes' unenforced commitments.** A missing or wrong root must zero that hour's usage, which then goes to burn. It must never be skipped.
- **Removing duplicates by first-seen inside concurrent code** (Targon `cvms.go`). Pick the keeper deterministically, for example the earliest chain block in which the device-hash binding was registered, then the lowest hotkey.
- **Zeroing on identifiers the miner reports** (Lium `keep_one_miner_per_executor` docstring): "any miner can report another node's values". Only an identity proven by attestation can zero a node.
- **Obfuscated validator probes** (Lium's Nuitka and pyarmor).
- **Large boosts that can be farmed.** Chutes went from 4.0 to 2.5 and then to 1.5 after thrash farming (§4.4).
- **Hotkey seeds in a YAML config.** `chutes-audit/config.yml.example` holds a `secret_seed`. Put the hotkey in a separate small signer container, as Targon's `weights-api` does.

### 4.3 How validators should verify the gateway's usage claims

Spare's design is stronger than all three subnets if it includes these five layers.

**(a) Co-signed session receipts. This is the main defence.**
- At enrollment, the Spare agent generates a long-lived signing key in StrongBox or the TEE, with an attestation chain whose challenge was set by a validator. Brief 01/02 covers the OIDs.
- At session start, end and every N minutes, the agent signs:
  ```
  receipt = SIG_device( "spare-receipt/1" ‖ session_id ‖ device_id_hash ‖ miner_hotkey ‖ seq ‖ t_start ‖ t_now ‖ gateway_nonce )
  ```
- The gateway countersigns with its ledger key, which is named in an owner-signed trust message.
- Effect:
  - The **owner cannot invent minutes** on a phone that did not serve them.
  - A **miner cannot invent minutes** without the gateway.
  - Only collusion between the owner and a miner, or self-renting, remains. Both are handled economically in (d).

**(b) An hourly Merkle root on chain.**
- Leaf (canonical CBOR or JSON with sorted keys):
  ```
  H(session_id, device_id_hash, miner_hotkey, minute_from, minute_to, price_usd_micros, currency/payment_kind, payment_ref_hash, renter_pseudonym_hash, model, country, receipts_root)
  ```
- Commit it from a dedicated gateway hotkey with `Commitments.set_commitment_to(netuid, mecid=0, channel=k, hotkey, info={"fields":[{"Raw32": root}]}, max_burn)`. This is the channel API in SDK 11 (`bittensor/intents/commitments.py::SetChannelCommitment`). Raw fields hold up to 512 bytes, and the optional per-channel burn price is owner-controlled. Validators read the commitment back with `Commitments.CommitmentOf` / `bittensor.reads.identity.commitment`.
- Publish the leaf file at a public URL with mirrors (for example R2 plus IPFS). Validators fetch it, rebuild the root and **check every receipt signature**.
- Unverified: the commitment pallet's per-block rate limit and its channel semantics on the current runtime. Test on testnet before relying on hourly commits.

**(c) Payment cross-checks.**
- TAO payments: sum the on-chain transfers to the gateway's published deposit addresses per hour and compare with the TAO-paid leaves.
- Card payments cannot be verified. Instead, **cap the usage pool at the on-chain buyback**: the alpha actually bought and burned by the published buyback coldkey in the day's window, which validators read from chain.
- Faking revenue then costs the owner the same amount in real buybacks. The cap enforces itself.

**(d) Economic bound against self-renting and owner collusion.** Let `r` be the miner's fiat revenue share, `β` the buyback fraction, `w ≤ 3` the demand weight and `R` revenue.
- A miner who self-rents and captures their weighted share of a pool of size `β·R_total` earns up to about `r + β·w` per dollar spent when their volume is small.
- With `w = 3` and β around 0.5, that exceeds 1, so **self-renting a scarce model is profitable**.
- To prevent this, add a **per-receipt ceiling**: a session's usage reward ≤ `κ · β · price_paid`, with `r + κβ < 1` (for example κ = 1). Demand weights then only reallocate the pool *within* that ceiling. Without the ceiling, the 3× multiplier pays for wash trading.
- Lium avoids the problem by keeping the rented bonus tiny (7.5% of emission) and flagging `self_rent`. Spare cannot reliably detect anonymous self-renting, so it has to rely on the ceiling.

**(e) Independent ground truth from validators: the hidden test jobs.**
- Each validator rents phones through the **public** gateway API with ordinary prepaid renter accounts it funds itself. A gateway-issued "validator credit" would be distinguishable and so must not be used.
- It compares the leaves for its own sessions byte-for-byte: minutes, price, device.
- A missing or altered leaf is proof of gateway fraud, which all validators can see. Respond by setting the usage pool to 0 until it is resolved.
- The same jobs measure reliability: start latency, session success, and whether the factory-reset lock holds. That feeds the <90% reliability gate.

### 4.4 Demand weight (up to 3×): gaming risks, from the Chutes lessons

- Compute demand only from **paid, unmet requests**: prepaid balance plus a matching request that went unfilled. Search queries are not demand. Average it over 7 days and cap each renter's contribution, so one funded account cannot create scarcity.
- Add **thrash detection**: a device that leaves and rejoins the scarce pool within 3 h earns no boost for 3 h. Add **ramp-in and decay** (Chutes uses a 180-minute ramp and 5-hour decay).
- Start with a maximum of 1.5–2×. Raise it toward 3× only after watching live data in shadow mode.
- Make the weight table deterministic from committed data. Publish it per hour in the same Merkle file so all validators agree.

### 4.5 Duplicates and sybils

- Identity = `device_id_hash = H(salt ‖ attested serial/IMEI via ID attestation ‖ verifiedBootKey)` from a chain that validators check themselves. Never take a miner-reported value.
- Bind one device to one hotkey, with a deterministic keeper. A device that changes hotkey starts with a clean reliability record and a cooldown. Lium: "A node removed and re-added under another hotkey starts with a clean record."
- Sybil miners (one operator on many hotkeys) are harmless if pay is linear per verified device and per paid minute. Do not add per-hotkey bonuses. Chutes tells miners: "Never register more than one UID."

### 4.6 If the gateway is down

- Validators keep the **availability pool** running without the gateway. They issue attestation challenges and liveness probes straight to the miner's rack controller, which forwards them to the agent, signed with `bt.http_auth` (§5). Wall-clock time can be used only as a weak signal; it should not be the basis of pay.
- An hour with no committed root pays nothing from the **usage pool**, and that share goes to burn. Because the window is a 24-hour rolling sum over committed hours, short outages only shrink the pool a little. Chutes measured about 4.2% per hour of outage under its 1-day window.
- Ship config with packaged fallbacks: caps, prices and weight tables. Lium falls back to the packaged `lium-core` default when shared config is unreachable, and rejects out-of-range served values. Never let a gateway response push weights outside the range the code allows.
- Never fall back to copying the last weights indefinitely.

## 5. Repo structure and packaging worth copying

The SDK is now **Bittensor 11**. Axon, Dendrite and Synapse are removed. Validator↔miner HTTP uses `bt.http_auth` (`btauth/1`):

```python
import bittensor as bt
headers = bt.http_auth.sign(wallet, method="POST", path="/attest", body=body, receiver_ss58=miner_hotkey)
# server
bt.http_auth.configure_verifier(my_hotkey, trusted_sender_schemes={...})
caller = bt.http_auth.verify(req_headers, raw_body, method="POST", path="/attest", self_hotkey_ss58=my_hotkey)
```

The signed payload is newline-joined: `btauth/1`, scheme, METHOD, path, sha256(body), nonce_ns, sender, receiver. The default max age is 10 s, with 2 s allowed skew and a nonce store. Prefer this over Epistula (`Epistula-Timestamp/Signed-By/Request-Signature`, as Targon and others use). Weights are set with `bt.set_weights(...)`, which handles commit-reveal automatically.

Suggested layout, drawn from Lium's monorepo, Chutes' split charts and Targon's split signer:

```
spare/
  packages/spare-protocol/   # pydantic models + committed JSON-Schema snapshot + CI check (lium_protocol)
  packages/spare-ledger/     # leaf encoding, Merkle, receipt verification (shared by gateway+validator)
  neurons/validator/         # Dockerfile, compose (validator, signer, postgres); pure deterministic scorer
  neurons/miner/             # rack controller: phone inventory, attestation relay, btauth server
  signer/                    # tiny container holding the hotkey; set_weights/commitments only (Targon weights-api)
  gateway/                   # owner service (API + MCP), ledger committer, buyback executor
  android-agent/             # device-owner app; signed-digest self-update
  e2e/                       # whole loop on one machine, no chain (Lium e2e/)
```

- Use **uv** workspaces with one `pyproject.toml` per service. Lium uses pdm per service and Chutes uses poetry. Pin `bittensor` exactly.
- `version_key = major*10000 + minor*100 + patch`, set from `pyproject`.
- Use a **DRY_RUN** profile in compose (Lium has `validator-dry-run`).
- Validators auto-update by owner-signed digests (watchtower pattern). Do not copy `chutes-audit/utils/autoupdater.py`: it runs `git reset --hard origin/<branch>` every 10 s and then executes scripts, so whoever pushes to the branch runs code on every validator.
- Pin GitHub Actions and image digests in CI. Lium has `pinned-actions.yml` and `image-pins.yml` workflows.
