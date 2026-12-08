# Running Spare locally

Everything runs on one Mac (or Linux box) with the repo's `.venv`. There are three ways to run the whole system:

| What | Command | Chain | Time |
|---|---|---|---|
| In-process integration test | `.venv/bin/python -m pytest tests/integration -q` | in-memory `FakeChain` | ~30 s |
| Fake-chain demo (separate processes) | `.venv/bin/python -m scripts.local_stack --network mock --profile test` | `spare-fakechain` server | until Ctrl-C |
| Localnet demo (separate processes) | `.venv/bin/python -m scripts.local_stack --network local --profile demo` | subtensor localnet in Docker | until Ctrl-C |

Only public dev keys are used (`//Alice`, `//Spare/...` URIs, refused by `spare.chain.keys` outside mock and local
networks). Nothing touches `~/.bittensor`, finney or testnet.

## Profiles and networks

`SPARE_PROFILE` picks the timing (`spare.config.PROFILES`); without it every process runs its network's default:

| Network (`SPARE_NETWORK`) | Default profile | Allowed profiles |
|---|---|---|
| `mock` (fake chain), `local` (localnet) | `demo` | `test`, `demo`, `testnet`, `prod` |
| `test` (Bittensor testnet) | `testnet` | `testnet`, `prod` |
| `finney` | `prod` | `prod` |

The `testnet` profile uses 10-minute ledger periods (60 s grace, 240 s commit deadline), 1800-block attestation
periods, 30 s receipts, probes every 300 s and hidden jobs hourly: testnet allows 3100 bytes of commitments per
hotkey per tempo, so the demo profile's commitment every 60 s would overflow it. Settings refuse every other
combination at startup, and dev features (fake rail, sim trust anchors and `SPARE_SIM_ROOT_SPKI_SHA256`,
`SPARE_STATUS_LIST=none`, dev key URIs, simulated phones) are refused off mock and local.

## The demo network

`scripts/devnet.py` defines it once for the scripts and the integration test:

| Role | Hotkey URI | Coldkey URI | What it runs |
|---|---|---|---|
| owner (uid 0) | `//Spare/Owner` | `//Spare/OwnerCold` | the gateway: REST + MCP, miner hub, ledger, commitments, buybacks |
| gateway signing key | `//Spare/GatewayKey` | | signs period headers (named in the owner's trust message) |
| buyback coldkey | | `//Spare/Buyback` | `StakeBurn` of fake-rail revenue (dev networks only) |
| validator 1, 2 | `//Spare/Validator/1..2` | `//Spare/ValidatorCold/1..2` | `spare-validator` (staked, with permits) |
| miner 1 | `//Spare/Miner/1` | `//Spare/MinerCold/1` | 3 honest simulated phones |
| miner 2 | `//Spare/Miner/2` | `//Spare/MinerCold/2` | 2 honest phones + a clone of miner 1's first phone (same serial and model) |
| miner 3 | `//Spare/Miner/3` | `//Spare/MinerCold/3` | 1 phone under an untrusted root + 1 phone with `session_fail_rate=0.3` (its first three sessions fail) |

Coldkeys are funded from `//Alice`. Miner 1 starts first and commits its device set before miners 2 and 3 join, so it
is the keeper of the cloned phone at the gateway and at every validator.

## Scripts

* `scripts/bootstrap.py`: creates the subnet (owner `//Spare/OwnerCold` + `//Spare/Owner`), sets the demo
  hyperparameters (`admin_freeze_window 0`, `weights_set_rate_limit 0`, `commit_reveal_weights_enabled false`,
  `commitments_max_space 20000`, `serving_rate_limit 0`, the profile's `tempo`), feeds the TAO/USD oracle, enables
  gamma, publishes the gateway URL with `set_service`, registers the two validators with stake (waits for their
  permits) and the three miners, then writes the run directory. Idempotent; usually run by `local_stack.py`.
* `scripts/local_stack.py`: starts the fake chain (mock) or checks the localnet, runs the bootstrap, then starts
  the gateway, both validators and the three miners as separate processes, waits for each `/healthz`, and supervises
  them. Each process is configured only by its env file (no CLI flags). Ctrl-C (or SIGTERM) stops them in reverse
  order; children run in their own sessions so only the supervisor sees the terminal's Ctrl-C. Options:
  `--profile test|demo`, `--network mock|local`, `--duration S`, `--kill-gateway-after S [--outage S]` (SIGKILL the
  gateway, restart it later), `--reset` (localnet: wipe the run dir's process state), `--skip-bootstrap` (localnet
  only), `--no-gamma`, `--run-dir`.
* `scripts/demo_renter.py`: an example renter. REST: account, fake top-up, offers, rent, screenshots, open a page,
  tap, type, hold, release, print the `LeaseClosed` bill. `--mcp`: the same through `/mcp` with the official
  `mcp` client (streamable HTTP, bearer API key). Options: `--model pixel-9`, `--minutes`, `--hold S`,
  `--gateway URL`, `--run-dir`. The API key stays in the process; it is never printed.

## Ports

| Process | Port | Useful endpoints |
|---|---|---|
| `spare-fakechain` (mock only) | 8790 | `GET /healthz`, `POST /rpc/<method>` |
| gateway | 8710 | `/v1/...` REST, `/mcp`, `GET /v1/network/stats`, `/v1/ledger/head`, `/v1/trust`, `/healthz`, `/readyz`, `/metrics` |
| validator 1, 2 | 8721, 8722 | `GET /v1/status` (scores, period verdicts), `WS /v1/probe`, `/healthz`, `/readyz`, `/metrics` |
| miner 1, 2, 3 status | 8731, 8732, 8733 | `GET /v1/status` (phones, links, leases), `/healthz`, `/readyz`, `/metrics` |
| subtensor localnet | 9944, 9945 | `ws://127.0.0.1:9944` |

## Run directory

Default `.spare-data/run` (ignored by git). Everything a run produces lives there:

```
.spare-data/run/
  identities.json        public SS58 facts: netuid, owner, gateway key, buyback coldkey, validators, miners, uids
  trust.json             the owner coldkey's signed trust message (SPARE_GATEWAY__TRUST_FILE in gateway.env)
  simca/                 the shared simulation CA (its root is SPARE_SIM_ROOT_SPKI_SHA256; copied into each miner)
  env/<process>.env      one settings file per process (SPARE_* variables, no private key material)
  data/<component>-<instance>/   SQLite databases (WAL), sim phone keys, the dev renter pepper
  logs/<process>.log     JSON lines per process (component, instance, event, ...)
  screenshots/           JPEGs saved by the demo renter
```

What the env files carry besides network, chain, netuid, profile, identities and timing:

| Variable | Process | Value |
|---|---|---|
| `SPARE_TRUST_ANCHORS`, `SPARE_STATUS_LIST` | all | `sim`, `none` (dev only; used by the gateway's admission and the validators) |
| `SPARE_SIM_ROOT_SPKI_SHA256` | all | the shared sim CA's root pin (dev only) |
| `SPARE_GATEWAY__TRUST_FILE` | gateway | absolute path of `trust.json` |
| `SPARE_GATEWAY__ALLOWED_ORIGINS` | gateway | `["http://localhost:3400","http://127.0.0.1:3400"]`: the website's console (`npm run dev` in `web/`) may open the live-stream WebSocket; the gateway's own origin is always allowed |
| `SPARE_MINER__VALIDATORS` | miners | `{"<validator hotkey>": "ws://127.0.0.1:<port>"}` for both validators (static probe links) |

To start a process by hand with its settings: `set -a; source .spare-data/run/env/gateway.env; set +a` and then
`.venv/bin/spare-gateway` (likewise `spare-validator` and `spare-miner`). The CLI flags still override the env:
`--sim-ca-dir`/`--sim-root-spki` and `--trust-file` on the gateway, `--sim-ca-dir`/`--sim-root-spki` on a validator,
`--validator HOTKEY=URL` (added to `SPARE_MINER__VALIDATORS`) and `--no-discover` on a miner.

## Fake-chain demo

```sh
.venv/bin/python -m scripts.local_stack --network mock --profile test        # 2 s ledger periods
# in another terminal
.venv/bin/python -m scripts.demo_renter                                       # REST
.venv/bin/python -m scripts.demo_renter --mcp --model pixel-9                 # MCP
curl -s localhost:8721/v1/status | python -m json.tool                       # validator 1's view
```

`--profile demo` on the fake chain uses the demo timing (60 s periods, 0.25 s blocks). The outage scenario:
`--kill-gateway-after 45 --outage 5` SIGKILLs the gateway after 45 s and restarts it 5 s later; validators then
report the periods whose commit deadline passed during the outage as `late_commit` (or `missing_commit`).

The test profile (2 s periods, 0.5 s grace and end-receipt timeout, 1.4 s commit deadline) runs with a few timing
overrides written into the env files (`scripts/devnet.py: TEST_TIMING`): attestation periods of 200 blocks of 0.1 s
(20 s instead of 4 s, so bundles do not churn while the processes start) and probes every 2 s with a 1.5 s timeout.

## Localnet demo

```sh
docker run -d --rm --name spare-localnet -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:v498
.venv/bin/python -m scripts.local_stack --network local --profile demo --reset
.venv/bin/python -m scripts.demo_renter --hold 30          # a few times: revenue for the buybacks
docker stop spare-localnet                                 # when done
```

What to expect (demo profile: 60 s ledger periods, 8 s grace, 20 s commit deadline, 1200-block attestation periods
of 0.25 s blocks, buybacks every 5 periods, weights every 120 blocks, TAO/USD fed at $2 so that a few cents of
revenue already reach the chain's 0.002 TAO minimum stake):

* Attestation period 0 anchors at block 1 (`spare.protocol.attest.anchor_block`), because the genesis block has no
  timestamp to check `K_ser` against, so phones should be admitted from the start on a fresh container too (tested
  on the fake chain; the localnet run below predates the change: period 0 then anchored at block 0, its bundles
  failed with `bad_chain` and the phones were only admitted from block 1200 on).
* The miners get both validators as static probe links (`SPARE_MINER__VALIDATORS` in their env files): subtensor
  refuses loopback axons (`InvalidIpAddress`), so metagraph discovery finds no validator on a localnet.
* Periods before the gateway's first period are reported `unchained` by the validators (there is no file for them).
* Hidden jobs open the check page under `<validator public_url>/c` (`ValidatorConfig.challenge_base_url` unset);
  simulated phones render it offline.

### Observed on subtensor-localnet:v498 (8 Dec 2026, demo profile, ~12 minutes)

Fresh container, `local_stack --network local --profile demo --reset`, three demo-renter runs (REST and MCP,
20 to 30 s holds). Everything below was read back from the chain (`ws://127.0.0.1:9944`) and from the validators'
`/v1/status`. This run predates contract v1.2 (period 0 still anchored at the genesis block, CLI flags instead of
the env variables above):

| Check | Result |
|---|---|
| bootstrap | subnet 2, uids: owner 0, validators 1-2 (permits after one epoch), miners 3-5; about 9 s |
| `sd1` device-set commitments | every miner committed for attestation period 0 (blocks 42-48) and period 1 (block 1207); miner 3's set counts 2 phones |
| admission | 0 phones during attestation period 0 (genesis anchor, see above), 6 phones from block ~1200 on |
| `sp1` ledger commitments | one per 60 s period by the owner hotkey (period 29945052 at block 1895); every period from the gateway's first one `good` on both validators |
| buyback | `AddStakeBurn` of 16 926 000 rao at block 1894 (fake-rail revenue of periods 48-52 x 0.8 at $2/TAO); both validators count it (`buybacks_rao` 16926000) |
| hidden jobs | validator 1: 8 passed (leaves `match`), 3 failed; validator 2: 14 passed, 1 failed (the failures are the unreliable phone) |
| weights | set every 120 blocks by both validators (5 of 5 successful); incentive moved from 0 to miner 1 0.94, miner 2 0.04, miner 3 0.016 |
| scores | miner 1 3 verified phones, miner 2 2 verified + 1 duplicate, miner 3 1 verified + 1 rejected (untrusted root) and gated; 36/24/12 probes all OK |
| logs | no errors; warnings only for the sim trust root, the refused loopback axons and the unreliable phone's refused sessions |

Notes from the run:

* The young localnet's realized miner emission over a 10-period window is tiny (about 0.008 TAO), so the fake-rail
  burn already exceeds `u_max x E` and `u_eff` is 0.9: usage dominates the weights.
* The two validators' weights differ until every device has a passed hidden job from each validator (usage counts
  only devices with one, ARCHITECTURE §10.3; hidden jobs are each validator's own). Yuma clips the difference.
  In the in-process test both validators run the same jobs and agree within 1e-6.
* Localnet nodes keep state for about 256 blocks. Block timestamps are therefore read from the raw block body
  (`Timestamp.set` inherent, decoded with the current runtime), and a validator whose window start is pruned
  extends its earliest emission snapshot back to it. Validators that must agree exactly on emission need an
  archive endpoint (`SPARE_CHAIN_ARCHIVE_ENDPOINTS`).
* The TAO/USD oracle feed goes stale after 300 blocks (75 s). Reading the price is unaffected, but minting gamma
  (`BittensorAdmin.mint_gamma`) re-feeds it first; a gamma-rail demo needs that call or a periodic feed.
* The outage scenario (`--kill-gateway-after`) was run on the fake chain; on the demo profile an outage must last
  longer than period + 20 s commit deadline (more than about 2.5 minutes for two late periods).


## Device ownership and admission bounds

What a run shows when phones misbehave (both on the fake chain and on a localnet):

* A host can only claim a phone whose `K_id` chain verifies for its own hotkey. Any other announcement (miner 3's
  untrusted-root phone, a copied or junk chain) is logged as a `host_fault` with reason `unproven_announcement`
  and otherwise ignored: the socket stays up, nobody else is locked out, and nonces only go to the socket that
  proved the phone. The gateway still lists such a phone (not admitted, reason `identity`), and validators keep
  only its rejection (for miner 3: `untrusted_root`), never its bundles.
* The gateway's `/readyz` includes `status_list`. Without a list (a failed download at startup) bundles wait,
  the gateway retries within seconds, and the waiting bundles are verified as soon as a list arrives.
* Validators drop bundles for periods outside [current-2, current+1], with a wrong anchor block or over 128 KiB
  (`spare_validator_bundles_refused_total`), and prune stored bundles after four attestation periods. A validator
  state directory from before 8 Dec 2026 is migrated to store schema 2 on its first start.
* The `rkp_required` rule (shadow) and the validators' `factory_fanout` shadow reason flag factory-keybox chains
  on models that ship with RKP (`SPARE_ATTESTATION_RKP_REQUIRED_MODELS`) and one batch key behind more than
  `SPARE_VALIDATOR__FACTORY_FANOUT_MAX` phones; `GET /v1/status` lists the batch keys under `factory_batches`.
  Sim phones use RKP-shaped chains, so neither shows in the demo.

## Availability, leases and commitments

* Availability is measured in time. Each period header carries `up_ms` (how long the gateway's ledger ticker ran;
  a tick credits at most two tick intervals, so downtime is never credited) and `GET /v1/ledger/periods/<p>/available`
  serves one entry per phone, `device_pub|admitted_ms|leases|failures`: the time the phone was admitted (verified and
  connected, idle or leased), the leases that ended on it in the period and those that ended `provisioning_failed`
  or `host_error`. Validators score a phone's admitted share of the up time of the window's GOOD periods, times
  its probe success while admitted; a gateway outage shrinks both alike and costs miners nothing. Real lease failures
  lower a phone's reliability next to the hidden jobs.
* Demand counts requests by filter only: a renter is served once its lease is active, and unmet only when it asked
  for a model, could pay the reservation and no phone of that model was free.
* A phone is never rented while a lease on it is unfinished, also right after a gateway restart. A host that
  reconnects gets `LeaseStop` again for a lease that is being ended and `LeaseExpiry` again for the leases it keeps.
  A lease ending that fails (a database error) is retried within seconds, and one cut short by a restart is finished
  after it with the stop time and reason it persisted; a stop is never after the paid expiry.
* After an outage the gateway commits only the newest closed period; its `prev` chain covers the missed ones
  (commitment status `covered`, their files' `commit_block` is the covering block). A refused commitment is retried
  with a doubling delay, after `SpaceLimitExceeded` not before the next tempo.
* State from before this change: the gateway database moves to schema 2 only if it holds no closed period (its
  headers have no `up_ms`); otherwise the gateway refuses to start, so use `--reset` (localnet) or a new run directory.
  A validator store moves to schema 3 and starts its ledger checks over from the gateway's head.

## Burns, refunds and gamma

* Every buyback interval the gateway burns, for each miner, β times that miner's own card lease revenue (on mock and
  local also the fake rail's), with one `StakeBurn` whose hotkey is the miner's. A miner owed less than the chain's
  0.002 TAO minimum waits for the next run. On the demo network the burns therefore name the miners' hotkeys, not the
  owner's, and each validator's `GET /v1/status` shows per miner `burn_scales` (the share of its revenue burned for
  it) and `usage_debt_uusd`. A refund never lowers a burn.
* Burns are sent by their own loop. If the answer to a burn is lost, the burn is found on chain a few blocks later and
  never sent twice; it is sent again only once its 128-block era is finalized without it. On a node that pruned those
  blocks the buyback coldkey's nonce decides (an `error` log line `buyback_unlocated` and the metric
  `spare_gateway_buybacks_total{outcome="unlocated"}` mean it was included but could not be located).
* Card refunds and disputes (the Stripe webhooks `charge.refunded` and `charge.dispute.created` on
  `POST /v1/stripe/webhook`) take the money back from the renter's unspent card balance first and then from its card
  leases, newest first, as adjustment leaves in the open period; validators charge those to the miners as a debt on
  their weight. A dispute freezes the account. A renter's first card top-up asks for 3-D Secure.
* The gamma poller reads every spend at the service hotkey with one chain read per poll; an account may hold five
  open link challenges and link five hotkeys. Headers carry `gamma_spent_cum_uusd` (what the linked hotkeys spent)
  and `gamma_revenue_cum_uusd` (all gamma revenue so far); validators check that they chain, that revenue never
  exceeds the spend and the spend never exceeds the chain's, and count the window's gamma revenue as burned only
  then (a broken claim zeroes the window's usage as gateway fraud).
* State from before this change: a gateway database moves to schema 3 only if it holds no closed period (its headers
  have the old gamma and buyback fields); otherwise use `--reset` (localnet) or a new run directory. A validator store
  moves to schema 4 and starts its ledger checks over from the gateway's head (the stored period files of the old
  format are dropped).

## Messaging, links and safety rails

* Every process checks the chain it connected to against `SPARE_NETWORK` before anything else: mock and local refuse
  Finney's and testnet's genesis, test and finney require their own. A local network needs `SPARE_CHAIN_ENDPOINT`
  (the scripts always set it), and stake burns are sent unshielded only on a chain that is really a localnet.
* The host deletes an outbox row (`LeaseReady`, `ReceiptPush`, `LeaseEnded`) only when the gateway answers `Ack`
  after storing it; a gateway killed mid-message loses nothing, the host replays after reconnecting.
* A tick that fails is retried within the same receipt interval with the same seq; a phone that already signed it
  sends the same receipt again, so one adb or agent hiccup costs no billing. A lease whose connected host delivers
  no receipt for three receipt intervals ends `host_error` (metric `spare_gateway_receipts_stalled_total`).
* A host gives a phone `provision_timeout - 2 s` to start a session, less than the gateway waits, and ends a
  session the gateway stopped while it was starting; the gateway stops a lease a host reports that it no longer
  has open.
* Probe links: the validator signs its welcome for the connection (miner hotkey, btauth nonce, time) and the host
  sends phones and bundles only after that verified. Axons are plain `ws://`, so bundles (serial chains) cross the
  network in clear text there and on the public HTTP endpoint; `SPARE_MINER__PLAINTEXT_BUNDLES=false` keeps them
  on `wss://` links only (validators then read them from the gateway relay, which is TLS in production).
* One validator gets one nonce signature at a time per phone and four per probe interval, on every path (probe
  link, gateway relay: `rate_limited`/429, public endpoint: 429); the Android agent also queues at most four nonce
  signatures (`busy`).
* Request bodies are capped (gateway 64 KiB, Stripe webhook 1 MiB, miner public endpoint 4 KiB) before they are
  read or authenticated; host fault metrics use fixed reason codes, and every metric keeps at most 1000 series.
* Loops are supervised: a validator loop that crashes is restarted (1 s doubling to 60 s) and `/readyz` reports
  `loops` false meanwhile; a miner's attestation survives any error and its `/readyz` adds `attest` (done with the
  current or previous attestation period). A refused `sd1` is retried until the period ends.
* A real phone's agent must prove `K_id` after every reconnect (an app squatting its socket name cannot), and the
  gateway re-checks its newest ledger commitment once final, committing again if a reorg dropped it.
* `SPARE_FORBIDDEN_COLDKEYS` entries match by public key in any SS58 format, also against the coldkey that signs,
  and a malformed entry stops the process; a wallet whose coldkey file and `coldkeypub.txt` differ is refused.

## Reset

* Fake chain: every `local_stack --network mock` run starts a fresh chain and wipes `<run>/data` and `<run>/logs`.
* Localnet: `docker stop spare-localnet` (the container is `--rm`), start it again, then run `local_stack` with
  `--reset`. Without a container restart the bootstrap is idempotent and the process state can be kept
  (`--skip-bootstrap` reuses the env files).
* Everything: `rm -rf .spare-data/run`.

## Tests

```sh
.venv/bin/python -m pytest tests/integration -q                       # the whole system in one process
.venv/bin/python -m pytest -q -o addopts="" -m "not localnet"         # the full suite
.venv/bin/python -m pytest tests/chain -m localnet -q                 # chain adapter against a running localnet
```

`tests/integration/test_local_stack.py` (marked `slow`, ~45 s) runs `scripts/local_stack.py` on the fake chain with
the REST and MCP renters and checks a clean shutdown with no error lines in any process log; it is skipped when a
demo port is taken.

`tests/integration/test_stack_inprocess.py` (~25 s) bootstraps a `FakeChain` with `scripts.bootstrap`, configures every
component from the env files the bootstrap wrote, and checks: admission at the gateway (the clone is a duplicate, the
untrusted root is refused), identical hidden jobs on both validators, REST and MCP rentals with screenshots, GOOD and
verifiable period files, matching hidden-job leaves, identical weight vectors on both validators (within 1e-6),
usage and availability for the honest miners, `duplicate`, `untrusted_root` and the reliability gate for the others,
weights and incentive on chain, a gateway outage that makes exactly the two periods whose deadline passed
`late_commit`/`missing_commit` and costs the miners no availability (each keeps at least 80 % of its admitted share
over a window covering the outage; only the hosts' reconnection counts), and a miner restart that keeps its
`device_pub`s.
