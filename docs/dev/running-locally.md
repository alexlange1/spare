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
| validator 1, 2 | 8721, 8722 | `GET /v1/status` (scores, period verdicts), `WS /v1/probe`, `GET /c/<token>` (hidden-job check pages), `/healthz`, `/readyz`, `/metrics` |
| miner 1, 2, 3 status | 8731, 8732, 8733 | `GET /v1/status` (phones, links, leases), `/healthz`, `/readyz`, `/metrics` |
| subtensor localnet | 9944, 9945 | `ws://127.0.0.1:9944` |

`/metrics` answers loopback clients only (403 otherwise). To scrape it from another machine, set a token per process
(`SPARE_GATEWAY__METRICS_TOKEN`, `SPARE_VALIDATOR__METRICS_TOKEN`, `SPARE_MINER__METRICS_TOKEN`); then every client,
loopback included, must send `Authorization: Bearer <token>` (401 otherwise). Behind a reverse proxy on the same host,
let the proxy set `X-Forwarded-For` (uvicorn trusts it from 127.0.0.1), or configure a token.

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
(20 s instead of 4 s, so bundles do not churn while the processes start), probes every 2 s with a 1.5 s timeout, and
the gateway's liveness nonces every 1 s (half the probe interval, as in every profile, so they take half of a host's
nonce budget for the gateway).

The test plan feeds $400 per TAO, so a buyback burn needs about $1 of revenue per miner (the chain's 0.002 TAO
minimum at β 0.8): short demo rentals only carry over (`buyback_planned` with `count` 0, `buybacks_rao` 0 in the
validators' status). To see per-miner burns on the fake chain, lower its price while it runs, to the demo profile's
$2 per TAO:

```sh
.venv/bin/python -c 'import asyncio; from spare.chain.remote_fake import RemoteFakeChain
asyncio.run(RemoteFakeChain("http://127.0.0.1:8790").set_tao_usd(2_000_000))'
```

The next buyback run then burns for every miner owed $0.004 or more, with `hotkey_ss58` = the miner. Validators count
a burn for the card periods its header listing names, 4 periods (8 s) behind the test profile's 5-period window, so a
burn shows in `buybacks_rao` from the period after its run for about 16 s.

Observed (8 Dec 2026, contract v1.4, test profile, `--duration 600`, twelve demo-renter rounds: nine rentals (three
REST, six MCP) with 10 to 25 s holds and three REST rounds asking for `pixel-10`, which no phone attests; TAO/USD
lowered to $2 right after the start):

| Check | Result |
|---|---|
| ledger | 302 `sp1` commitments, all `committed`; every 5-period window `good` on both validators from the first one, and no period before the gateway's first in `GET /v1/status` |
| admission | each of the 6 admissible phones admitted 0.5 to 1.5 s after its host connected, on the gateway's own liveness nonces, and never withdrawn: idle phones answered about 0.75 gateway nonces a second each (1.5 per 2 s probe interval, `spare_miner_nonces_total{link="hub"}`), leased ones proved themselves with their receipts; on both validators miner 2's clone `duplicate`, miner 3's untrusted phone rejected (`untrusted_root`) |
| hidden jobs | validator 1: 151 passed, 8 failed; validator 2: 144 passed, 9 failed. 16 failures are miner 3's unreliable phone (`lease ended provisioning_failed`); one is a miner 1 lease that ended `host_error`: its second tick came 1.6 s after the first, beyond the test profile's 0.75 s (1.5 receipt intervals), while the gateway's and both validators' logs show the whole machine paused at that moment (every other tick gap: median 500 ms, max 668 ms); none aborted. Drawn per job: `max_minutes` 5, 10, 15 and 30 (always the lease's reservation), 1 to 3 extra taps or swipes in 18 to 23 orders, holds 0.52 to 1.96 s |
| reliability | on both validators every miner's `reliability` equals `min(r_hidden, r_real)` recomputed from its hidden-job tally and the window's available entries (r_hidden binds; r_real 1.000) |
| renters | all nine rentals billed with phone-signed receipts; one MCP run first got miner 3's phone, which refused the session (`no_device_available`, nothing billed), and the renter rented another; `pixel-10` and an invented slug answer 409 and record no unmet demand; a burst of lease requests is refused `rate_limited` after the tenth |
| demand | the headers carry only `pixel-8a` and `pixel-9`; no unmet demand (the demo renters have no paid history) |
| availability | `uptime` 1.000 for every miner; availability 0.50 / 0.34 / 0.16 for 3 / 2 / 1 verified phones; probes all OK |
| burns | 77 `AddStakeBurn`s while the validators ran (miner 1 31, miner 2 29, miner 3 17), each naming one miner hotkey and listed with its period range in the header after its run (`first_period`..`last_period`, carried-over periods included; most are the 0.002 TAO minimum); the same rows `done` in the gateway's `buyback_burns` |
| ops | `/metrics` 200 on loopback from all six processes; every `/readyz` ready (validators with `chain_history` and `probes`) |
| logs | no error line in any process; warnings only for the sim trust root, miner 3's unproven announcement, its unreliable phone's refused sessions and the one stalled lease. Every process stopped on its own (the gateway with code -15: uvicorn re-raises the SIGTERM after its graceful shutdown) |

A second run (`--duration 420 --kill-gateway-after 200 --outage 2 --graceful`) stopped the gateway with SIGTERM
while a demo renter held a phone for 45 s and a validator's hidden job ran on another: the gateway marked itself
stopping before uvicorn closed the hub sockets, stopped in 0.2 s and was healthy again 3.3 s after the signal. Both
leases ended `gateway_shutdown` (the test profile's reconnect grace is 1 s; the hosts were back 4.5 to 8.7 s after the
signal), never `device_lost`; their available entries count the renter's billed lease as a lease and no failure, and
the hidden job was `aborted` (the gateway was unreachable), not failed. Validators judged one period `late_commit`
(the outage spanned its 1.4 s deadline). Twice in that run all processes' logs paused for 1.5 to 1.9 s at once; the
gateway withdrew a few connected phones for `no_liveness` and admitted them again within 50 ms, when their answers
came in (the test plan's liveness window is 2.5 s); for those 50 ms miner 2's clone was admitted in its keeper's
place (the gateway's keeper rule; validators count it `duplicate` all along).

## Localnet demo

```sh
docker run -d --rm --name spare-localnet -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:v498
.venv/bin/python -m scripts.local_stack --network local --profile demo --reset    # as soon as the node answers
.venv/bin/python -m scripts.demo_renter --hold 30          # a few times: revenue for the buybacks
docker stop spare-localnet                                 # when done
# a deploy mid-run: add --kill-gateway-after 600 --outage 3 --graceful (SIGTERM, restart 3 s later)
```

Start `local_stack` as soon as the node answers (about 10 s after `docker run`). The node keeps state for about 256
blocks (about 75 s) and there is no archive for `local`, so validators that start later cannot read the start of
their backfill: they record a scan gap (an `error` line `scan_gap` such as "chain state of blocks 0..386 is pruned
on this node", `/readyz` 503 with `chain_history` false) and are not ready until the gap is older than the scoring
window (roughly 12 minutes in the demo profile). Seen on 8 Dec 2026 with the container started two minutes early.

What to expect (demo profile: 60 s ledger periods, 8 s grace, 20 s commit deadline, 1200-block attestation periods
of 0.25 s blocks, buybacks every 5 periods, weights every 120 blocks, TAO/USD fed at $2 so that a few cents of
revenue already reach the chain's 0.002 TAO minimum stake):

* Attestation period 0 anchors at block 1 (`spare.protocol.attest.anchor_block`), because the genesis block has no
  timestamp to check `K_ser` against, so the phones are admitted within seconds on a fresh container (before the
  change, period 0 anchored at block 0, its bundles failed with `bad_chain` and phones waited for block 1200).
* The miners get both validators as static probe links (`SPARE_MINER__VALIDATORS` in their env files): subtensor
  refuses loopback axons (`InvalidIpAddress`), so metagraph discovery finds no validator on a localnet.
* Periods before the gateway's first period are judged `unchained` by the validators' ledger checks (there is no
  file for them), but once a validator verified the gateway's first period they are left out of its scoring and of
  `GET /v1/status` (neither good nor bad).
* Hidden jobs open the check page under `<validator public_url>/c` (`ValidatorConfig.challenge_base_url` unset);
  the validator serves it and the simulated phones fetch it over HTTP, like a phone's browser.

### Observed on subtensor-localnet:v498 (8 Dec 2026, contract v1.4, demo profile, 21 minutes)

Fresh container, `local_stack --network local --profile demo --reset --duration 1260 --kill-gateway-after 600
--outage 3 --graceful` started as soon as the node answered (7 s after `docker run`), fifteen demo-renter rounds (REST
and MCP, 10 to 25 s holds: ten rentals, three asking for `pixel-10`, which no phone attests, and two that found no
Pixel 8a free after the restart) and one 80 s hold across the gateway restart. Everything below was read back from the chain (`ws://127.0.0.1:9944`), the validators' `/v1/status` and
stores, and the gateway's ledger API and database. The node made a block about every 0.31 s (3967 blocks in 20.5
minutes), so an attestation period took about 6.2 minutes:

| Check | Result |
|---|---|
| bootstrap | subnet 2, uids: owner 0, validators 1-2, miners 3-5; 13 s from the node's first answer to the processes' start |
| admission | from the start: each of the 6 admissible phones (3 + 2 + 1) admitted 1 to 2 s after its host connected, on the gateway's own liveness nonces (attestation period 0 anchors at block 1), and never withdrawn while its host was connected; both validators verified 7 bundles and rejected 1 (untrusted root) in each of attestation periods 0 to 3 |
| `sd1` device-set commitments | every miner for attestation periods 0 (blocks 55-60), 1 (blocks 1206-1207), 2 (block 2408) and 3 (block 3607); miner 3's set counts 2 phones |
| `sp1` ledger commitments | 21, one per 60 s period (29945806 to 29945826), all `committed`; every period from the gateway's first one `good` on both validators (10 of 10 in the last window); the 29 periods before it are `unchained` in the stores and left out of `GET /v1/status` |
| availability | every full period's header has `up_ms` 60000 except one with 58168 (a 1.8 s pause of the ledger ticker) and the restart's with 55768 (4.2 s down); `uptime` 1.000 for miners 1 and 2, 0.998 for miner 3; probes 120 / 80 / 40, all OK |
| buybacks | four runs (at the close of periods 29945810, 815, 820 and 825), each one `AddStakeBurn` per miner hotkey signed by the buyback coldkey, 12 in all (4 082 500 to 56 144 500 rao), all `done` in the gateway's `buyback_burns` and re-checked at finality (`buyback_final_block` 4165, none retracted); each listed in the next period's header with its hotkey and range (`first_period`..`last_period`: the run's five periods, the first run from each miner's first revenue); `buybacks_rao` 222 345 500 over the last window on both validators |
| hidden jobs | validator 1: 47 passed, 3 failed, 1 aborted; validator 2: 44 passed, 5 failed, 1 aborted. Every failure is miner 3's unreliable phone (`lease ended provisioning_failed`); the two aborted jobs ran on miner 1's phones when the gateway stopped (`ConnectError`) and were never counted; passed jobs' leaves `match` (the newest still pending). Drawn per job: `max_minutes` 5, 10, 15 and 30 (about 1 : 2 : 1 : 1, always the lease's reservation), 1 to 3 extra taps or swipes in 27 to 28 different orders, holds of 5.4 to 19.9 s |
| reliability | on both validators every miner's `reliability` equals `min(r_hidden, r_real)` recomputed from its hidden-job tally and the window's available entries (miner 3: r_hidden 0.83 / 0.70 against r_real 0.92) |
| gateway restart | SIGTERM after 10 minutes: the gateway marked itself stopping, stopped in 0.28 s and was healthy again 4.3 s after the signal; the hosts were back 4.3 to 5.2 s after it, within the 10 s grace. The demo renter's lease (active at the stop) went on and ended `released`, its 80 s billed; no lease ended `device_lost` or `provisioning_failed` around the restart, and the available entries of its periods count no failure. The two hidden-job leases then running stayed open until they expired 11 minutes later, holding two of the four Pixel 8a phones (two MCP rounds asking for `pixel-8a` found none free); the validator now releases such a lease once the gateway is back |
| weights | set about every 120 blocks by both validators (33 sets each); at the end validator 1 0.521 / 0.464 / 0.015, validator 2 0.522 / 0.465 / 0.013 |
| incentive | on chain at block 3967: miner 1 0.5208, miner 2 0.4647, miner 3 0.0145 |
| demand | the headers carry only `pixel-8a` and `pixel-9` (served renters only); no unmet demand |
| scores | miner 1 3 verified phones (r 0.968); miner 2 2 verified + 1 `duplicate` (r 0.957 to 0.962); miner 3 1 verified + 1 rejected (`untrusted_root`, listed with `stale_bundle` because it never verified), r 0.70 to 0.83 and gated |
| ops | `/metrics` 200 on loopback from all six processes; every `/readyz` ready, the validators' with `chain_history` (no scan gap) and `probes` |
| logs | no errors; warnings only for the sim trust root, the refused loopback axons (`InvalidIpAddress`), miner 3's unproven announcement (`host_fault`, `unproven_announcement`) and the unreliable phone's refused sessions; every process stopped on its own (validators within 6 s; the gateway with code -15, uvicorn re-raising the SIGTERM after its graceful shutdown) |

Notes from the run:

* The young localnet's realized miner emission over a 10-period window is tiny (0.026 TAO at minute 16), so the
  fake-rail burns exceed `u_max x E` and `u_eff` is 0.9: usage dominates the weights.
* The two validators' weights differ until every device has a passed hidden job from each validator (usage counts
  only devices with one, ARCHITECTURE §10.3; hidden jobs are each validator's own). Here miner 1's first rental, on
  its Pixel 9, paid it nothing until that phone passed a hidden job, so miner 2 held 0.9 of the weight for a few
  rounds (in the v1.3 run the first windows differed alike, by minute 16 the vectors agreed within 0.002). Yuma
  clips the difference. In the in-process test both validators run the same jobs and agree within 1e-6.
* Localnet nodes keep state for about 256 blocks. Block timestamps are therefore read from the raw block body
  (`Timestamp.set` inherent, decoded with the current runtime), and a validator whose window start is pruned
  extends its earliest emission snapshot back to it (`snapshot_pruned` in its log). Validators that must agree
  exactly on emission need an archive node (`SPARE_CHAIN_ARCHIVE_ENDPOINTS`, see "Chain history, audits and
  retention" below).
* The TAO/USD oracle feed goes stale after 300 blocks (75 s). Reading the price is unaffected, but minting gamma
  (`BittensorAdmin.mint_gamma`) re-feeds it first; a gamma-rail demo needs that call or a periodic feed.
* The outage scenario (`--kill-gateway-after`, SIGKILL) was run on the fake chain; on the demo profile an outage must
  last longer than period + 20 s commit deadline (more than about 2.5 minutes for two late periods). The restart
  scenario (`--graceful`, SIGTERM) above stays well inside both.

Re-check after the final review (8 Dec 2026, contract v1.5, 9 minutes, graceful restart at minute 5, 13 renter rounds
over REST and MCP): 47 leases released, 6 `provisioning_failed` (all miner 3's unreliable phone) and 1
`gateway_shutdown` at the restart (no failure counted); no lease was left to expire, so the hidden jobs the restart
interrupted were released; every period from the gateway's first was good on both validators, three burns done (one
per miner hotkey), weights set 14 times, and no error line in any log.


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
  Both read the chain from the root, so certificates a keybox holder adds below its batch key change nothing: only
  Google's exact RKP shape counts as RKP, the batch key is the certificate two below the root, and a factory chain
  longer than Google's gets the shadow reason `factory_fanout` (rule `factory_layers`). Sim phones use RKP-shaped
  chains, so none of this shows in the demo.
* A phone is admitted only while it proves that it is alive: the gateway has each phone sign a nonce of its own
  (`validator_hotkey` = the gateway signing key) every `liveness_interval_s` (half the probe interval: 0.5 s in the
  test profile, 7.5 s in the demo) and withdraws a phone without a proof for two intervals plus the clock tolerance
  (reason `no_liveness`). A phone announced again after `DeviceGone` or a reconnect is asked at once and admitted
  after it answers. Leased phones prove themselves with their receipts.
* A `DeviceGone` from a socket that does not hold the phone changes nothing (host fault `foreign_device_gone`), and
  a socket replaced while the gateway still checks its `Hello` stops there. Nothing reaches a host before its
  `Welcome`. A host that stops reading its socket (a send not taken within 10 s) or answers no ping for three ping
  intervals is dropped at once (`send_timeout`, `no_pong`), so its phones go offline.
* A status list download with no entries, or with fewer than half the last good copy's, is refused and the last
  good copy kept (`error` log line, `spare_status_list_refused_total{reason}`); a certificate on a new list withdraws
  the phone at the gateway at once, as validators already did.

## Availability, leases and commitments

* Availability is measured in time. Each period header carries `up_ms` (how long the gateway's ledger ticker ran;
  a tick credits at most two tick intervals, so downtime is never credited) and `GET /v1/ledger/periods/<p>/available`
  serves one entry per phone, `device_pub|admitted_ms|leases|failures`: the time the phone was admitted (verified,
  connected and recently proven alive, idle or leased), the leases that ended on it in the period (every failure, and
  of the others one per renter that was requested by filter and billed at least one receipt interval: a free lease
  released at once counts nowhere) and the failures among them (`provisioning_failed`, `host_error`, `device_lost`). Validators score a phone's admitted share
  of the up time of the window's GOOD periods, times its probe success while admitted; a gateway outage shrinks both
  alike and costs miners nothing. Real lease failures lower a phone's reliability next to the hidden jobs.
* A host that ends an active lease on its own may report only `expired` (at the lease's expiry), `device_lost` or
  `host_error`; any other reason (`released`, `gateway_shutdown`, `insufficient_funds`, ...) or an early expiry ends
  the lease `host_error` and counts as a host fault (`spare_gateway_host_faults_total{reason="bad_end_reason"}` or
  `"early_expiry"`). Endings the gateway starts keep the gateway's reason.
* A gateway stop (Ctrl-C, SIGTERM, a deploy) never costs a miner: the gateway knows it is stopping before uvicorn
  closes the hub sockets, so a lease still provisioning ends `gateway_shutdown`, and a lease whose host does not come
  back after a restart ends `gateway_shutdown` too, never `device_lost`. A host that closes its own socket fails its
  provisioning leases (`provisioning_failed`), whatever close code it sends.
* Demand counts requests by filter only: a renter is served once its lease is active, and unmet only when it asked
  for a model that phones on the network attest, none of which has been free for 30 s, could pay the reservation and
  has paid before (a charged lease, or a top-up older than a day); a renter counts unmet for at most four models per
  period, and a header carries at most 256 demand classes (the most requested). A demo renter that tops up and asks
  for a sold-out model at once therefore adds no unmet demand.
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

## Hidden jobs

* Each validator rents phones like a renter and draws every job from a seed: the lease asks for 5, 10, 15 or 30
  minutes (10 twice as often), the job keeps the phone for 1 to 4 receipt intervals (60 to 240 s in prod, 5 to 20 s
  in the demo, 0.5 to 2 s in the test profile) and runs a screenshot, the check page and one to three taps and swipes
  in a random order with pauses between them. Up to eight jobs run at once, never two on one phone; a validator with
  nothing to test looks again within a minute.
* The check page is served by the validator itself at `GET /c/<token>` on its listen address while the job runs. It
  shows the token, the attested model and Android release, the screen and `Code: <8 hex>`, an HMAC of the token under
  a secret that never leaves the validator process, so a host that makes the page up from the URL fails. The
  validator's `public_url` (or `SPARE_VALIDATOR__CHALLENGE_BASE_URL`, which must lead to the validator's `/c/<token>`;
  simulated phones fetch only `/c/<token>` paths) must therefore be reachable from the phones: a job whose page was
  never loaded fails with "the page was never loaded" in its reason. Simulated phones load the page over HTTP with a
  3 s timeout and show a load error when it fails; renters' other URLs stay offline on simulated phones.
* A job fails only for what the miner answers for: a lease that does not start, ends `device_lost`, `host_error` or
  `provisioning_failed`, an action the phone failed or did not answer in time (the validator waits 5 s longer than the
  gateway, so a connected but silent host gets the gateway's `action_timeout`), a wrong screenshot, or a check page
  that does not show. A gateway that errs, is unreachable or restarts during the job aborts it (`aborted`, never
  counted), also when the lease ends `device_lost` afterwards; a host that reconnects within the grace only delays the
  job. A lease the job could not release then is released again (1 s doubling to 30 s) as soon as the gateway is
  back, so it does not hold the phone until its expiry. Relayed nonces work alike: the validator waits 2 s longer than the relay (two probe timeouts, at least 1 s),
  so a connected host that ignores one is a `timeout` probe, and only a relay without any answer leaves it `unknown`.
  A host that drops or replaces its hub socket while a relayed nonce waits for its answer gets `action_timeout` too
  (a `timeout` probe); `device_lost` (`unknown`) is only for a host that was not connected when the relay asked, or
  a gateway that is shutting down.
* Phones a validator only reaches through the gateway relay are tested too (their screen comes from the gateway's
  offer).

## Chain history, audits and retention

* Reads of state a node no longer keeps go to `SPARE_CHAIN_ARCHIVE_ENDPOINTS` (a JSON list, e.g.
  `'["wss://archive.example:443"]'`), else to the SDK's pool for the network: Finney's public archives, none for test
  and local. A validator started on a testnet or localnet node long after its first blocks needs one to backfill.
* A block range the chain scan cannot read (pruned and no archive) is recorded as a gap: an `error` log line
  `scan_gap` and `spare_validator_scan_gaps_total`, `/readyz` answers 503 with `chain_history` false, and the periods
  whose commitments may lie in the gap show `unknown` in `GET /v1/status` (they pay nothing, and nobody is blamed).
  The newest commitment of every hotkey is still read. The validator reads a gap again every minute while caught up,
  so adding an archive endpoint and restarting closes it; a gap older than the scoring window is dropped.
* Once caught up, a scan step reads the owner's commitment, and every hotkey's only every 32 blocks (or every eighth
  of an attestation period, if that is shorter), walking back through any record written in between.
* Each validator draws its leaf audits with a secret key kept in its store, so the gateway cannot tell which leaves
  it audits. An audit the gateway does not answer while it serves its ledger head makes its period `file_unavailable`
  once settled (until answered), and gateway-fraud evidence (`withheld`) after a whole window
  (`spare_validator_withheld_audits_total`).
* Emission `E` is integrated at fixed blocks only (the window's ends and the emission stride blocks between them),
  so validators on the same chain compute the same `E`.
* Refunds (adjustment leaves) count only against a card lease leaf of a GOOD period with the same miner and phone,
  and never beyond its amount; leases older than the validator's first verified period (or 180 days) count as
  published. `GET /v1/status` counts the others by reason under `ignored_adjustments`.
* The store keeps what the scoring window needs and prunes the rest every ledger period (at most once a minute):
  chain data from the window's start block, ledger data for twice the lookback, probes for the window, hidden jobs for
  7 windows, verdicts and device-set commitments for 64 attestation periods, the card lease index for 180 days
  (`store_pruned` in the log). `GET /v1/status` is cached for 2 s and reports the last block the scan saw.
* A validator store moves to schema 5 on its first start (nothing is dropped).

## Burns, refunds and gamma

* Every buyback interval the gateway burns, for each miner, β times that miner's own card lease revenue (on mock and
  local also the fake rail's), with one `StakeBurn` whose hotkey is the miner's. A miner owed less than the chain's
  0.002 TAO minimum waits for the next run. On the demo network the burns therefore name the miners' hotkeys, not the
  owner's, and each validator's `GET /v1/status` shows per miner `burn_scales` (the share of its revenue burned for
  it) and `usage_debt_uusd`. A refund never lowers a burn.
* Burns are sent by their own loop. If the answer to a burn is lost, or the submission failed in a way that does not
  prove the burn never landed (only a failure in a block, `ShieldInnerExpired` and the pool's `AncientBirthBlock`,
  `BadProof` and `Payment` refusals owe the amount again), the burn is found on chain a few blocks later and never
  sent twice; it is sent again only once its 128-block era is finalized without it. On a node that pruned those
  blocks the buyback coldkey's nonce decides: a burn uses two nonces when MEV-shielded (test and finney: the shield's
  carrier and the burn), so only a nonce advanced by both proves it (an `error` log line `buyback_unlocated` and the
  metric `spare_gateway_buybacks_total{outcome="unlocated"}` mean it was included but could not be located), and a
  carrier alone is sent again after the era. A burn recorded at inclusion is checked again once its block is final:
  if a reorg dropped or moved it (`buyback_retracted`, `outcome="retracted"`), it is pending again, found where it
  landed or sent again after its era.
* Card refunds and disputes (the Stripe webhooks `charge.refunded` and `charge.dispute.created` on
  `POST /v1/stripe/webhook`) follow the money: lease charges are paid from the oldest card payments first, and a
  refunded or disputed payment is taken back from its own unspent money first and then from the card leases it paid
  for, newest first, as adjustment leaves in the open period; validators charge those to the miners as a debt on
  their weight. A dispute freezes the account. The money it takes back includes what open leases hold in their
  reservations, so when such a lease of the frozen account ends, the part of its charge that the card balance no
  longer covers is taken back from that lease as an adjustment leaf (`card_clawback`). Every card top-up asks for
  3-D Secure.
* The gamma poller reads every spend at the service hotkey with one chain read per poll, and the link rows of the
  hotkeys that spent only; an account may hold five open link challenges and link five hotkeys. Headers carry `gamma_spent_cum_uusd` (what the linked hotkeys spent)
  and `gamma_revenue_cum_uusd` (all gamma revenue so far); validators check that they chain, that revenue never
  exceeds the spend and the spend never exceeds the chain's, and count the window's gamma revenue as burned only
  then (a broken claim zeroes the window's usage as gateway fraud).
* State from before this change: a gateway database moves to schema 3 only if it holds no closed period (its headers
  have the old gamma and buyback fields); otherwise use `--reset` (localnet) or a new run directory. A validator store
  moves to schema 4 and starts its ledger checks over from the gateway's head (the stored period files of the old
  format are dropped).

### Round 3: burns by period, refunds by phone, one gamma count

* Each burn covers the periods it lists: the header of the period it was recorded in names, per `BuybackRef`, the
  miner and `first_period`..`last_period` (carried-over periods included). Validators score card leases
  `card_usage_delay` periods behind the window (buyback interval + settlement + 1: 7 minutes on the demo profile, 8 s
  on the test profile, 27 hours in prod), each scaled by the burn that covers its period, so a card rental earns
  nothing in its first few windows and then its full share. The fake rail (mock, local) still counts in the window
  itself. A miner owed less than the minimum is carried to the next run until its oldest revenue would leave the card
  window; then the gateway burns the 0.002 TAO minimum for it.
* Refunds are debts on the hotkey that earned the refunded lease, then on whoever holds the refunded phone now (see
  round 4 below), a seventh of each refund per window for seven windows. `GET /v1/status`
  shows per miner `usage_debt_uusd` (this window's share) and `unrecovered_refunds` / `unrecovered_refunds_uusd` for
  refunds nobody can be charged for.
* Adjustment leaves exist only on the card rail (any other makes its period `bad_leaf`), and the gamma count never
  restarts or goes down: a gateway whose ledger is started over (a new state directory) is gamma fraud for every
  validator that saw the old ledger, until its count passes the old one. Start validators over with the gateway
  (`--reset` does both).
* Real leases only ever lower a phone's reliability: `r = min(r_hidden, r_real)`, so renting one's own phone never
  makes up for failed hidden jobs.
* State from before this change: a gateway database moves to schema 4 only if it holds no closed period (its headers
  list burns without their periods); otherwise use `--reset` (localnet) or a new run directory. This change needs no
  validator store migration (the validator round below moves the store to schema 6).

### Round 4: who repays a refund, which leases count, refunds in steps

* A refund is a debt of the hotkey that earned the refunded lease first, while it is registered; only what that
  hotkey's weight cannot absorb passes to whoever holds the phone now. Moving the phone to a fresh hotkey therefore
  sheds nothing (it used to cap the debt at that one phone's weight). `usage_debt_uusd` shows what each of the two
  is charged in the window.
* A phone's `leases` count every failure, but a lease that did not fail only once per renter and period, and only
  if it was requested by filter and billed a receipt interval. Renting a phone by its `device_pub` (the validators'
  hidden jobs do) or again and again adds nothing, so paid self-rentals cannot win back reliability that failed
  real leases cost.
* A card payment refunded in several steps (Stripe reports the cumulative amount) takes each lease it paid for its
  part once; the gateway keeps what each payment's refunds took per lease (`card_refund_leases`).
* A refused burn is owed again with its periods, together with the same miner's later burns that were still queued,
  so the next burn covers one unbroken range of periods.
* A lease that waited for its host since a gateway restart ends `gateway_shutdown` also when the host comes back
  without it.
* Known limit, accepted for now: a miner whose card revenue stays under the chain's minimum burn per buyback run
  (β × revenue below 0.002 TAO) is paid 56 to 77 % of its usage pay, depending on where in the run its rentals fall,
  because revenue carried to a later run is paid only in the windows after that run's burn.
* State from before this change: a gateway database moves from schema 4 to 5 on its first start and keeps its
  ledger. What earlier refunds took per lease is not known for payments refunded before the step.

### Round 3: validator operations

* Every probe path has its own deadline: the probe link within the probe timeout (sending the nonce included, so a
  host that stops reading is a `timeout`), the relay as before, the miner's public endpoint within two probe timeouts
  and read as a stream of at most 4 KiB (a slower or longer answer is a `timeout`, never buffered). A probe that still
  runs past the sum of the three plus 3 s is dropped with an `error` line `probe_stuck`, and a probe that fails is
  logged (`probe_failed`) without ending the round. `/readyz` adds `probes`: false once no probe round ended for three
  probe intervals.
* A host that closes or replaces its probe link while a nonce is pending gets a `timeout` probe (log
  `probe_link_closed_on_nonce`): closing the link is no way out of a probe the phone would fail. Nonces pending on
  links the validator closes itself (shutdown) stay `unknown`. When a host reconnects, its old link stops at once: the
  rest of its `Hello` and the messages it queued are dropped, so reconnecting never stacks identity checks.
* Bundle intake and the bundle checks read the chain head and the finalized block at most once a second, a fresher
  value at most every 0.25 s whatever arrives; a bundle more than two attestation periods past the head is refused
  without a read. A changed spec re-verifies only `model_mismatch` rejections, each bundle at most four times per
  period in all (replacements included). A proven bundle stored after an unproven one of the same phone, period and
  hotkey (for example once the operator listed a new agent signing digest and restarted) clears that rejection and is
  verified at once. `GET /v1/status` builds one document at a time for all requests waiting.
* While its interval runs, the weights loop reads only the chain head: the due block follows from its last weight set,
  and the metagraph is read only at the start and after a set that failed (the v1.3 localnet run measured 0.36 full
  metagraph reads per block, almost all from this loop).
* `kid_conflict`: a `K_id` bound to two `device_id`s by ok, unrevoked verdicts of the last 64 attestation periods is
  rejected; a phone that carries one of those `device_id`s keeps it when it attested it first (its own first binding
  is at most one attestation period newer: a bundle can be dated one period back), else it is rejected too. A leaked
  keybox that attests a victim's serial no longer takes the victim's phone out of the scoring, and a new status list
  that revokes the keybox ends all its bindings at once, old ones included.
* State from before this change: the validator store moves to schema 6 on its first start (the `kid_bindings` table
  is dropped: a binding is an ok verdict now; nothing else changes). Every migration step is one transaction: a step
  that fails (a full disk) leaves the store at the schema it had, and the next start runs it again once the cause is
  fixed. A store a newer validator wrote is refused (`StoreSchemaError`) and left untouched.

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
* Request bodies are capped (gateway 64 KiB, the MCP mount included, Stripe webhook 1 MiB, miner public endpoint
  4 KiB) before they are read or authenticated; host fault metrics use fixed reason codes, and every metric keeps at
  most 1000 series.
* No WebSocket server negotiates permessage-deflate (a compressed message inflates up to the size limit before
  anyone can check it). The gateway takes WebSocket messages up to 4 MiB + 64 KiB; on the hub every message after
  `Hello` is checked against 4 MiB before it is parsed, and the anonymous live-stream socket closes with 1009 a first
  message that is not text of at most 256 bytes, unparsed.
* Rate limits answer `rate_limited` (429): sign-ups per client address (an IPv6 client by its /64: 20 at once, then one
  per 2 s) and 100 at once in total (then 5 per second); per account lease requests (10 at once, then one per second,
  REST and MCP alike), top-ups (5 at once, then one per 10 s: a card top-up opens a Stripe Checkout session), view
  tickets (10, then one per second) and gamma link requests. A lease has
  at most 4 live view tickets (a new one replaces the oldest). The rate-limit tables forget a key once its bucket is
  full again and keep at most 100 000 keys.
* `GET /v1/network/stats` is computed at most every 5 s, from two lease indexes, so polling it cannot hold up leases,
  receipts or period closing; a number can therefore be up to 5 s old (the website adds its own 10 s cache).
* Loops are supervised: a validator loop that crashes is restarted (1 s doubling to 60 s) and `/readyz` reports
  `loops` false meanwhile; a miner's attestation survives any error and its `/readyz` adds `attest` (done with the
  current or previous attestation period). A refused `sd1` is retried until the period ends.
* A real phone's agent must prove `K_id` after every reconnect (an app squatting its socket name cannot), and the
  gateway re-checks its newest ledger commitment once final, committing again if a reorg dropped it. The agent
  never gives the name up for good: after a restart it removes leftover users first (stopping their apps), then
  retries the bind (0.5 s doubling to 30 s) for as long as its service runs.
* `SPARE_FORBIDDEN_COLDKEYS` entries match by public key in any SS58 format, also against the coldkey that signs,
  and a malformed entry stops the process; a wallet whose coldkey file and `coldkeypub.txt` differ is refused.

## Miner host and agent

* A miner restart during a lease keeps the receipts in time: the host's state (schema 2; a state file of schema 1 is
  migrated on the first start) keeps each lease's last receipt time, and a session adopted after the restart ticks as
  soon as that receipt is an interval old, so a restart within the reconnect grace costs no billing.
* A validator that floods its probe link with requests the host refuses (more than ten times its nonce budget per
  phone within one probe interval) has the link closed and redialled ever more slowly; refusals are answered at once,
  counted in `spare_miner_nonce_refusals_total{reason}` and logged in one line a minute. The public endpoint answers
  503 beyond 1024 requests at once.
* A refused `sd1` commitment no longer holds back the phones whose attestation failed: they are retried every few
  seconds while the commitment waits for its next attempt, and every attempt commits the phones attested by then.
  A phone attested after the commitment landed does not break it: validators also try the bundles that had arrived
  by the commitment's block time (their own clock against the chain's, so keep validator clocks in sync).
* The first identity an adb phone enrolls is pinned in the miner's state (by the SHA-256 of its serial), so after a
  restart an app answering on the agent's socket name is refused and the phone waits for its agent. After a factory
  reset (a new `K_id`) start the host once with `spare-miner --reenroll adb:<serial>`.
* A screenshot too large for the hub (the gateway takes messages of at most 4 MiB, but a renter may ask for 4096 px at
  quality 95, about 5 MiB of noise) is encoded again by the host until it fits (`screenshot_shrunk` in its log), and
  any other result that cannot fit answers `device_error`, so no renter can make the gateway drop a host's socket.
* The agent's private DNS check is bounded (5 s connect, 5 s per read, 15 s in all), the `private_dns` step counts as
  applied only when the mode and host read back from the device show it, and a failing accept on its socket
  backs off (50 ms doubling to 5 s); the Android checks run without the SDK:
  `JAVA_HOME=/opt/homebrew/opt/openjdk android/tools/jvm-check.sh <deps> <out> <android-all.jar>`.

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
