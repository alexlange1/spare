# 01 — Bittensor SDK, chain APIs and localnet for Spare

Research brief, 8 Dec 2026. Everything below was checked against source unless it is marked **UNVERIFIED**.

**Sources and versions**
- Installed SDK `bittensor 11.3.7` (25 Nov 2026), read-only at `~/bittensor-scout/.venv/lib/python3.12/site-packages/bittensor`. I also diffed it against the `11.3.8` wheel (3 Dec 2026). The files that matter here are byte-identical: `http_auth.py`, `intents/weights.py`, `intents/commitments.py`, `intents/serving.py`, `intents/registration.py`, `intents/governance.py`, `metagraph.py`, `client.py`, `signing.py`, `wallet.py` and `settings.py`. The only change is a new `bittensor/services.py` (the service discovery client).
- Chain source: `github.com/RaoFoundation/subtensor`, branch `main`, pushed 7 Dec 2026. The SDK now lives in that monorepo under `sdk/python`. Runtime source is mirrored at `https://www.bittensor.com/code/raw/<path>`.
- Docs: `docs/guides/*.mdx` and `docs/concepts/*.mdx` in that repo, which are the pages behind bittensor.com/docs.
- Live Finney reads only, no transactions, at block 9,673,936: spec_version **498**, block time 12.0 s.
- **The organisation was renamed.** `opentensor/*` now redirects to `RaoFoundation/*`. `RaoFoundation/bittensor`, the v10 SDK with Axon/Dendrite, is **archived**: its last release is v10.5.0 (25 Jun 2026). `RaoFoundation/bittensor-subnet-template` is **archived** too.

---

## 0. Headline findings that change Spare's design

1. **bittensor 11.x has no Axon, Dendrite or Synapse.** Calling `bt.Axon` raises `AttributeError` with a pointer to the replacement. The replacement is plain HTTP plus `bittensor.http_auth`, a protocol called `btauth/1` that adds hotkey-signed request headers. Spare's miner, validator and gateway servers will be FastAPI (or any framework), and the clients httpx.
2. **The chain has a native "service + gamma" payment rail.** It is live on Finney: `GammaEnabled=True`, and a TAO/USD oracle was fed 12 blocks before my read. A renter mints USD-denominated gamma, which **burns alpha** (the same accounting as a buyback), and spends it at the owner's service hotkey. The gateway credits that spend by reading `gamma_spent`. The service document format already lists `openapi` and `mcp` endpoints. This fits "pay in TAO, revenue buys back the token" almost exactly.
3. **A native buyback extrinsic exists.** `SubtensorModule.add_stake_burn` is wrapped by the `bt.StakeBurn` intent. It buys alpha and burns it atomically and emits an `AddStakeBurn` event.
4. **Emission share is now based on EMA price, scaled by `(1 − MinerBurned)` and passed through a soft gate.** `MinerBurned` is the fraction of miner incentive that went to **subnet-owner hotkeys**. The classic trick of sending unearned miner emission to the owner UID therefore **shrinks the subnet's TAO emission**. Spare's plan to cap the usage pool at buybacks must not dump the remainder on the owner hotkey (see §9).
5. **Commit-reveal is on by default, and it is timelocked (drand).** The SDK's `SetWeights` picks the path automatically, and the chain reveals the weights itself. There is no reveal call.

---

## 1. Networking layer: Synapse / Axon / Dendrite → `btauth/1`

### 1.1 What v11 does
`bittensor/__init__.py` (v11.3.7) maps `axon`, `Axon`, `dendrite`, `Dendrite`, `Synapse`, `StreamingSynapse`, `SubnetsAPI` and `Tensor` to this error:
> "v11 has no miner/validator networking stack (axon/dendrite/synapse); publish your endpoint with the ServeAxon intent, keep your own HTTP layer, and authenticate requests with bittensor.http_auth"

`AsyncSubtensor`, `MockSubtensor`, `bt.logging`, `bt.Config` and `bt.Keypair` were removed as well. Hints point to the replacements.

### 1.2 `bittensor.http_auth` (module `bittensor/http_auth.py`)
Constants: `PROTOCOL="btauth/1"`, `VERSION="1"`, `DEFAULT_MAX_AGE=10.0` s, `DEFAULT_ALLOWED_SKEW=2.0` s.

| Header | Value |
|---|---|
| `X-Bittensor-Version` | `1` |
| `X-Bittensor-Hotkey` | sender ss58 |
| `X-Bittensor-Receiver` | receiver ss58. Optional, but `verify` requires it by default |
| `X-Bittensor-Nonce` | `time.time_ns()` as a decimal string |
| `X-Bittensor-Crypto` | omitted for sr25519. Otherwise `ed25519`, `hashed` or `hashed-ed25519` |
| `X-Bittensor-Signature` | `0x` followed by hex |

The signed payload is eight lines joined by `\n`, with no trailing newline:
1. `btauth/1`
2. the scheme
3. the method in upper case
4. the raw path plus `?query`, exactly as sent and percent-encoded
5. `sha256(raw body)` as lower-case hex
6. the nonce
7. the sender ss58
8. the receiver ss58, or `-`

You can reproduce it with `bt.http_auth.build_payload(...)`.

Signatures:
- `sign(wallet, *, method, path, body=b"", receiver_ss58=None, nonce_ns=None) -> dict[str,str]`. It is synchronous and uses the hotkey role.
- `verify(headers, body, *, method, path, self_hotkey_ss58, expected_crypto_type=None, max_age=10.0, allowed_skew=2.0, require_receiver=True, nonce_store=None, now_ns=None) -> Caller`.
- `Caller(hotkey_ss58, nonce_ns, crypto_type)` is the authenticated sender.

Errors are all subclasses of `AuthError`: `MalformedAuth`, `WrongReceiver`, `StaleRequest`, `BadSignature` and `ReplayedRequest`. Their messages are safe to return to the caller.

**Gotcha: the trusted scheme is mandatory.** You must either pass `expected_crypto_type=bt.CRYPTO_SR25519` or call `bt.http_auth.configure_verifier(my_hotkey, trusted_sender_schemes={ss58: bt.CRYPTO_SR25519, ...})` once per worker process. Otherwise `verify` raises `BadSignature("no trusted signature scheme configured for sender")`. Never copy the scheme from the `X-Bittensor-Crypto` header.

Replay protection uses `InMemoryNonceStore(retention=60.0)`, which is per process. If you run several workers, back it with Redis using `SET NX EX`. `NonceStore` is a protocol with one method, `check_and_store(hotkey, nonce) -> bool`.

Other notes:
- Retries must sign a fresh nonce. httpx transport-level retries resend the old headers, and the server rejects them as replays.
- ML-DSA and Falcon (post-quantum) hotkeys cannot sign HTTP requests.
- "Hashed" hotkeys need `await bt.http_auth.prepare_signer(wallet, client=client)` before they can sign.

I ran this locally against 11.3.7. It signs, verifies, and rejects a replayed second verify with `ReplayedRequest`:
```python
import bittensor as bt
from types import SimpleNamespace
from bittensor.keyfiles import Keypair          # same class as bittensor.sp_core.Keypair
alice, bob = Keypair.create_from_uri("//Alice"), Keypair.create_from_uri("//Bob")
w = SimpleNamespace(coldkey=alice, coldkeypub=alice.public_only(), hotkey=bob)  # satisfies bt.KeyedWallet
body = b'{"x":1}'
h = bt.http_auth.sign(w, method="POST", path="/v1/job", body=body, receiver_ss58=alice.ss58_address)
caller = bt.http_auth.verify(h, body, method="POST", path="/v1/job",
                             self_hotkey_ss58=alice.ss58_address, expected_crypto_type=bt.CRYPTO_SR25519)
```

### 1.3 Server recipe (official guide `docs/guides/signed-requests.mdx`)
```python
from fastapi import Depends, FastAPI, HTTPException, Request
async def authenticated(request: Request) -> bt.http_auth.Caller:
    body = await request.body()                       # raw bytes BEFORE parsing
    target = request.scope["raw_path"].decode()       # NOT request.url.path (decoded)
    if request.scope["query_string"]:
        target += "?" + request.scope["query_string"].decode()
    try:
        return bt.http_auth.verify(request.headers, body, method=request.method, path=target,
                                   self_hotkey_ss58=MY_HOTKEY)   # after configure_verifier(...)
    except bt.http_auth.AuthError as e:
        raise HTTPException(401, str(e))
```
The old Axon `blacklist_fn` becomes a metagraph lookup: `n = mg.by_hotkey(caller.hotkey_ss58); n and n.validator_permit and n.total_stake >= ...`. Return 403 for a caller that verifies but is not allowed. Client side, use an `httpx.Auth` subclass with `requires_request_body=True` that signs `request.url.raw_path.decode()` and `request.content`. The guide contains a verified example.

### 1.4 Large payloads, timeouts and body limits
The SDK imposes nothing. The signature covers the sha256 of the raw body, so size is limited only by your framework.
- **Send a 200 KB JPEG as `image/jpeg` or `application/octet-stream` bytes, not base64 JSON.** Base64 adds about 33% and forces a JSON parse.
- Starlette/uvicorn have no default request-body cap. Add an explicit limit, for example 2 MB on job routes, through middleware or a reverse proxy.
- Choose timeouts per route. Old v10 dendrite defaults were 12 s for reference.
- For streaming screenshots, use a WebSocket or SSE route whose upgrade request is signed once with btauth, then session-scoped. A session token after one signed handshake is our design choice; `btauth/1` itself is per-request.

### 1.5 Publishing endpoints on chain
- `bt.ServeAxon(netuid, ip, port, protocol=4, version=1)` is signed by the **hotkey**. It writes `SubtensorModule.serve_axon` and starts no server. The coldkey pays the fee (`fee_filters.COLDKEY_PAYS_FEE_CALLS`). It is rate-limited by `serving_rate_limit`, default 50 blocks.
- `bt.ServeAxonTls(..., certificate="0x<1 algo byte + ≤64-byte pubkey>")` publishes a compact public key, not X.509. Miners could use it to publish an ed25519 key for end-to-end encryption.
- `bt.ResetAxon(netuid)` sets `ip=0, port=1`.
- Read endpoints with `MetagraphNeuron.axon` (`"ip:port"` or `None`).
- `bt.SetService(netuid, url, hotkey_ss58=None)` is coldkey-signed. The hotkey must hold a validator permit **or be the subnet owner hotkey**. The URL is http(s) and at most 256 bytes. See §5.3; **this is how the owner gateway should advertise its API and MCP server.**

### 1.6 Legacy v10 (do not use, for the record only)
I read the v10.5.0 wheel in a scratch directory:
- `bittensor.core.axon.Axon` wraps FastAPI. `self.app = FastAPI()` and `self.router = APIRouter()`, so extra routes could be added.
- `attach(forward_fn, blacklist_fn, priority_fn, verify_fn)` registers one route per Synapse class.
- `default_verify` checks the signature over `"{nonce}.{dendrite_hotkey}.{axon_hotkey}.{uuid}.{body_hash}"` and requires nonces per endpoint to increase.
- Dendrite uses aiohttp with a 12 s default timeout.

v10 depends on `async-substrate-interface`, `bittensor-wallet` and `cyscale`. It is not maintained against current runtimes (spec 498 has new weight and commitment calls), so **mixing it in would be a liability.**

---

## 2. Subtensor client (v11)

**One class covers both sync and async.**
- `bt.Subtensor(network="finney")` used directly is blocking. It runs its own loop on a daemon thread, needs no `close()`, and exposes `.block`, `.finalized_block`, `.time` and `.spec_version`.
- `async with bt.Subtensor(network) as client:` (or `client = await bt.Subtensor(network)`) yields the async `bt.Client` on the caller's loop.
- A given instance locks into one mode on first use.
- The underlying class is `bt.Client(network, *, policy=None, fallback_endpoints=None, archive_endpoints=None, retry_forever=False, substrate=None)`. Use `fallback_endpoints=[]` to pin a single node.

**Networks** (`bittensor/settings.py`):

| Name | Endpoint |
|---|---|
| `finney` | `wss://entrypoint-finney.opentensor.ai:443`, with fallbacks `wss://lite.chain.opentensor.ai:443` and `wss://lite.sub.latent.to:443` |
| `test` | `wss://test.finney.opentensor.ai:443` |
| `archive` | `wss://archive.chain.opentensor.ai:443` |
| `devnet` | `wss://dev.chain.opentensor.ai:443` |
| `local` | `$BT_CHAIN_ENDPOINT` or `ws://127.0.0.1:9944` |

Any `ws://` or `wss://` URL also works. Public endpoints allow about 1 request per second per IP, so validators and the gateway should run their own lite node.

**Reads.** Typed namespaces sit on the client: `balances`, `chain`, `collateral`, `delegation`, `epochs`, `gamma`, `hyperparameters`, `identity`, `leasing`, `locks`, `neurons`, `prices`, `staking`, `subnets`, `weights` and `limit_orders`. Every read also accepts `block=`. Two generic forms exist:
- `await client.read("<name>", **params)` reaches any of the roughly 120 registered reads.
- `await client.query(bt.storage.SubtensorModule.X, [keys], block=None)` reads raw storage. There is also `query_map`, `runtime` and `constant`.

**Metagraph.** `await client.subnets.metagraph(netuid, block=None, *, commitments=True) -> bt.Metagraph | None` makes one runtime-API call.

| Object | Fields and helpers |
|---|---|
| `Metagraph` | `netuid, mechid, name, symbol, block, tempo, last_step, blocks_since_last_step, owner_hotkey, owner_coldkey, num_uids, max_uids, price, moving_price, neurons, commitments, raw`. Helpers: `.hotkeys`, `.coldkeys`, `.validators`, `.neuron(uid)`, `.by_hotkey(ss58)` |
| `MetagraphNeuron` | `uid, hotkey, coldkey, active, validator_permit, last_update, block_at_registration, rank, trust, consensus, incentive, dividends, pruning_score` (all 0..1), `emission, alpha_stake, tao_stake, total_stake` (all `Balance`), `axon, identity, commitment, collateral_locked/min/earned` |

`client.neurons.all(netuid, lite=False)` returns the weights and bonds matrices as well.

**Block and epoch helpers:**
- `await client.block()` and `finalized_block()`.
- `client.blocks(finalized=False)` is an async header stream.
- `wait_for_block(n)`, `wait_for_timestamp(ts)`.
- `wait_for_epoch(netuid)` watches `LastEpochBlock`. **Do not compute epochs with modular arithmetic.** Owners can trigger an epoch early, so the schedule is stateful.
- Reads: `epochs.next_epoch_start_block`, `blocks_until_next_epoch`, `epoch_status`.
- `client.block_time()` returns 0.25 on fast-blocks chains. `client.is_fast_blocks()`.
- Events: `await client._substrate.events(block_hash)`. This is a **private** attribute, but it is the only events accessor.
- `await client.block_info(n)` returns the decoded extrinsics.

**Hyperparameters.** `await client.read("subnet_hyperparameters", netuid=N)` returns a dict. Live example, Finney netuid 135, 8 Dec:
```
epoch_consensus 1(Null)  tempo 360  immunity_period 5000  min_allowed_weights 1  max_weights_limit 65535
weights_rate_limit 100  activity_cutoff_factor 13889(per-mille of tempo)  serving_rate_limit 50
max_validators 1  commit_reveal_weights_enabled False  commit_reveal_period 1  yuma_version 3
owner/validator/miner_emission (u64 shares)  collateral_lock_share 0  gamma_enabled False  subnet_is_active False
```
Fresh-subnet defaults come from `init_new_network` in `pallets/subtensor/src/subnets/subnet.rs`:
- `max_allowed_uids=256`
- `max_validators=64`
- `min_allowed_weights=1`
- `immunity_period=5000`
- yuma3 on
- tempo 360

Storage defaults read on Finney: `CommitRevealWeightsEnabled=True`, `RevealPeriodEpochs=1`, `WeightsSetRateLimit=100`, `SubnetEpochConsensus=Yuma`. Single-value reads also exist: `weights_rate_limit`, `min_allowed_weights`, `max_weight_limit`, `immunity_period`, `reveal_period` and `commit_reveal_enabled`.

---

## 3. Setting weights

**Simplest form:**
```python
bt.set_weights(netuid, {uid: w, ...}, wallet="cold", hotkey="hot", network="finney",
               version_key=0, mechid=0, retries=2) -> ExtrinsicResult
```
It blocks, shares one connection across calls, and **raises `ChainError`** on failure.

**Async or full-control form:**
```python
res = await client.execute(bt.SetWeights(netuid=N, weights={uid: w}, version_key=K), wallet)
res.raise_for_failure()     # ExtrinsicResult(success, message, block_hash, extrinsic_id, fee, events, error, data)
```
`SetWeights` fields: `netuid, uids=None, weights=None, mechid=0, version_key=0, for_hotkey=None, raw_u16=False`.

What it does:
- **Preflight** checks registration and the rate limit, using `LastUpdate` against `WeightsSetRateLimit`. It does not check stake, permit or version key.
- **Conform** clips to `max_weight_limit` with `clip_to_max_weight`, quantises to u16 with `normalize` (max-upscale, zeros dropped), and enforces `min_allowed_weights`. A pure self-weight is exempt.
- **Dispatch:** if `CommitRevealWeightsEnabled` is set, the weights are timelock-encrypted through `bittensor_core.get_encrypted_commit_v2(...)` and submitted with `commit_timelocked_mechanism_weights(..., commit_reveal_version=4)`. **The chain auto-reveals at the drand round**, and `res.data["reveal_round"]` carries it. Otherwise it calls `set_mechanism_weights`.
- Helpers `normalize(uids, weights) -> (uids, u16vals)` and `clip_to_max_weight` live in `bittensor.intents.weights` and are re-exported from `bittensor.intents`.
- `version_key` must be ≥ the subnet's `weights_version`. Use it to force validator upgrades.
- On commit-reveal subnets, `LastUpdate` moves at commit time.
- Legacy salt-based `CommitWeightHash` and `RevealWeights` still exist; we don't need them.
- `bt.SetMechWeightDelegate` lets a hot "operator" key set weights for a validator hotkey (`for_hotkey=`). That keeps the validator key cold.
- **Null consensus:** only the single top-stake validator's row counts. The SDK checks the permit before signing. A row holds at most `2500 // mechanism_count` entries.

---

## 4. On-chain commitments (hourly ledger root)

There are two pallet calls.

**(a) Legacy `Commitments.set_commitment(netuid, info)`**
- Signed by the **hotkey**, which must be registered on the netuid (`AllowCommitments::validate`).
- `Pays::No`, so it is **free**. Deposits are 0.
- `MaxFields=3`.
- Space budget: `MaxSpace=3100` bytes per hotkey per netuid **per epoch** (read live on Finney). Every write consumes at least 100 bytes, which allows about 31 writes per tempo. One root per hour is far inside this.
- Only the **latest** record is kept in `CommitmentOf[netuid][hotkey]`. History comes from archive reads at earlier blocks or from `Commitment` events.
- It is refused (`FreeCommitmentDisabled`) if the owner enables a burn on mechanism 0, channel 0.
- `Data` variants:
  - `Raw(≤128 B)`, encoded in SCALE as `Raw0..Raw128`
  - `BigRaw(≤512 B)`
  - `BlakeTwo256`, `Sha256`, `Keccak256`, `ShaThree256` (each 32 bytes)
  - `TimelockEncrypted{encrypted, reveal_round}`
  - `ResetBondsFlag` (resets bonds; avoid it)

**(b) Channel commitments: `set_commitment_to(netuid, mecid, channel 0..255, hotkey, info, max_burn)`**
- Signed by the **coldkey** that owns the hotkey, with an optional owner-set floating burn.
- Each channel has its own budget per epoch and keeps up to 10 revealed entries.
- SDK: `bt.SetChannelCommitment(netuid, mechid=0, channel=0, data="", max_burn_tao=0, hotkey_ss58=None, encoding="utf8"|"hex", reveal_round=None)`.

The SDK has no intent for (a); submit it as a raw call. Signatures were verified against the generated `calls.py` and `intents/commitments.py`:
```python
from bittensor.intents.commitments import commitment_info
info, _ = commitment_info(f"sp1|{hour}|{root_hex}", encoding="utf8")   # ≤128 B → Raw<n>
res = await client.submit_call(bt.calls.Commitments.set_commitment(netuid=N, info=info),
                               owner_hotkey_wallet, signer="hotkey")    # Policy must allow_raw_calls
c = await client.identity.commitment(netuid=N, hotkey_ss58=OWNER_HK)   # Commitment(block, deposit, data, fields)
old = await client.query(bt.storage.Commitments.CommitmentOf, [N, OWNER_HK], block=b)  # history via archive
```
`client.subnets.commitments(netuid)` returns every hotkey's commitment with timelock status.

**Recommendation:**
- Use (a) from the gateway's **owner hotkey**. The hotkey can stay online; the coldkey cannot.
- Use an ASCII payload `sp1|<hour>|<root hex>`, 76 bytes, which fits a `Raw` field.
- Make the previous hour's root a leaf of each tree, so every root chains to the one before it.
- Validators poll every tempo and backfill gaps from an archive node.
- Keep payloads ASCII. The SDK's `data` decoder returns UTF-8 when the bytes happen to decode, which makes raw binary ambiguous.
- If we want 24 roots readable at once without an archive, channel `hour % 24` works. The cost is that the coldkey must sign; a proxy could avoid that.

---

## 5. Buybacks and verifying them

### 5.1 Card revenue → buy back and burn
`bt.StakeBurn(netuid, amount_tao, limit_price=None, rate_tolerance=0.05, hotkey_ss58=None)` wraps `add_stake_burn(hotkey, netuid, amount: TaoBalance, limit: Option<TaoBalance>)`, call index 132.
- It is signed by the coldkey and is **permissionless**: `do_add_stake_burn` in `staking/recycle_alpha.rs` has no owner check.
- It runs `add_stake_limit(allow_partial=false)` and then `burn_alpha` inside one transaction.
- Events: `AddStakeBurn{netuid, hotkey, amount, alpha}` and `AlphaBurned(coldkey, hotkey, alpha, netuid)`.
- It fails on root with `CannotBurnOrRecycleOnRootSubnet`.
- The SDK always sends a limit price, defaulting to the pool price plus 5%.
- `SubnetBuybackRateLimitExceeded` exists in the error table. **UNVERIFIED:** I could not find where the runtime enforces it. Test it on localnet.
- MEV shield: the CLI shields this call by default, but SDK `execute` does **not** unless you pass `shielded=True`. Pass it on mainnet.
- The buyback hotkey must be an existing hotkey account. Use the owner hotkey.

Plain staking, for reference:
- `bt.AddStake(hotkey_ss58, netuid, amount_tao, slippage_protection=True, rate_tolerance=0.05)` → `add_stake_limit`.
- `bt.AddStakeLimit(..., limit_price_rao, allow_partial=False)`.
- Minimum is 0.002 TAO plus the swap fee.
- Prices are in **rao per alpha**.

Money handling:
- `bt.Balance.from_tao("12.5")`, `bt.tao()`, `bt.alpha(x, netuid)`, `bt.rao()`. Units are tagged and refuse to mix.
- Wrap treasury keys in `bt.Policy(max_spend_tao=..., allowed_netuids=[N], allow_raw_calls=False)`.

### 5.2 How a validator verifies a buyback
- Primary check: scan blocks for `AddStakeBurn` events whose `hotkey` is the published buyback hotkey, and pair each with its extrinsic signer (`client.block_info(n).extrinsics`). Then sum the `amount` TAO per UTC day.
- The gateway also commits a daily "buyback receipt" (block plus extrinsic id) in its ledger.
- Pool state, for sanity checks:
  - `alpha_price` read (runtime `SwapRuntimeApi.current_alpha_price`, rao per alpha)
  - `alpha_prices`
  - `quote_stake` / `quote_unstake` (swap simulation, used to choose `limit_price`)
  - storage `SubtensorModule.SubnetTAO`, `SubnetAlphaIn`, `SubnetAlphaOut`, `SubnetVolume`, `SubnetTaoFlow`
  - `AlphaAssets.AlphaBurned`, a running burn counter. **UNVERIFIED:** I have not confirmed which burns increment it, and gamma mints and the burn slot probably do too, so use events.
- `Metagraph.price` and `.moving_price` (the EMA that drives emission share).
- Pools are Balancer-style weighted pools: `price = (w_alpha/w_tao) × TAO/alpha`, not the plain reserve ratio.

### 5.3 TAO payments through gamma (strongly recommended)
Gamma is described in `docs/guides/gamma.mdx` and `services.mdx`.
- **What it is:** dollar-valued credits per subnet, at 10^9 units per gamma.
- **Renter mints:** `bt.MintGamma(netuid, hotkey_ss58, amount_tao)` buys alpha and **burns** it ("same pool and flow accounting as stake-burn"). The renter gets `TAO value × TAO/USD` gamma.
- **Renter spends:** `bt.SpendGamma` at the service hotkey. Spending has no fee and is signed by the renter's deposit hotkey.
- **Gateway publishes** `bt.SetService(netuid, url)` from the owner hotkey. The service document lists `services: [{type:"openapi"},{type:"mcp"}]` and `payments: [{type:"gamma", signature:"btauth/1", balance:"<url>"}]`.
- **Gateway credits** renters by reading `gamma_spent(netuid, service_hotkey_ss58, hotkey_ss58)` at a **finalized** block and taking the increase since the last read.
- **Gateway authenticates** renter requests with `btauth/1`, using the deposit hotkey and the service hotkey as receiver.
- A request the renter cannot pay for gets 402 `{"error":"insufficient_balance"}`. x402 is listed as an alternative payment type.
- Owner prerequisite: `SetHyperparameter(netuid, "gamma_enabled", True)`.
- Consequences for Spare: every TAO rental is automatically a buyback and burn, renters stay anonymous (just hotkeys), and the gateway signs no transaction per payment.
- **Localnet gotcha:** minting needs a fresh TAO/USD price. On localnet, set an oracle with sudo (`AdminUtils.sudo_set_tao_usd_price_oracle`) and feed the price with `SubtensorModule.feed_tao_usd_price(price)`. **UNVERIFIED** end to end.

---

## 6. Registration and lifecycle

All of these are coldkey-signed intents unless noted.

**`bt.RegisterSubnet(hotkey_ss58=None)`** → `register_network(hotkey)`.
- The cost is about **τ334.4** on Finney today (`client.subnets.subnet_registration_cost()`). It doubles after each registration and decays linearly. It becomes the pool's TAO, so it is sunk.
- `NetworkRateLimit` is 10,800 blocks per coldkey on Finney.
- When the chain is full (136 subnets now), the non-immune subnet with the lowest EMA price is dissolved and the registration queues. `execute` waits for `NetworkAdded`; the result carries `netuid`.
- The owner hotkey is appended as a neuron.

**`bt.StartCall(netuid)`** is owner-only and one-shot. It requires `StartCallDelay` blocks since registration; that is **0 on Finney today**. Before it, the subnet earns nothing and the subtoken is disabled, so stake-burn and gamma fail with `SubtokenDisabled`.

**`bt.BurnedRegister(netuid, hotkey_ss58=None)`**
- `mev_shield_required=True`, so it is always shielded.
- The cost is `Burn[netuid]`, read with `client.subnets.burn(n)`. It floats with `burn_increase_mult` and `burn_half_life`.
- With `collateral_lock_share` p > 0 (max 62258 ≈ 95%), a share p of the price is **locked as miner collateral** and released only as incentive is earned (`collateral_drain_ratio`).
- On a full subnet, registration **evicts the non-immune UID with the lowest emission**. Ties go to the older registration, then the lower UID.
- `PowRegister` exists only if the owner enables it.

**Lookups:**
- `await client.read("uid", hotkey_ss58=hk, netuid=n)` returns `int | None`. `None` means not registered; there is no separate `is_hotkey_registered`.
- `read("netuids_for_hotkey", hotkey_ss58=...)`.
- `read("hotkey_owner", hotkey_ss58=...)`.

**Serving:** `bt.ServeAxon` (see §1.5).

**Owner tuning:** `bt.SetHyperparameter(netuid, name, value)` covers these names: `epoch_consensus` ("Yuma" or "Null"), `tempo` (360..50,400), `immunity_period`, `min_allowed_weights`, `weights_version`, `activity_cutoff_factor`, `min/max_burn`, `serving_rate_limit`, `commit_reveal_period`, `commit_reveal_weights_enabled`, `max_allowed_uids`, `collateral_lock_share`, `collateral_drain_ratio`, `gamma_enabled`, `registration_allowed`, `owner_immune_neuron_limit`, `transfers_enabled` and a few others.

- **`weights_rate_limit` is root-only.**
- Owner changes are refused in the last 10 blocks before an epoch (`AdminFreezeWindow`, error `AdminActionProhibitedDuringWeightsWindow`) and are rate-limited.

---

## 7. Keys for tests only (no files, no mnemonics)

- `from bittensor.keyfiles import Keypair` (re-exported from `bittensor.sp_core`, backed by `bittensor_core`). Constructors include `Keypair.create_from_uri("//Alice", crypto_type=...)` (alias `from_uri`), `create_from_seed` and `create_from_mnemonic`. Methods include `.sign(bytes)`, `.verify(msg, sig)`, `.public_only()`, `.ss58_address` and `.crypto_type`, where 1 is sr25519.
- **Every SDK `wallet` parameter accepts a raw `Keypair`.** For the coldkey role, pass the keypair itself. For hotkey-signed intents, pass a duck-typed wallet `SimpleNamespace(coldkey=kp_c, coldkeypub=kp_c.public_only(), hotkey=kp_h)`; `isinstance(w, bt.KeyedWallet)` returns `True` (verified).
- `resolve_signer(w, "hotkey")` checks that the public view matches the signer.
- `create_from_uri` never produces or prints a mnemonic.
- **File-based wallets** (only if needed): `bt.Wallet(name, hotkey="default", path=<tmpdir>)` keeps everything out of `~/.bittensor/wallets`. It uses `create_new_coldkey/hotkey` and `regenerate_*`.
- Localnet Alice is `5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY`, pre-funded with 1,000,000 TAO and the localnet sudo key. Sudo is **UNVERIFIED**; it is the standard dev chain-spec behaviour.

---

## 8. Localnet

**Image:** `ghcr.io/raofoundation/subtensor-localnet`. The old `ghcr.io/opentensor/subtensor-localnet` stopped at `v3.4.9-424`.
- Tags: `devnet`, `testnet`, `main`/`latest`, `sha-<commit>`, and immutable `v<spec>` builds including `v498` (= Finney today; `v499` is only "proposed").
- Every tag is a **multi-arch index (linux/amd64 and linux/arm64)**, so it runs natively on Apple Silicon. Rosetta is needed only for source builds.
- The arm64 `devnet` image is **≈114 MB compressed**.

```bash
docker run --rm --name spare_chain -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:v498          # fast blocks (0.25 s)
docker run --rm --name spare_chain -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:v498 False    # 12 s blocks
#   persist: -v spare-chain:/tmp  ... v498 True --no-purge
```

- **Ports:** 9944 is Alice's RPC/WS and 9945 is Bob's. P2P uses 30334/30335; 9946 and 30336 are also exposed.
- **Health check:** `/scripts/localnet_healthcheck.sh`, with a 90 s start period.
- **Initial state:** subnets 0 (root) and **1 already exist**, so our first `RegisterSubnet` returns **netuid 2**.
- **Faucet:** the `pow-faucet` feature enables a `faucet` extrinsic worth 1,000 TAO. Alice is the easier funding source.
- **Fast-blocks caveat:** everything counted in blocks (tempo, rate limits, immunity) runs 48× faster. The SDK's timelock math reads `block_time()`, so commit-reveal still targets the correct drand round.
- **Commit-reveal on localnet** needs the node's drand worker to fetch pulses from the internet. **UNVERIFIED** inside OrbStack. For fast unit tests, turn it off with the owner intent `SetHyperparameter(n, "commit_reveal_weights_enabled", False)`. Keep one integration test with it on.

Root-only changes go through sudo, signed by Alice:
```python
inner = await client.compose(bt.calls.AdminUtils.sudo_set_weights_set_rate_limit(netuid=2, weights_set_rate_limit=0))
await client.submit_call(bt.calls.Sudo.sudo(call=inner), alice_keypair)   # Policy (if any) must allow_raw_calls
```
Other useful root calls: `sudo_set_start_call_delay`, `sudo_set_network_rate_limit`, `sudo_set_gamma_enabled`, `sudo_set_tao_usd_price_oracle`, `sudo_set_subnet_emission_weights_rate_limit` and `sudo_set_admin_freeze_window`.

**Development loop** (`docs/guides/local-development.mdx`):
1. Fund the owner, validator and miner keys from Alice with `bt.Transfer(dest_ss58, amount_tao)`.
2. `RegisterSubnet` → `StartCall(2)` → `BurnedRegister(2)` for each neuron → `ServeAxon` → `SetWeights`.

**UNVERIFIED:** whether MEV-shielded `BurnedRegister` works on a single-node localnet. The official guide runs `burned-register` against localnet, so it probably does.

**This machine:**
- Docker is installed through **OrbStack** but the daemon was not running; start it with `orb start`.
- 35 GiB disk free.
- `python3.14` and `uv` are in Homebrew.

**Python versions:** bittensor 11.x requires **`>=3.10,<3.15`**. Its only compiled dependency, `bittensor-core` 0.1.15, ships `cp310-abi3` wheels for macOS arm64, macOS x86_64, manylinux x86_64 and aarch64, so **3.14 works**. Use `uv venv --python 3.14` in the project and pin `bittensor==11.3.8`. 11.3.9 is still an RC (5 Dec).

---

## 9. Chain changes in 2025–2026 that affect Spare's design

1. **dTAO (Feb 2025).** Each subnet has its alpha token and a Balancer pool. Validators stake alpha.
2. **Emission share.** From `docs/concepts/emissions.mdx`:
   - `share ∝ price_EMA × (1 − MinerBurned)`, then a **soft gate** `1/(1+(θ/share)^3)` with θ = the **32nd-highest** share, recomputed every 360 blocks. A subnet outside about the top 32 earns little TAO.
   - The EMA moves very slowly for young subnets (`halving_blocks` 201,600).
   - **Buybacks (stake-burn or gamma) raise the price and so the EMA. That is the lever.**
   - Halving: 0.5 TAO per block since Dec 2025.
3. **MinerBurned penalty.** Miner incentive directed to **owner hotkeys** cuts the subnet's emission share.
   - Spare's "usage pool capped at buybacks" must therefore send the unearned remainder to (a) the **availability pool** for verified standby phones, or (b) the emission vector's **`burn`/`recycle` slots**, which may total at most 0.33, with miners at least 0.33. It must not go to an owner UID.
   - **Open question to verify:** whether burn-slot alpha also counts as MinerBurned. The doc names only owner-hotkey incentive.
4. **Emission weight vector `[burn, recycle, owner, validator, miner]`.** Each slot is a u64 share of `u64::MAX`, set by the owner through `sudo_set_subnet_emission_weights(_v2)` (CLI `btcli subnets emission`).
   - Default `[0, 0, 0.18, 0.41, 0.41]`.
   - Limits: owner ≤ 0.33, validator ≤ 0.50 and above root's baseline, miner ≥ 0.33.
   - Rate limit: 360 blocks since runtime 494.
5. **Mechanisms.**
   - A subnet can run **2 mechanisms by default** (root can raise the limit to 16). Each has its own weights and an owner-set emission split, changeable once per 7,200 blocks.
   - In Yuma, `max_allowed_uids × mechanism_count ≤ 256`.
   - **Natural fit:** mechanism 0 = usage pool (paid minutes × demand × reliability), mechanism 1 = availability pool (verified standby). Pass `mechid=1` to `SetWeights`.
6. **Null consensus** (`epoch_consensus=1`).
   - Only the top-stake validator's weights count, counting root at 0.18 and childkeys. The owner gets no preference.
   - Empty weights mean an equal split across all UIDs.
   - Up to 2,500 UIDs.
   - Fits an owner-run validator. The risk is losing the seat to a larger staker.
   - Yuma (default, yuma3) suits multiple independent validators, and Spare's hidden-job design assumes several. Decide explicitly.
7. **Commit-reveal.**
   - On by default with a 1-epoch reveal. It uses CR v4, drand timelock, and auto-reveal.
   - Weights are hidden for about one tempo, which blocks weight copying.
   - Pick a tempo or reveal period that matches Spare's scoring window.
8. **UID economics.**
   - 256 UIDs, immunity 5,000 blocks (≈16.7 h), and pruning of the lowest emission on registration.
   - **One UID per rack or operator, not per phone.** Phones become sub-identities inside the miner, attested per device.
   - Low-emission standby miners are at risk of pruning, so tune `immunity_period` and keep the availability pool non-zero.
9. **Miner collateral** (`collateral_lock_share`, `collateral_drain_ratio`). The chain itself holds a stake that new miners forfeit unless they earn. It deters Sybil phone farms without any slashing code.
10. **Services and gamma** (§5.3) give native discovery and an API/MCP payment rail.
11. **Signing and MEV.**
    - The SDK shields registration by default.
    - Post-quantum hotkeys (ML-DSA, Falcon) exist but **cannot sign `btauth/1`**. Require sr25519 or ed25519 hotkeys for miners and validators.

---

## Unverified or open items
1. Whether `SubnetBuybackRateLimitExceeded` is actually enforced, and with what window.
2. Whether drand commit-reveal and MEV-shielded registration work on a single-node localnet inside OrbStack.
3. Alice as sudo on localnet. This is the dev-chain convention; it was not executed.
4. Whether alpha in the emission vector's burn slot counts toward the `MinerBurned` penalty.
5. The full localnet path for the gamma TAO/USD oracle.
6. The exact event field shapes returned by `client._substrate.events()`. Decode once on localnet and pin them in tests.
