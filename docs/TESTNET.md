# Going live on testnet

Goal: Spare running on Bittensor testnet with real phones. The hackathon asks for a working prototype by
22 Dec 2026 (checkpoint 2) and a live testnet netuid by 12 Jan 2027 (final submission).

## Testnet today (read on 8 Dec 2026, re-checked 13 Dec)

| Fact | Value |
|---|---|
| Block, block time | about 8.65 M on 13 Dec, 12 s |
| Subnets | 710 on 13 Dec (limit 1024) |
| Subnet registration cost | τ1 test TAO (`NetworkRateLimit` 720 blocks), unchanged on 13 Dec |
| Payments in TAO (gamma) | on, 13 Dec: `GammaEnabled` is true and the TAO/USD price feed is fresh. The subnet owner turns gamma on for the subnet (`gamma_enabled` is an owner hyperparameter) |
| Typical hyperparameters (subnet 3) | tempo 99, weights rate limit 100, commit-reveal on, immunity 5000, serving rate limit 50 |
| Commitment space | 3100 bytes per hotkey per tempo |

Testnet runs the gamma rail, so renters pay in test TAO and the whole loop runs on chain: paid minutes,
buybacks, usage scores and weights. The fake rail stays refused on testnet.

The commitment space rules out the `demo` profile (a commitment every minute). Testnet runs the `testnet`
profile: 10-minute ledger periods, attestation every 1800 blocks (6 h), hidden jobs about hourly per phone,
weights every 360 blocks.

## What it takes

| Item | Why | Cost |
|---|---|---|
| Agent APK | Built on this machine on 8 Dec 2026 (`android/app/build/outputs/apk/debug/app-debug.apk`); rebuild with the command in `android/README.md` | done |
| Two used Pixels (Pixel 7a or newer) | Real phones for the first rack. Pixels support serial ID attestation and remote key provisioning | refurbished on 8 Dec 2026: Pixel 7a from €210, Pixel 8a from €243 each |
| New wallets, made in the macOS Terminal app | owner coldkey and hotkey, a validator, a test miner, the gateway signing key | none |
| Test TAO | subnet registration (τ1), validator stake, miner registrations, fees, test renters' gamma | about τ10, from the hackathon organisers (sent to a coldkey address on request) or a testnet faucet |
| A small VPS and a domain | gateway with TLS, the owner's validator | about €10 a month |
| Website deployment | Live at https://spare-woad.vercel.app since 8 Dec 2026 (Vercel project `spare`, hidden from search engines until it has a domain; `SPARE_GATEWAY_URL` and `SPARE_VALIDATOR_URL` are set once the gateway runs) | done |

Wallets that belong to other subnets stay out of all of this. Each such coldkey goes into
`SPARE_FORBIDDEN_COLDKEYS` on every machine, so the code refuses it for every role.

## Wallets (run these yourself in the macOS Terminal app)

Each command shows recovery words once. Write them down on paper; nothing else should see them. Use a password
for the owner and miner coldkeys.

```bash
btcli wallet new-coldkey --wallet-name spare-owner
btcli wallet new-hotkey --wallet-name spare-owner --hotkey owner
btcli wallet new-hotkey --wallet-name spare-owner --hotkey validator
btcli wallet new-hotkey --wallet-name spare-owner --hotkey gateway
btcli wallet new-coldkey --wallet-name spare-buyback
btcli wallet new-coldkey --wallet-name spare-miner
btcli wallet new-hotkey --wallet-name spare-miner --hotkey m1
```

| Wallet | Used for | Lives on |
|---|---|---|
| `spare-owner` coldkey | registers the subnet, sets hyperparameters, signs the trust message | your Mac only |
| `spare-owner` / `owner` | the subnet owner hotkey | your Mac only |
| `spare-owner` / `validator` | the owner's validator | the server |
| `spare-owner` / `gateway` | signs the usage ledger | the server |
| `spare-buyback` coldkey | signs the buyback burns, holds only what it burns | the server |
| `spare-miner` coldkey and `m1` | the first test miner, next to the phones | the miner machine |

The public addresses (`btcli wallet list`) are what the organisers need to send test TAO.

## Steps

1. **Build and flash the agent.** Build the APK, factory-reset each phone, skip the Google account, enable USB
   debugging and make the app device owner:
   `adb shell dpm set-device-owner network.spare.agent/.SpareAdminReceiver`.
2. **Real phones against the local stack.** Run `spare-miner` with `SPARE_MINER__PHONES='["adb:<serial>"]'`
   against the local localnet stack with the Google trust anchors. This is the first end-to-end proof with
   real attestation chains, and it measures the receipt and action timings on real hardware.
3. **Register on testnet.** Owner wallet registers the subnet (τ1), sets the hyperparameters (gamma on, so
   renters can pay in test TAO), publishes the gateway URL with `set_service` (gamma spends need it), and signs
   the trust message offline. Register the owner's validator with stake and one test miner.
4. **Start the services.** Gateway and validator on the VPS behind TLS, miner host next to the phones (it
   only dials out). Website on Vercel pointing at the gateway and the validator.
5. **Soak.** Watch a few days of periods, hidden jobs and weights on the dashboard. Invite one outside
   validator and one outside miner.

## After the hackathon

Card payments through Stripe (test mode first), more phone models, and a review of the scoring parameters
against real usage.
