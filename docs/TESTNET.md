# Going live on testnet

Goal: Spare running on Bittensor testnet with real phones. The hackathon asks for a working prototype by
22 Dec 2026 (checkpoint 2) and a live testnet netuid by 12 Jan 2027 (final submission).

## Testnet today (read on 8 Dec 2026)

| Fact | Value |
|---|---|
| Block, block time | about 8.61 M, 12 s |
| Subnets | 691 (limit 1024) |
| Subnet registration cost | τ1 test TAO (`NetworkRateLimit` 720 blocks) |
| Typical hyperparameters (subnet 3) | tempo 99, weights rate limit 100, commit-reveal on, immunity 5000, serving rate limit 50 |
| Commitment space | 3100 bytes per hotkey per tempo |

The commitment space rules out the `demo` profile (a commitment every minute). Testnet runs the `testnet`
profile: 10-minute ledger periods, attestation every 1800 blocks (6 h), hidden jobs about hourly per phone,
weights every 360 blocks.

## What it takes

| Item | Why | Cost |
|---|---|---|
| Agent APK | Built on this machine on 8 Dec 2026 (`android/app/build/outputs/apk/debug/app-debug.apk`); rebuild with the command in `android/README.md` | done |
| Two used Pixels (Pixel 7a or newer) | Real phones for the first rack. Pixels support serial ID attestation and remote key provisioning | about €150 to €200 each |
| New wallets, made in the macOS Terminal app | owner coldkey and hotkey, a validator, a test miner, the gateway signing key | none |
| Test TAO | subnet registration (τ1), validator stake, miner registrations, fees | about τ10, from the testnet faucet or the hackathon organisers |
| A small VPS and a domain | gateway with TLS, the owner's validator | about €10 a month |
| Website deployment | the live dashboard and console | free on Vercel |

Wallets that belong to other subnets stay out of all of this. Each such coldkey goes into `SPARE_FORBIDDEN_COLDKEYS` on every
machine, so the code refuses it for every role.

## Steps

1. **Build and flash the agent.** Build the APK, factory-reset each phone, skip the Google account, enable USB
   debugging and make the app device owner:
   `adb shell dpm set-device-owner network.spare.agent/.SpareAdminReceiver`.
2. **Real phones against the local stack.** Run `spare-miner` with `SPARE_MINER__PHONES='["adb:<serial>"]'`
   against the local localnet stack with the Google trust anchors. This is the first end-to-end proof with
   real attestation chains, and it measures the receipt and action timings on real hardware.
3. **Register on testnet.** Owner wallet registers the subnet (τ1), sets the hyperparameters, publishes the
   gateway URL with `set_service`, and signs the trust message offline. Register the owner's validator with
   stake and one test miner.
4. **Start the services.** Gateway and validator on the VPS behind TLS, miner host next to the phones (it
   only dials out). Website on Vercel pointing at the gateway and the validator.
5. **Soak.** Watch a few days of periods, hidden jobs and weights on the dashboard. Invite one outside
   validator and one outside miner.

## After the hackathon

Card payments through Stripe (test mode first), the gamma rail for TAO renters, more phone models, and a
review of the scoring parameters against real usage.
