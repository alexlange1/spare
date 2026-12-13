# Spare

Real Android phones by the minute, for AI agents. Spare is a Bittensor subnet: miners host racks of real
phones, renters (AI agents, AI labs, app testers) rent them over REST or MCP at 3¢ a minute, and validators
prove that every phone is genuine and every billed minute happened.

Website: https://spare-woad.vercel.app

## 2026 Bittensor Global Hackathon

Spare is an entry in Track 1, Build a Subnet. There is no pre-existing code: everything in this repository was
written during the hackathon, starting with the first commit on 8 December 2026. The Checkpoint 1 proposal is in
[docs/PROPOSAL.md](docs/PROPOSAL.md).

## How it works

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
                    PhoneTransport│ (adb + agent app, or simulated phones)
                         phones (hardware-backed keys)
```

* **Miners** run `spare-miner` next to their phones. Each phone runs the Spare agent app as device owner. The
  app holds hardware-backed keys, proves the phone with Android key attestation, gives every rental a fresh
  throwaway user and signs a receipt for every interval it serves.
* **The owner** runs `spare-gateway`: renter accounts, payment rails (card, gamma, a fake rail on dev
  networks), leases, the MCP server, and a signed, hash-chained usage ledger committed on chain every period.
  Revenue is bought back and burned on chain.
* **Validators** run `spare-validator`: they verify attestation and dedupe phones, probe liveness with nonces
  the phones sign, rent phones as hidden test jobs, check the ledger against chain commitments and burns, and
  set weights. A miner's usage reward is capped below the verified burn for its sessions, so renting your own
  phones never pays. Verified phones on standby earn the rest.

The full design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Status

| Part | State |
|---|---|
| Gateway, miner host, validator | Built and tested against contract v1.5. The whole network runs end to end on a local subtensor chain (`subtensor-localnet:v498`): attestation from the first block, admission on the gateway's own liveness proofs, rentals over REST and MCP, ledger commitments, buybacks burned per miner hotkey for the periods they list, hidden jobs against each validator's own check page, and weights; a graceful gateway restart mid-run costs no miner a failure. Known limit: a passed hidden job does not yet prove that the attested phone drew the screen (ARCHITECTURE §10, "Hidden jobs"; `K_id`-signed screen evidence is planned) |
| Android agent app | Builds with Gradle against Android 16 (`android/README.md`); a debug APK is built and its 91 unit tests pass, also against the golden vectors shared with Python. The manifest requests `INTERNET` only for the private DNS reachability check. Nothing is verified on a real phone yet. |
| Website | Landing page, live network dashboard, docs and a renter console (`web/`, Next.js 16) |
| Testnet | Not registered yet, see [docs/TESTNET.md](docs/TESTNET.md) |

## Quickstart (simulated phones, nothing leaves your machine)

Requirements: Python 3.12, Node 22 for the website, Docker only for the localnet.

```bash
uv venv --python 3.12 && uv pip install -e ".[dev]"
.venv/bin/python -m scripts.local_stack --network mock --profile test
```

In a second terminal, rent a phone:

```bash
.venv/bin/python -m scripts.demo_renter
```

```bash
.venv/bin/python -m scripts.demo_renter --mcp --model pixel-9
```

The local stack starts a fake chain, the gateway, two validators and three miners with six simulated phones
(including a cloned phone, an untrusted one and an unreliable one, so the validators have something to
catch). [docs/dev/running-locally.md](docs/dev/running-locally.md) covers ports, the run directory, the
localnet variant and what to expect.

Website against the local stack:

```bash
cd web && npm ci && cp .env.example .env.local && npm run dev
```

Then open http://localhost:3400/network.

## Repository

| Path | What |
|---|---|
| `src/spare/protocol/` | Wire models and signed preimages, the contract between all parts |
| `src/spare/gateway/` | Owner gateway: REST, MCP, miner hub, billing and rails, ledger, buybacks |
| `src/spare/miner/` | Miner host: phone fleet, hub and probe links, attestation, device-set commitments |
| `src/spare/validator/` | Validator: bundle checks, probes, hidden jobs, ledger checks, scoring, weights |
| `src/spare/scoring/` | The pure scoring function (exact arithmetic) |
| `src/spare/attestation/`, `ledger/`, `crypto/` | Attestation verifier, ledger and receipts, canonical JSON, Merkle trees, signatures |
| `src/spare/chain/` | Chain adapter for bittensor 11.3.8, plus a fake chain for tests and demos |
| `src/spare/phones/` | Phone transports: adb + agent app, and a simulated phone that speaks the same protocol |
| `android/` | The on-phone agent app (Kotlin, device owner) |
| `web/` | Website |
| `scripts/` | Bootstrap, local stack, demo renter |
| `research/` | Research briefs behind the design |

## Tests

```bash
.venv/bin/python -m pytest -q -o addopts="" -m "not localnet"
```

```bash
.venv/bin/python -m pytest tests/chain -m localnet -q
```

The second needs a running `subtensor-localnet`. The website has its own checks (`npm run lint`,
`npm run typecheck`, `npm test`, `npm run build` in `web/`).

## Safety rails

* Dev key URIs, the fake rail, the simulation trust root and simulated phones are refused unless the network
  is `mock` or `local`. The simulation root is also refused on any chain with Finney's or testnet's genesis.
* Coldkeys listed in `SPARE_FORBIDDEN_COLDKEYS` (local `.env`, never committed) are refused for every role.
* No script prints a mnemonic. Logs redact serials, keys and secrets.

## Licence

MIT, see [LICENSE](LICENSE). The Inter Tight font in `src/spare/phones/sim/assets/` is under the SIL Open Font
License ([OFL.txt](src/spare/phones/sim/assets/OFL.txt)).
