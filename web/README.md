# Spare website

Landing page, live network dashboard, docs and renter console. Next.js 16 (App Router, Turbopack), React 19,
Tailwind 4, TypeScript, MDX for the docs. Dev server on port 3400.

```bash
npm install
cp .env.example .env.local   # point it at a gateway and a validator, or leave empty
npm run dev                  # http://localhost:3400
npm run build && npm run lint && npm run typecheck && npm test
```

## Live data

- `GET /api/network` merges the gateway's `GET /v1/network/stats` (`SPARE_GATEWAY_URL`) and one validator's
  `GET /v1/status` (`SPARE_VALIDATOR_URL`), validated against the wire models, cached for 10 s. A source that
  is not configured or does not answer is reported as such; pages then show a "network starting" state and
  never made-up numbers.
- `/` and `/network` render that snapshot on the server (revalidated every 10 s); `/network` then polls
  `/api/network` while the tab is visible.

## Renter console

`/console` keeps the renter's API key in a sealed (AES-GCM), httpOnly, `SameSite=Strict` cookie scoped to
`/console`. Route handlers under `/console/api/` call the gateway through an explicit allowlist
(`src/lib/console/proxy.ts`) and check the `Origin` of every state-changing call. The live screen is the
gateway's `WS /v1/leases/{id}/stream`, opened with a view ticket that the server mints; without a working
stream the console falls back to screenshots. Production needs `SPARE_CONSOLE_SECRET` (32+ characters) and,
when browsers reach the gateway at another address, `SPARE_GATEWAY_PUBLIC_URL`.

## API reference

`src/generated/protocol.json` is generated from the Python contracts in `spare.protocol`:

```bash
npm run gen:protocol                                  # rewrite it
../.venv/bin/python scripts/gen_protocol.py --check   # fail if it is stale
```

The docs tables render from it, and `tests/protocol.test.ts` fails if a web schema's fields drift from it.
`tests/pitch.test.ts` checks every figure in `src/lib/site.ts` against `docs/spare_gdoc_v5.html`.
