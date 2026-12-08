# 04 · Renter side: MCP server, HTTP gateway, payments

Research brief for Spare, written 8 Dec 2026. Every API fact below was checked against installed source in `~/Projects/spare/.venv`, against official docs fetched today, or by a local smoke test (section 1.6). Anything I could not verify is marked **UNVERIFIED**.

## 0. Versions checked (8 Dec 2026)

| Component | Version | How checked |
|---|---|---|
| `mcp` (official Python SDK) | **2.3.0**, released 2 Oct 2026, the latest on PyPI | installed source + PyPI JSON |
| `mcp-types` | 2.3.0 (a separate distribution, re-exported as `mcp.types`) | installed source |
| MCP protocol | latest is `2026-07-28` (the "modern", stateless one). The SDK also speaks the `initialize`-handshake versions `2024-11-05` … `2025-11-25` | `mcp_types/version.py`, spec changelog |
| FastAPI | 0.165.2 (5 Dec 2026), Starlette 1.10.0 | installed source + PyPI |
| pydantic / pydantic-settings | 2.14.4 / 2.16.4 | installed |
| stripe-python | 17.1.0 (19 Nov 2026). Pinned API version `2026-11-18.endive` | GitHub `VERSION`, `_api_version.py` |
| bittensor SDK | 11.3.7 installed (11.3.8 on PyPI since 3 Dec) | installed source |
| mobile-mcp (`@mobilenext/mobile-mcp`) | 1.0.21 (30 Nov 2026) | npm registry + `src/server.ts` at `d1e9469` |
| SQLAlchemy / SQLModel | 2.1.10 / 0.0.50 | PyPI |

**The most important finding:** `mcp` 2.x is a breaking major version. `FastMCP` no longer exists. Importing `mcp.server.fastmcp` raises `ModuleNotFoundError`, and the error message points to `from mcp.server.mcpserver import MCPServer`. Model fields are now snake_case in Python (`mime_type`, `is_error`, `structured_content`, `read_only_hint`) and turned into camelCase aliases on the wire. Code samples from 2025 blogs will not run. `pyproject.toml` currently says `mcp>=1.10`. It should say `mcp>=2.3,<3`.

---

## 1. MCP Python SDK 2.x: what we use

### 1.1 Server object and tools

```python
from mcp.server.mcpserver import MCPServer, Context, Image   # Image/Audio helpers
from mcp.types import CallToolResult, ImageContent, TextContent, ToolAnnotations
```

`MCPServer(name, title=None, description=None, instructions=None, website_url=None, icons=None, version="", auth_server_provider=None, token_verifier=None, *, tools=None, ..., lifespan=None, auth: AuthSettings|None=None, request_state_security=None, middleware=None, ...)`.
Host and port are **not** constructor arguments any more. They go to `run(...)` or `streamable_http_app(...)`.

Decorator: `@mcp.tool(name=None, title=None, description=None, annotations=None, icons=None, meta=None, structured_output=None)`. It must be called with parentheses. A bare `@mcp.tool` raises `TypeError`.

Tool arguments:
- The SDK builds a pydantic model `<fn>Arguments` from the signature. `Annotated[int, Field(ge=1, le=240)]` and `Field(pattern=...)` become JSON Schema.
- A bad argument comes back as `CallToolResult(is_error=True)` with the validation text. It does not raise a protocol error. This was verified, and it is what we want: the agent sees the message and corrects itself.
- A parameter typed `ctx: Context` is injected and does not appear in the schema.

Return value → result (from `utilities/func_metadata.py`):
- A pydantic `BaseModel` or `TypedDict` return annotation gives an `outputSchema` plus `structured_content`. The text content is the JSON dump of the same data.
- A primitive or list return is wrapped as `{"result": ...}` when it is structured.
- A return annotation of `Image`, `Audio` or a content block gives no output schema. `Image(data=bytes, format="jpeg")` becomes `ImageContent(type="image", data=<b64>, mime_type="image/jpeg")`. Raw bytes with no format default to `image/png`.
- **Mixed image + text + structured data:** annotate `-> Annotated[CallToolResult, ShotMeta]` and return `CallToolResult(content=[TextContent(...), ImageContent(...)], structured_content={...})`. The SDK publishes `ShotMeta` as `outputSchema` and validates `structured_content` against it unless `is_error`. This is the pattern for `screenshot`. It was verified end-to-end.
- `ToolAnnotations(read_only_hint=..., destructive_hint=..., idempotent_hint=..., open_world_hint=...)` are hints only. Set them anyway, because clients use them for auto-approval.

Get the caller inside any tool with `from mcp.server.auth.middleware.auth_context import get_access_token` → `AccessToken | None`. It is a contextvar set by the bearer middleware. `ctx.headers` also exists, but the SDK docstring says client headers are "never an identity assertion".

### 1.2 Protocol 2026-07-28 changes our design

From the spec changelog (SEP-2567/2575):
- Protocol sessions and `Mcp-Session-Id` are **removed**, and there is no more `initialize` handshake.
- "Servers that need cross-call state use explicit, server-minted handles passed as ordinary tool arguments."
- SSE resumability is gone, so a broken stream loses the in-flight request and the client re-issues it. `server/discover` is new. Tool results carry `resultType`.

So the **rental must never live in the MCP session**. `rent_device` returns a `lease_id`, and every device tool takes `lease_id` as its first argument. This also makes the server horizontally scalable.

Older clients (2025-11-25) still open stateful sessions. We serve them statelessly with `stateless_http=True`. That flag only affects legacy clients; modern requests are sessionless anyway, per the SDK deploy docs.

Each tool call must be **idempotent-safe or quick**. Do not hold one request open for minutes. For a slow `install_apk`, return quickly with `status="installing"` and let the agent poll `get_job`. The MCP `tasks` extension (`io.modelcontextprotocol/tasks`) exists, but not every client supports it yet (**UNVERIFIED** for Claude Code), so v1 should not depend on it.

### 1.3 Mounting inside FastAPI (verified)

`MCPServer.streamable_http_app(*, streamable_http_path="/mcp", json_response=False, stateless_http=False, event_store=None, retry_interval=None, max_request_body_size=4 MiB, session_idle_timeout=1800, max_sessions=10_000, transport_security=None, host="127.0.0.1") -> Starlette`.

Its own Starlette lifespan is `session_manager.run()`, but **a mounted sub-app's lifespan never runs**. The host app must enter `mcp.session_manager.run()` itself. Otherwise the first request fails with `RuntimeError: Task group is not initialized`.

```python
import contextlib
from fastapi import FastAPI
from mcp.server.transport_security import TransportSecuritySettings

mcp_app = mcp.streamable_http_app(
    streamable_http_path="/mcp",          # keep default; mount at "/"
    stateless_http=True,                  # legacy clients: no sticky sessions needed
    json_response=True,                   # plain JSON responses; we don't stream progress in v1
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["api.spare.example", "api.spare.example:*", "127.0.0.1:*", "localhost:*"],
        allowed_origins=["https://spare.example"],
    ),
)

@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    async with mcp.session_manager.run():   # REQUIRED
        # also: open DB pool, start chain watcher, Stripe client ...
        yield

app = FastAPI(lifespan=lifespan, max_body_size=8 * 1024 * 1024)
app.include_router(api_v1)       # /v1/... routes FIRST
app.mount("/", mcp_app)          # LAST: Mount("/") matches every remaining path
```

Gotchas found in the smoke test:
1. **Host allowlist.** When `transport_security` is omitted and `host` is left at the default `127.0.0.1`, the SDK enables DNS-rebinding protection for localhost only. Behind a real domain every request then gets **421 Misdirected Request**. Always pass `transport_security` explicitly. A wrong Host returned 421 in the test.
2. **Trailing slash.** Mounting at `"/mcp"` with `streamable_http_path="/"` serves `/mcp/`, and `/mcp` answers **307**. The SDK client follows only same-origin 307/308 redirects. Behind a TLS proxy without `--proxy-headers`, the redirect points to `http://` and breaks. Use the root-mount variant above, where `/mcp` answers directly. Verified.
3. **Body limit.** Requests over 4 MiB get 413 before parsing. Never send APKs through MCP. Use an upload URL (section 2).
4. **Workers.** Run `uvicorn --workers N --proxy-headers --forwarded-allow-ips=<proxy>`. If we ever use MRTR or elicitation, every worker needs the same `RequestStateSecurity(keys=[...])` and the same server name.

### 1.4 Authentication

The SDK auth is resource-server-only. Pass `token_verifier=` together with `auth=AuthSettings(...)`; passing only one of them raises `ValueError`.

```python
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings

class ApiKeyVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        row = await keys.lookup(sha256(token))          # constant-time compare on hash
        if not row or row.revoked: return None
        return AccessToken(token="", client_id=row.renter_ref, scopes=row.scopes,
                           subject=row.renter_ref, expires_at=row.expires_at)

auth = AuthSettings(issuer_url="https://spare.example",
                    resource_server_url=None,            # v1: API keys, no OAuth metadata
                    required_scopes=["rent"])
```

- `resource_server_url` is a *required, nullable* field. If we set it, the SDK serves `/.well-known/oauth-protected-resource/mcp` and puts `resource_metadata="…"` in the 401 `WWW-Authenticate` header (verified). Clients then try OAuth against `issuer_url`. **In v1 there is no authorization server, so set it to `None`.** A missing or invalid key then gets a plain `401 invalid_token`, and missing scope gets a 403.
- If `resource_server_url` is set and `validate_token_resource` is left unset, the SDK emits a deprecation warning.
- v2 (optional): a real OAuth authorization server. It needs CIMD support (`client_id_metadata_document_supported: true` plus `"none"` in `token_endpoint_auth_methods_supported`), S256 PKCE, redirect URI `https://claude.ai/api/mcp/auth_callback`, and a port-agnostic match for `http://localhost/callback` and `http://127.0.0.1/callback`. That lets claude.ai users "sign in" instead of pasting a key. DCR is deprecated in the 2026-07-28 spec in favour of CIMD.
- "Lazy auth" (claude.com docs): tools such as `list_devices` and `get_pricing` could be public. In v1, keep everything behind the key, since the rules stay simple and there is less enumeration.

### 1.5 How clients connect (verified against docs, 8 Dec 2026)

**Claude Code:**
```bash
claude mcp add --transport http spare https://api.spare.example/mcp \
  --header "Authorization: Bearer $SPARE_API_KEY" --scope user
```
or in `.mcp.json`:
```json
{ "mcpServers": { "spare": { "type": "http", "url": "https://api.spare.example/mcp",
    "headers": { "Authorization": "Bearer ${SPARE_API_KEY}" } } } }
```
Caveats from the docs:
- In a remote server's `url` and `headers`, Claude Code reads credential variables from the environment as empty rather than expanding them. In practice renters paste the key or use `headersHelper`.
- If the configured header is rejected, Claude Code reports the connection as failed and does not fall back to OAuth.
- Tool-output limits: there is a warning at 10k tokens and the default maximum is `MAX_MCP_OUTPUT_TOKENS=25000`. Image results still count against that limit. Images are shown inline, possibly scaled down, and saved to disk in v2.1.283 and later. **So screenshots must be JPEG, at most about 1024 px on the long side.** mobile-mcp uses the same default: `DEFAULT_SCREENSHOT_MAX_SIZE = 1024`, JPEG q75.

**claude.ai / Claude Desktop / mobile:** Settings → Connectors → add a custom connector by URL. The **"Request headers"** auth type (`static_headers`) is supported on Free through Enterprise plans. The value must include the `Bearer ` prefix. Standard header names (`authorization`, `x-api-key`) work without approval. Traffic comes from Anthropic egress `160.79.104.0/21`. Never accept the key in a query string.

**Other agents** (Cursor, OpenAI Agents SDK, LangGraph, custom code) use the same URL and header. In Python:
`Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers={...})))`. Note that the SDK now uses **`httpx2`**, not `httpx`.

### 1.6 Smoke test performed

`scratchpad/smoke/app.py` ran FastAPI plus a mounted MCPServer, an API-key verifier, a structured `rent_device`, and a `screenshot` returning JPEG + text + structured content, served by uvicorn on localhost. Results:
- The SDK client negotiated `2026-07-28`, and `mode="legacy"` (handshake) also worked.
- `outputSchema` was published, and the annotations arrived.
- A bad `country="de"` returned `is_error=True` with the pydantic message.
- The screenshot arrived as `[text, image/jpeg]` plus `structured_content`.
- A wrong key got 401, a wrong Host got 421, `/v1/health` was unaffected, and the root mount served `/mcp` with no redirect.

---

## 2. Tool set: "rent a real phone"

### 2.1 What agents already know

mobile-mcp 1.0.21 is the de facto vocabulary. Every device tool takes `device: str`. Its tools:
- **Devices:** `mobile_list_available_devices`, `mobile_list_remote_devices`, `mobile_allocate_remote_device(platform, name?, version[]?, type?, wait?, timeoutSeconds?)`, `mobile_release_remote_device`.
- **Apps:** `mobile_list_apps`, `mobile_get_foreground_app`, `mobile_launch_app(packageName, locale?, arguments[]?)`, `mobile_terminate_app`, `mobile_install_app(path)`, `mobile_uninstall_app`, `mobile_clear_app_data`.
- **Screen and input:** `mobile_get_screen_size`, `mobile_take_screenshot(maxSize?, scale?, clip?)`, `mobile_list_elements_on_screen(format=text|json|raw)`, `mobile_click_on_screen_at_coordinates(x?, y?, ref?)`, `mobile_double_tap_on_screen`, `mobile_long_press_on_screen_at_coordinates`, `mobile_drag_on_screen`, `mobile_swipe_on_screen(direction, x?, y?, distance?)`, `mobile_type_keys(text, submit?)`, `mobile_press_button(button)`, `mobile_open_url(url)`.
- **Device state:** `mobile_set_orientation`, `mobile_set_location`, `mobile_clipboard`.
- **Diagnostics:** `mobile_get_device_logs`, `mobile_list_crashes`, `mobile_get_crash`, `mobile_batch_commands`, screen recording.

Conventions worth copying:
- Element refs like `"@e5"` come from the element list. Taps accept `ref` or `x,y`, and the ref takes precedence.
- The screenshot result includes a **text line explaining how to map screenshot pixels to tap coordinates**, because the image is downscaled.
- Buttons are upper-case strings: `HOME, BACK, VOLUME_UP, VOLUME_DOWN, ENTER, BACKSPACE, APP_SWITCH, POWER, DPAD_*`.
- `open_url` allows only http(s) by default.
- The allocate tool's description tells the agent the device is a **billed resource that must not be allocated silently**. We should say the same.

### 2.2 Recommended Spare tools (v1)

Naming: short `snake_case` verbs, no prefix. The server name `spare` already namespaces them in clients, which show `mcp__spare__tap`. Argument names follow mobile-mcp (`x`, `y`, `ref`, `direction`, `text`, `submit`, `button`, `package_name`). That makes prompts and agent skills portable. Snake-case `package_name` instead of `packageName` keeps us consistent with Python and our REST API.

| Tool | Args | Returns (structured) | Notes |
|---|---|---|---|
| `list_devices` | `model?`, `country?` (ISO-3166 alpha-2), `min_android?`, `has_sim?`, `limit=20` | `{devices:[{offer_id, model, brand, android_version, country, has_sim, price_per_minute_usd, available_now}]}` | read-only. Shows **offers**, not miner identity or IPs |
| `rent_device` | `offer_id?` or filters, `max_minutes` (1–240), `max_spend_usd?` | `Lease{lease_id, model, android_version, country, screen_width, screen_height, price_per_minute_usd, started_at, expires_at, balance_usd}` | description: "billed per minute; ask the user before renting". Fails with a clear message if balance < 5 minutes |
| `get_lease` | `lease_id` | lease + `minutes_used`, `cost_usd`, `state` | read-only |
| `extend_lease` | `lease_id`, `minutes` | updated Lease | |
| `release_device` | `lease_id` | `{minutes_billed, cost_usd, balance_usd}` | destructive_hint true; wipes the ephemeral user |
| `screenshot` | `lease_id`, `max_size=1024`, `clip?{x,y,width,height}` | content `[text mapping, image/jpeg]` + `{width,height,screen_width,screen_height,scale}` | read-only; JPEG q70–75 |
| `list_elements` | `lease_id`, `format="text"|"json"` | text lines `@e5 Button text="Sign in" at=x,y size=wxh` or JSON | from uiautomator dump; refs valid until the screen changes |
| `tap` | `lease_id`, `x?`, `y?`, `ref?` | `{ok, x, y}` | coordinates in **screen pixels** |
| `long_press` / `double_tap` | same + `duration_ms?` | | |
| `swipe` | `lease_id`, `direction`, `x?`, `y?`, `distance?`, `duration_ms?` | | |
| `drag` | `lease_id`, `from{x,y|ref}`, `to{x,y|ref}` | | |
| `type_text` | `lease_id`, `text` (≤ 2,000 chars), `submit=false` | | mobile-mcp calls this `type_keys`; we keep `type_text` and accept `submit` |
| `press_button` | `lease_id`, `button` (enum, as mobile-mcp) | | `POWER` maps to screen on/off only |
| `open_url` | `lease_id`, `url` (http/https, or `market://` and intent links if allowlisted) | | |
| `list_apps` / `launch_app` / `stop_app` / `clear_app_data` | `lease_id`, `package_name` | | apps in the **renter's ephemeral user** only |
| `install_apk` | `lease_id`, `apk_url` (https, ≤ 200 MB) **or** `upload_id` from `POST /v1/uploads` | `{job_id, status}` then `get_job` | never base64 through MCP (4 MiB body cap); scan hash and size; block package names on a denylist |
| `get_job` | `job_id` | `{status, package_name?, error?}` | |
| `set_location` | `lease_id`, `lat`, `lon` | | mock location in the renter user, if the agent app supports it |
| `get_logs` | `lease_id`, `package_name?`, `lines=200` | text | logcat filtered to the renter's UID |
| `get_balance` | — | `{balance_usd, spent_today_usd, daily_cap_usd}` | |

Deliberately **not** in v1:
- Shell or adb passthrough. This would break the device-owner lockdown.
- File push and pull, except APK.
- SMS read and send. See 5.4.
- Screen recording. Too large, and it raises privacy questions.
- `batch_commands`. It hides billing granularity. Maybe add it in v2.

Common rules:
- Every device tool first checks `lease_id` ∈ caller's leases, state=active, not expired. Otherwise it returns `is_error` with a short actionable text.
- Every tool adds a single-line footer such as `lease ls_… 12.4 min used, $0.37, 17.6 min left`. Agents then track money without extra calls.
- Coordinates are screen pixels everywhere, matching mobile-mcp. The screenshot text says: *"Screenshot 540x1200 of a 1080x2400 screen: multiply x and y by 2.0 before tapping."*
- Tools return `structured_content` via pydantic models so programmatic clients get typed data. Text content is auto-generated from them.

### 2.3 Same operations over REST

`/v1/devices`, `POST /v1/leases`, `GET/DELETE /v1/leases/{id}`, `POST /v1/leases/{id}/actions` with body `{type:"tap", x, y}`, `GET /v1/leases/{id}/screenshot` returning `image/jpeg`, `WS /v1/leases/{id}/screen`, `POST /v1/uploads`.

MCP tools and REST must be **thin wrappers over one `LeaseService`**, so billing and authorization live in one place.

---

## 3. FastAPI gateway patterns

**Settings** (pydantic-settings 2.16):
```python
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SPARE_", env_file=".env", extra="ignore")
    public_url: str = "http://127.0.0.1:8000"
    db_url: str = "sqlite+aiosqlite:///./gateway.db"
    stripe_secret_key: SecretStr          # sk_test_... in dev
    stripe_webhook_secret: SecretStr      # whsec_...
    renter_id_pepper: SecretStr           # 32 random bytes, hex
    ledger_signer_uri: SecretStr | None = None   # dev only; prod loads keyfile
    chain_network: str = "test"
    tao_deposit_address: str = ""
```
Use `SecretStr` so keys never appear in reprs or logs.

**API keys:**
- Format `sk_live_<base32 of 32 random bytes>` or `sk_test_…`.
- Store only `sha256(key)` plus a 6-char prefix for display. Show the key once.
- Keys are fast-hash lookups, not passwords, so bcrypt is unnecessary at 256 bits of entropy.
- One dependency `current_renter = Depends(require_key)` built on `fastapi.security.HTTPBearer(auto_error=False)`.
- The same `ApiKeyVerifier` backs MCP. Share the lookup function.
- Scopes: `rent`, `billing`, `admin`.

**Spending caps** (enforced in the DB transaction that starts or extends a lease, and by the per-minute meter):
- `balance_micro_usd ≥ price × 5 min` to start a lease.
- A per-lease `max_spend`.
- Per renter: `daily_cap` (default $25 for new accounts, raisable after 7 days or $100 paid), `max_concurrent_leases` (default 3, new accounts 1).
- **Reservation model:** when a lease starts, reserve `price × max_minutes` from the balance and settle at release. A crashed meter then cannot overspend.
- Store money as **integer micro-USD** (1 USD = 1,000,000). The 3¢/min list price is 30,000 µUSD/min. Never use floats.

**Rate limiting:**
- Per API key token bucket for actions: 10 actions/s burst 20, screenshots 4/s.
- In-process for one worker. Use Redis or Postgres once we scale out.
- `slowapi` 0.1.10 works but is keyed by IP by default. A 30-line async token bucket keyed on `renter_ref` is simpler and testable.
- Also put a global per-IP limit on unauthenticated routes such as `/v1/auth` and the Stripe webhook (exempt Stripe's IPs).

**Live screen:**
- Prefer **WebSocket with binary JPEG frames** (`fastapi.WebSocket.send_bytes`) at 2–5 fps and quality about 50. No base64 overhead, and backpressure is easy: drop frames when the send queue is above 2.
- Browsers cannot set `Authorization` on a WebSocket. Mint a **one-time view ticket** (`POST /v1/leases/{id}/view-ticket` → random 128-bit, 60 s TTL, single use) and have the client send it as the **first message**, not in the URL.
- FastAPI 0.165 has native SSE (`from fastapi.sse import EventSourceResponse, ServerSentEvent`, `response_class=EventSourceResponse` with `yield`). Use it for **lease events** (minutes ticking, low balance, lease ended), not for frames.
- Frames come from the miner's phone link (another brief). The gateway relays; it does not decode.

**Background work:**
- Use long-running asyncio tasks started in `lifespan`, with an `anyio` task group: the per-minute billing meter, lease expiry reaper, chain deposit watcher, hourly ledger closer, and Stripe reconciliation.
- `BackgroundTasks` is only for fire-and-forget after a response, such as sending a receipt webhook. Nothing financial should go there, because it is lost on crash.
- Each job must be **idempotent**, keyed by `(job, period)` in a `jobs` table, so a restart re-runs safely.

**Database:**
- v1: **SQLite (WAL mode) through SQLAlchemy 2.x async + aiosqlite**, with one gateway process. Money updates use `BEGIN IMMEDIATE` and single-statement guarded updates such as `UPDATE balances SET micro_usd = micro_usd - :x WHERE renter = :r AND micro_usd >= :x`, then check `rowcount`.
- Move to **Postgres (asyncpg)** when we need more than one worker, or for multi-host high availability. Write SQL that runs on both: no SQLite-only `INSERT OR REPLACE`; use `ON CONFLICT`.
- I prefer SQLAlchemy Core with plain SQL over SQLModel (0.0.x, still pre-1.0) for the ledger tables.
- Alembic for migrations.
- Tables: `renters`, `api_keys`, `balances`, `balance_entries` (append-only, double-entry style: `topup`, `reserve`, `charge`, `release`, `refund`, `chargeback`), `leases`, `lease_minutes`, `stripe_events` (event id as PK for idempotency), `tao_deposits` (unique `(block, extrinsic_idx)`), `ledger_hours`.

---

## 4. Payments

### 4.1 Cards: Stripe Checkout prepaid top-ups

Flow:
1. `POST /v1/billing/topups {amount_usd: 5|20|50|100}` with the API key, or from the dashboard. The server creates a Checkout Session.
2. The renter, a human, pays on the Stripe-hosted page.
3. The webhook credits the balance.

Agents cannot pay by card on their own. They hand the URL to their human. That is fine for v1.

```python
from stripe import StripeClient
stripe = StripeClient(settings.stripe_secret_key.get_secret_value())   # sk_test_...
cs = await stripe.v1.checkout.sessions.create_async(params={
    "mode": "payment",
    "ui_mode": "hosted_page",                          # values: hosted_page|embedded_page|elements|form
    "line_items": [{"quantity": 1, "price_data": {
        "currency": "usd", "unit_amount": 2000,
        "product_data": {"name": "Spare credit $20"}}}],
    "client_reference_id": topup_id,                   # our id, max 200 chars
    "metadata": {"topup_id": topup_id},                # NOT the renter id in clear
    "payment_intent_data": {"metadata": {"topup_id": topup_id},
                            "statement_descriptor_suffix": "SPARE"},
    "customer_creation": "if_required",                # no Customer object for one-off top-ups
    "expires_at": int(time.time()) + 30 * 60,          # 30 min..24 h allowed
    "success_url": f"{base}/billing/done?t={topup_id}",
    "cancel_url": f"{base}/billing",
}, options={"idempotency_key": topup_id})
return {"checkout_url": cs.url}
```
These parameter names were verified on the API reference page today (API version `2026-11-18.endive`). The `_async` suffix and `StripeClient(..., http_client=stripe.HTTPXClient())` come from the stripe-python README. **UNVERIFIED**: whether `HTTPXClient` already uses `httpx2` in 17.1.0. The README recommends installing `httpx2` for async use.

**Webhook** `POST /v1/stripe/webhook` (raw body, no auth, signature-checked):
```python
event = stripe.construct_event(await request.body(), request.headers["stripe-signature"],
                               settings.stripe_webhook_secret.get_secret_value())  # tolerance=300 s default
```
- `checkout.session.completed` with `payment_status=="paid"`: credit the balance. Use `checkout.session.async_payment_succeeded` and `..._failed` for delayed methods. With cards only, `completed` is enough.
- `charge.refunded`: write a negative entry.
- `charge.dispute.created`: freeze the renter, debit, and cancel open leases.
- Insert `event.id` into `stripe_events` first. A duplicate means skip. Stripe retries, and events arrive out of order.
- Return 2xx fast and do the work in the same DB transaction.
- Dev: `stripe listen --forward-to localhost:8000/v1/stripe/webhook`.

**3-D Secure.** Checkout handles SCA itself. `payment_method_options.card.request_three_d_secure` defaults to `automatic` (Stripe's SCA engine); `any` and `challenge` force it. For a prepaid, low-ticket, anonymous product facing fraud (stolen cards used to buy phone time for account farming), I recommend **`"any"` for the first top-up of every renter** and `automatic` afterwards. A 3DS-authenticated payment usually shifts fraud chargeback liability to the issuer. **UNVERIFIED**: the exact liability rules per region; check Stripe's 3DS guide before launch.

Test cards (Stripe test mode): `4242 4242 4242 4242` succeeds; `4000 0027 6000 3184` requires 3DS; `4000 0000 0000 9995` declines.

**Holds vs prepaid.** Holds are `payment_intent_data.capture_method="manual"`, card only, and are typically valid for about 7 days unless extended authorization is used. Holds suit pay-as-you-go. **Prepaid credit is simpler and safer for v1**: there is no off-session charging, no failed captures after usage, and chargeback exposure is capped at the top-up amount. Keep `manual` capture in mind for an enterprise "deposit" later.

**Refunds:**
- Unused credit is refundable on request via `stripe.v1.refunds.create(params={"payment_intent": pi, "amount": cents})`, which partially refunds the original top-up, newest top-up first.
- Spent minutes are not refundable, except for automatic service credits when a lease fails (the device went offline, or validator-detected downtime). Those go back as credit, not to the card.

**Data we store from Stripe:** our `topup_id`, `checkout_session_id`, `payment_intent_id`, amount, currency, status, created time, and an optional `charge.payment_method_details.card.fingerprint` hashed with our pepper. The fingerprint is only for abuse linking ("same card on 20 accounts"). **We never store** card numbers (they never touch us; hosted Checkout keeps us in the lightest PCI scope), CVC, expiry, cardholder name, billing address, email or phone. Checkout collects email itself. We do not read `customer_details.email` into our DB. **UNVERIFIED**: whether Checkout can skip email collection entirely; assume it cannot.

**v2 option for autonomous agents:** Stripe "machine payments" (MPP, and x402 on Base USDC) lets an agent pay per request without a human. Availability is limited by country, and businesses outside the US must request access. This is worth a look after launch. It does not replace TAO.

### 4.2 TAO payments

Verified on Finney today, read-only, block 9,673,938: a `Balances.Transfer` event record decodes to
`{"event": {"module_id": "Balances", "event_id": "Transfer", "attributes": {"from": "<ss58>", "to": "<ss58>", "amount": <rao int>}}, "extrinsic_idx": 6, "phase": "ApplyExtrinsic"}`. Block time is 12.0 s.

**Detection: read events, don't poll balances.** Balance polling cannot attribute a payment to a renter, and it misses deposits that cancel out against withdrawals. With bittensor 11.x:
```python
from bittensor.client import Client
c = Client(settings.chain_network); await c.connect()
async for hdr in c.blocks(finalized=True):           # finalized only: no reorg credits
    h = await c._substrate.block_hash(hdr.number)   # _substrate: RpcSubstrate; .events() is the
    for rec in await c._substrate.events(h):        # SDK's own pattern (cli/protected.py)
        r = rec.value if hasattr(rec, "value") else rec
        ev = r.get("event", {})
        if (ev.get("module_id"), ev.get("event_id")) == ("Balances", "Transfer") \
           and ev["attributes"]["to"] == DEPOSIT_ADDR:
            credit_once(block=hdr.number, idx=r["extrinsic_idx"], frm=ev["attributes"]["from"],
                        rao=int(ev["attributes"]["amount"]))
```
- Persist `last_processed_block`. On restart, back-fill from it using `block_hash(n)` and `events(h)` for each block.
- `Client` defaults to public fallback and archive endpoint pools. Run our own lite node or subtensor RPC for production.
- `_substrate` is underscore-private. Wrap it in one adapter module so an SDK change touches one file.
- Bittensor 11 introduces `tao_…` "hashed" receiving addresses (`bittensor/receiving.py`), which map to an ordinary AccountId. Events still show plain ss58. Keep the gateway deposit account a plain **sr25519 ss58 address**, and reject `tao_` addresses for refunds unless they are parsed with `parse_recipient`.

**Mapping a payment to a renter** (in order of preference):
1. **Linked sender wallet (recommended v1).** The renter proves control of a coldkey once. We give them a challenge `spare-link:v1:<renter_ref>:<nonce>:<expiry>`, and they sign it (`btcli` / `Keypair.sign`). We verify with `Keypair(ss58_address=addr).verify(msg, sig)`. This API was verified with a public dev URI; the signature is 64 bytes. After that, **every transfer from that coldkey to our deposit address credits that renter**. No memo is needed, and it works from any wallet or exchange that can send from a fixed address. Withdrawals from exchanges come from shared hot wallets, so they cannot be linked. Document that.
2. **Memo via remark.** The renter submits `Utility.batch_all([Balances.transfer_keep_alive(dest, value), System.remark_with_event(b"spare:<deposit_code>")])`. Both calls exist in `bittensor/_generated/calls.py`. `System.Remarked` emits `{sender, hash}`, where the hash is the **hash of the remark**, not the text. This is standard frame_system; **UNVERIFIED on Subtensor**, so decode one test event before relying on it. The gateway precomputes `blake2b_256(b"spare:<code>")` per pending deposit and matches a `Remarked` hash with the **same `extrinsic_idx`** as the `Transfer`. That needs no extrinsic decoding. `batch_all` is atomic, so transfer and memo cannot split.
3. Unique amounts (for example 1.000137 TAO). Only as a fallback for the web UI.

Credit rule: price TAO in USD at a reference rate fixed when the deposit intent is created (valid 30 min), or at the finalized block's rate, from the oracle that the buyback brief uses. Credit `rao × rate` as µUSD. Minimum deposit is 0.05 TAO. Anything below that is credited but flagged.

**Refundable bonds:**
- Keep bonds as **ledger entries in the gateway DB**, held from a TAO deposit, released back to the renter's linked coldkey via `transfer_keep_alive` (a signed outbound transfer by the gateway's hot wallet). These outbound transfers are operator actions with a human approval step until volume justifies automation.
- An on-chain escrow via proxy or multisig is possible, but it is over-engineering for v1.
- Hot-wallet rule: the deposit address only receives. A separate small hot wallet pays refunds. A sweep to the owner cold wallet is manual.

**Dev/test provider:**
- `chain_network="local"` (subtensor localnet with fast blocks: `block_time()` returns 0.25) and the `//Alice`/`//Bob` dev URIs. They are public test keys, so no real wallet is touched.
- Also a `FakeChain` implementing the same `iter_finalized_transfers()` interface for unit tests. `Client(substrate=...)` accepts an in-memory fake.

---

## 5. Gateway security

### 5.1 Who signs

The gateway signs every closed session record and every hourly root with a **dedicated gateway signing hotkey (sr25519)**, not the owner coldkey and not the owner's main hotkey file loaded on a web server.
- The owner publishes the gateway key's ss58 once, in a subnet commitment or the repo's `spare/constants.py` plus a commitment. Validators verify against it.
- Rotation: publish a new key with an effective block, and validators accept both keys for one tempo.
- Sign with `Keypair.sign(bytes)` (64 bytes) and verify with `Keypair(ss58_address=…).verify(msg, sig)`. Both were checked in bittensor 11.3.7's `sp_core.Keypair`.
- `create_from_uri(uri, crypto_type)` supports `CRYPTO_ED25519=0` and `CRYPTO_SR25519=1`. I recommend sr25519, because it matches hotkeys and the chain tooling.
- sr25519 signatures are **randomized**. Never put a signature inside a hashed leaf, and never dedupe on signature bytes.

### 5.2 Session ledger and hourly Merkle root

**Record (one per lease-hour segment).** Leases crossing an hour boundary split into one record per UTC hour, so each hour's root is final.
```json
{"v":1,"netuid":N,"hour":1765180800,"lease":"ls_8f3c…","miner_hotkey":"5F…","device":"dev_<attestation-hash-prefix>",
 "renter":"r_<hmac>","start":1765181012,"end":1765182400,"billed_seconds":1388,
 "price_micro_usd_per_min":30000,"charged_micro_usd":693999,"model":"Pixel 8","country":"DE",
 "pay":"card|tao","synthetic":false,"end_reason":"released|expired|device_lost|balance"}
```
- Canonical bytes: **RFC 8785 JCS**. In practice, use integers and strings only (no floats) and `json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()`.
- `synthetic` is **never** published in clear, because validators' hidden test jobs must look like paid rentals. Validators know their own lease ids. The field stays in the private DB only.

**Tree: RFC 6962 (Certificate Transparency) Merkle Tree Hash with SHA-256**, which is a well-specified standard:
- Leaf: `SHA256(0x00 || canonical_record)`. Node: `SHA256(0x01 || left || right)`.
- For n leaves, split at the largest power of two below n. Odd trees are not padded or duplicated, so the second-preimage and duplication bugs of Bitcoin-style trees are avoided.
- Leaves are sorted by `(lease, start)`. The empty hour root is `SHA256(b"")`.
- Inclusion proofs follow RFC 6962 §2.1.1, so a miner can prove "my minutes are in hour H".

**Hour header (what gets signed and committed):**
`b"spare-ledger-v1" || netuid(u16 BE) || hour_start(u64 BE) || leaf_count(u32 BE) || root(32) || prev_header_hash(32)`.
- `prev_header_hash` chains the hours, so a skipped or rewritten hour is detectable.
- Signature = sr25519 over `SHA256(header)`.
- The hour closes at HH:05 UTC (5-minute grace for late meter ticks). Anything later goes into the next hour as an adjustment record.

**Publishing:**
- Commit the 32-byte root on chain once per hour. Either use `Commitments.set_commitment` (the subnet-native place validators already read) or `System.remark_with_event(header)`. The exact call, field type, rate limits and burn are covered in the chain brief. **UNVERIFIED** here: the Commitments pallet has new channel and commit-burn storage (`ChannelCommitmentOf`, `CommitBurnConfig`) in 11.3.7's generated metadata, so check its cost and rate limit before choosing hourly.
- Serve the full leaf set at `GET /v1/ledger/{hour}` (JSON lines) plus `/v1/ledger/{hour}/proof/{lease}`. Validators recompute the root and compare it with the chain.

### 5.3 Anonymising renters

- `renter_ref` (internal) is a random 128-bit id. No email is needed: sign-up issues an API key and an optional recovery code.
- In anything published (ledger, metrics), use `renter = "r_" + base32(HMAC-SHA256(pepper, renter_ref || day_utc))[:16]`. That is stable within a UTC day, so validators can still compute per-renter concentration and wash-trading signals, but it is unlinkable across days for outsiders.
- **Use HMAC with a secret pepper, not a "salted hash" with a stored salt.** The id space is small enough to brute-force when the salt is public.
- The pepper lives in the secret store and is rotated yearly (old ledgers stay verifiable, because leaves already contain the HMAC output).
- TAO renters are only **pseudonymous**. Their coldkey and the deposit are public on chain. Say so on the pricing page.
- Card renters: the only link to identity is held by Stripe.
- Never log raw API keys, Authorization headers, Stripe payloads, or full IPs beyond retention.

### 5.4 Abuse controls

- **Money:**
  - Prepaid only. A new account has a $25/day cap and 1 concurrent lease.
  - First card top-up uses 3DS (`any`). At most 3 cards per renter. Flag a card fingerprint seen on more than 2 renters.
  - A dispute freezes the account and revokes its keys.
- **SMS and telephony.** This is the biggest abuse vector, because real SIM phones get used for OTP farms and SMS spam.
  - Default listings are **no-SIM or SIM-locked**. The Spare agent keeps the default SMS role and the telephony permissions outside the renter's ephemeral user.
  - Opt-in "SIM-capable" offers come later, with caps: inbound OTP visible only for leases ≥ 10 min, at most 5 inbound SMS per lease and 20 per renter per day, outbound SMS and calls blocked entirely in v1.
  - Count SMS metadata only (count, sender class). Never store content at the gateway.
- **Network:**
  - The miner phone's always-on VPN filter blocks SMTP (port 25), known spam and abuse lists and, optionally, payment endpoints in a "no-financial" mode. A per-lease bandwidth cap of 2 GB.
  - Log volumes per lease, not URLs.
- **Apps:** a hash denylist for installed APKs (known malware, root tools, proxies such as SIM-box software). A package-name denylist for device-admin and accessibility-service abuse.
- **Rate limits** as in section 3, plus a cap of 120 new leases per renter per day. This stops lease churn used to fingerprint or attack miners.
- **ToS** forbids account farming, fraud and ban evasion. Report flows lead to key revocation. We cannot see the screen content of most sessions, and we should not claim that we do.

### 5.5 Log retention

| Data | Kept | Notes |
|---|---|---|
| Ledger records and hour headers | forever | pseudonymous; needed for audits and validator disputes |
| Balance entries, Stripe and TAO ids | 10 years | accounting duty (EU and Estonian bookkeeping rules; confirm with the accountant) |
| Request logs (route, status, latency, renter_ref, lease) | 30 days | no bodies |
| Client IPs | 7 days full, then a /24 (/48 for IPv6) truncated form for 30 days | abuse investigations |
| Screenshots and frames | not stored; relayed in memory only | renter can save their own |
| Uploaded APKs | deleted at lease end, hash kept 90 days | |
| SMS content | never at the gateway | |

---

## 6. Decisions I recommend

1. Pin `mcp>=2.3,<3` and use `MCPServer` (not FastMCP). Mount at `/` with `streamable_http_path="/mcp"`, `stateless_http=True`, `json_response=True`, explicit `TransportSecuritySettings`, and `session_manager.run()` in the FastAPI lifespan.
2. Rentals are explicit `lease_id` handles (aligned with spec SEP-2567). There is no MCP-session state.
3. v1 auth: API keys as `Authorization: Bearer`, through one `TokenVerifier` shared with REST, with `resource_server_url=None`. OAuth with CIMD comes in v2.
4. Tool names are short snake_case with mobile-mcp argument conventions. Screenshots are JPEG, ≤ 1024 px, plus a coordinate-mapping text and structured metadata.
5. APK install goes through an upload URL or `apk_url`, never MCP payloads.
6. Money in integer µUSD. Prepaid balance with reservations. SQLite WAL in v1, Postgres-ready SQL.
7. Stripe Checkout `hosted_page`, `mode=payment`, `customer_creation=if_required`, 3DS `any` on the first top-up. Webhook idempotency on `event.id`. Prepaid instead of holds.
8. TAO: finalized-block `Balances.Transfer` scanning. Linked sender coldkey (signed challenge) as the primary mapping; `batch_all` + `remark_with_event` hash as the memo fallback.
9. The ledger is signed by a dedicated sr25519 gateway hotkey. RFC 6962 SHA-256 tree, hash-chained hourly headers, root committed on chain, leaves served over HTTP.
10. Renter ids in public data are `HMAC(pepper, renter_ref || day)`.

## 7. Open risks

- MCP 2.x is still moving: middleware is "provisional" and auth defaults change in 3.0. Pin the minor version and run the smoke test in CI.
- Claude Code reads credential environment variables in remote headers as empty. Onboarding docs must show the paste-key path.
- `System.Remarked` attribute names, and the Commitments pallet's cost and rate limit for hourly roots: verify on testnet before building on them.
- The Stripe account must accept "phone rental for AI agents". Check the restricted-business list before going live. Card fraud pressure will be high.
- The TAO price oracle and rate lock are shared with the buyback design.
- Exchange-sourced TAO cannot use linked-sender mapping, which pushes users to the memo flow and needs good UX.
