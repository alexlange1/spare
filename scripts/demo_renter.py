"""An example renter for the local demo: REST by default, or the official MCP client with ``--mcp``.

REST flow: create an account, top up with the fake rail (dev networks only), list the offers, rent a phone,
take screenshots (saved under ``<run>/screenshots``), open a page, tap a text field, type, hold the lease for
``--hold`` seconds (more revenue, so buybacks land sooner), release, and print the ``LeaseClosed`` bill.

MCP flow (``--mcp``): the same through ``/mcp`` with ``mcp.client.Client`` over streamable HTTP and the bearer
API key: ``list_devices``, ``rent_device``, ``screenshot``, ``tap``, ``type_text``, ``release_device``.

Usage::

    .venv/bin/python -m scripts.demo_renter --run-dir .spare-data/run
    .venv/bin/python -m scripts.demo_renter --run-dir .spare-data/run --mcp --model pixel-9

The API key is shown nowhere; it lives only in this process.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

if __package__ in (None, ""):  # run as a file: make ``scripts`` importable
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from spare.protocol.leases import ActionResult, Lease, LeaseStatus  # noqa: E402
from spare.protocol.renter import AccountCreated, LeaseClosed, Topup  # noqa: E402

log = logging.getLogger("spare.demo_renter")

TOPUP_UUSD = 5_000_000  # $5 of fake credit
RENT_ATTEMPTS = 3
DEMO_URL = "https://example.org/"
DEMO_TEXT = "hello from spare"


class DemoError(RuntimeError):
    """The demo could not complete (the message says which step)."""


def usd(uusd: int | None) -> str:
    return "-" if uusd is None else f"${uusd / 1_000_000:.4f}"


def print_bill(closed: LeaseClosed) -> None:
    """The renter's view of a finished lease."""
    lease = closed.lease
    lines = [
        f"lease {lease.lease_id} on {lease.model} ({lease.country}) ended: "
        f"{lease.end_reason.value if lease.end_reason else '?'}",
        f"  billed {(lease.billed_ms or 0) / 1000:.1f} s at {usd(lease.price_uusd_per_min)}/min = "
        f"{usd(lease.cost_uusd)}",
    ]
    if closed.leaf is not None:
        leaf = closed.leaf
        lines.append(f"  ledger leaf: period {leaf.period}, {leaf.receipt_count} phone-signed receipts, "
                     f"amount {usd(leaf.amount_uusd)}, rail {leaf.rail.value}")
    print("\n".join(lines), flush=True)


# ---------------------------------------------------------------------------------------------- REST


class RestRenter:
    """A renter over the REST API."""

    def __init__(self, gateway_url: str, shots: Path) -> None:
        self._anon = httpx.AsyncClient(base_url=gateway_url, timeout=60)
        self._client: httpx.AsyncClient | None = None
        self._shots = shots

    async def aclose(self) -> None:
        await self._anon.aclose()
        if self._client is not None:
            await self._client.aclose()

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            raise DemoError("no account yet")
        return self._client

    async def _ok(self, response: httpx.Response, step: str) -> Any:
        if response.status_code >= 400:
            raise DemoError(f"{step}: HTTP {response.status_code} {response.text[:300]}")
        return response.json()

    async def create_account(self) -> str:
        created = AccountCreated.model_validate(await self._ok(await self._anon.post("/v1/accounts"), "account"))
        self._client = httpx.AsyncClient(base_url=str(self._anon.base_url), timeout=60,
                                         headers={"Authorization": f"Bearer {created.api_key}"})
        print(f"account {created.account_id} created", flush=True)
        return created.api_key

    async def top_up(self, amount_uusd: int) -> None:
        body = {"rail": "fake", "amount_uusd": amount_uusd}
        topup = Topup.model_validate(await self._ok(await self.client.post("/v1/topups", json=body), "top-up"))
        print(f"top-up {topup.topup_id}: {topup.status.value}, {usd(topup.credited_uusd)}", flush=True)

    async def offers(self, model: str | None) -> list[dict[str, Any]]:
        params = {"model": model} if model else {}
        offers: list[dict[str, Any]] = await self._ok(await self.client.get("/v1/devices", params=params), "devices")
        print(f"{len(offers)} phone(s) offered:", flush=True)
        for offer in offers:
            print(f"  {offer['device_pub'][:12]}  {offer['model']:<10} Android {offer['android_release']:<4} "
                  f"{offer['country']}  {offer['status']}", flush=True)
        return offers

    async def rent(self, model: str | None, minutes: int) -> Lease:
        """Rent a phone; a phone that fails to start the session is skipped (up to three tries)."""
        body: dict[str, Any] = {"max_minutes": minutes, **({"model": model} if model else {})}
        for _ in range(RENT_ATTEMPTS):
            lease = Lease.model_validate(await self._ok(await self.client.post("/v1/leases", json=body), "rent"))
            if lease.status is LeaseStatus.ACTIVE:
                print(f"rented {lease.model} as {lease.lease_id} (expires in {minutes} min)", flush=True)
                return lease
            print(f"lease {lease.lease_id} {lease.status.value} ({lease.end_reason}); trying another phone",
                  flush=True)
        raise DemoError("no phone started a session")

    async def act(self, lease_id: str, action: dict[str, Any]) -> ActionResult:
        raw = await self._ok(await self.client.post(f"/v1/leases/{lease_id}/actions", json=action), action["action"])
        result = ActionResult.model_validate(raw)
        if not result.ok:
            raise DemoError(f"{action['action']} failed: {result.error_code} {result.error}")
        return result

    async def screenshot(self, lease_id: str, name: str) -> Path:
        response = await self.client.get(f"/v1/leases/{lease_id}/screenshot")
        if response.status_code != 200:
            raise DemoError(f"screenshot: HTTP {response.status_code}")
        path = self._shots / f"{lease_id}-{name}.jpg"
        path.write_bytes(response.content)
        print(f"screenshot saved to {path}", flush=True)
        return path

    async def release(self, lease_id: str) -> LeaseClosed:
        return LeaseClosed.model_validate(await self._ok(await self.client.delete(f"/v1/leases/{lease_id}"),
                                                         "release"))


async def text_field_point(renter: RestRenter, lease_id: str, width: int, height: int) -> tuple[int, int]:
    """The centre of the first text field on screen, else the screen centre."""
    elements = (await renter.act(lease_id, {"action": "list_elements"})).elements or ()
    for element in elements:
        if "edit" in element.class_name.lower() or element.resource_id.endswith(("url_bar", "search")):
            left, top, right, bottom = element.bounds
            return (left + right) // 2, (top + bottom) // 2
    return width // 2, height // 2


async def run_rest(args: argparse.Namespace, shots: Path) -> LeaseClosed:
    renter = RestRenter(args.gateway, shots)
    try:
        await renter.create_account()
        await renter.top_up(TOPUP_UUSD)
        if not await renter.offers(args.model):
            raise DemoError("no phone is offered yet; wait for the miners to be admitted")
        lease = await renter.rent(args.model, args.minutes)
        lid = lease.lease_id
        await renter.screenshot(lid, "home")
        await renter.act(lid, {"action": "open_url", "url": DEMO_URL})
        x, y = await text_field_point(renter, lid, lease.screen.width, lease.screen.height)
        await renter.act(lid, {"action": "tap", "x": x, "y": y})
        await renter.act(lid, {"action": "type_text", "text": DEMO_TEXT, "submit": False})
        await renter.screenshot(lid, "typed")
        await asyncio.sleep(args.hold)
        closed = await renter.release(lid)
        print_bill(closed)
        balance = await renter._ok(await renter.client.get("/v1/balance"), "balance")
        print(f"balance now {usd(balance['balance_uusd'])}", flush=True)
        return closed
    finally:
        await renter.aclose()


# ---------------------------------------------------------------------------------------------- MCP


async def run_mcp(args: argparse.Namespace, shots: Path) -> LeaseClosed:
    import httpx2
    from mcp.client import Client
    from mcp.client.streamable_http import streamable_http_client

    setup = RestRenter(args.gateway, shots)
    try:
        api_key = await setup.create_account()
        await setup.top_up(TOPUP_UUSD)
    finally:
        await setup.aclose()
    headers = {"Authorization": f"Bearer {api_key}"}
    failure: DemoError | None = None
    released: Any = None
    async with httpx2.AsyncClient(headers=headers, timeout=120) as http, \
            Client(streamable_http_client(f"{args.gateway.rstrip('/')}/mcp", http_client=http)) as client:
        try:  # errors are raised after the client closed, not inside its task group
            released = await _mcp_session(client, args, shots)
        except DemoError as exc:
            failure = exc
    if failure is not None:
        raise failure
    closed = LeaseClosed.model_validate(released)
    print_bill(closed)
    return closed


async def _mcp_session(client: Any, args: argparse.Namespace, shots: Path) -> Any:
    """List, rent (skipping phones that fail to start), screenshot, tap, type, release. Returns the release result."""
    from mcp.types import ImageContent

    tools = sorted(tool.name for tool in (await client.list_tools()).tools)
    print(f"MCP tools: {', '.join(tools)}", flush=True)
    filters = {"model": args.model} if args.model else {}
    devices = (await _mcp_call(client, "list_devices", **filters)).structured_content or {}
    print(f"{len(devices.get('devices', []))} phone(s) offered over MCP", flush=True)
    rented: dict[str, Any] = {}
    for _ in range(RENT_ATTEMPTS):
        try:
            rented = (await _mcp_call(client, "rent_device", max_minutes=args.minutes, **filters)
                      ).structured_content or {}
            break
        except DemoError as exc:
            if "no_device_available" not in str(exc):
                raise
            print(f"{exc}; trying again", flush=True)
    if not rented:
        raise DemoError("no phone started a session")
    lid = rented["lease"]["lease_id"]
    print(f"rented {rented['lease']['model']} as {lid}: {rented['footer']}", flush=True)
    shot = await _mcp_call(client, "screenshot", lease_id=lid)
    for block in shot.content:
        if isinstance(block, ImageContent):
            path = shots / f"{lid}-mcp.jpg"
            path.write_bytes(base64.b64decode(block.data))
            note = _mcp_text(shot).splitlines()
            print(f"screenshot saved to {path} ({note[0] if note else ''})", flush=True)
    screen = rented["lease"]["screen"]
    await _mcp_call(client, "tap", lease_id=lid, x=screen["width"] // 2, y=screen["height"] // 2)
    await _mcp_call(client, "type_text", lease_id=lid, text=DEMO_TEXT, submit=False)
    await asyncio.sleep(args.hold)
    return (await _mcp_call(client, "release_device", lease_id=lid)).structured_content


def _mcp_text(result: Any) -> str:
    from mcp.types import TextContent

    return "\n".join(block.text for block in result.content if isinstance(block, TextContent))


async def _mcp_call(client: Any, name: str, **arguments: Any) -> Any:
    result = await client.call_tool(name, arguments)
    if result.is_error:
        raise DemoError(f"{name}: {_mcp_text(result)}")
    return result


# ---------------------------------------------------------------------------------------------- CLI


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="demo_renter", description="Rent a phone from the local Spare gateway.")
    parser.add_argument("--gateway", default="http://127.0.0.1:8710", help="gateway base URL")
    parser.add_argument("--run-dir", type=Path, default=Path(".spare-data/run"),
                        help="screenshots go to <run>/screenshots")
    parser.add_argument("--mcp", action="store_true", help="use the MCP server at /mcp instead of REST")
    parser.add_argument("--model", help="model slug filter, e.g. pixel-8a")
    parser.add_argument("--minutes", type=int, default=2, help="lease length to reserve")
    parser.add_argument("--hold", type=float, default=5.0, help="seconds to keep the lease before releasing")
    return parser.parse_args(argv)


async def run(args: argparse.Namespace) -> LeaseClosed:
    shots = args.run_dir / "screenshots"
    shots.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    closed = await (run_mcp(args, shots) if args.mcp else run_rest(args, shots))
    log.info("demo finished in %.1f s", time.monotonic() - started)
    return closed


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(run(parse_args(argv)))
    except (DemoError, httpx.HTTPError) as exc:
        print(f"demo failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
