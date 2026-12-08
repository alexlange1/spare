"""The MCP server at /mcp, driven by the official MCP client (mcp 2.3) over streamable HTTP."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import pytest
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, ImageContent, TextContent

from spare.ledger.receipts import verify_receipts
from spare.protocol.leases import ActionResult
from spare.protocol.renter import MCP_TOOLS, LeaseClosed

from .env import Env, phone


@asynccontextmanager
async def mcp_client(env: Env, api_key: str, *, host: str | None = None) -> AsyncIterator[Client]:
    headers = {"Authorization": f"Bearer {api_key}"}
    if host is not None:
        headers["Host"] = host
    async with httpx2.AsyncClient(headers=headers, timeout=30) as http:
        async with Client(streamable_http_client(f"{env.url}/mcp", http_client=http)) as client:
            yield client


def text_of(result: CallToolResult) -> str:
    return "\n".join(block.text for block in result.content if isinstance(block, TextContent))


async def call(client: Client, name: str, **arguments: Any) -> CallToolResult:
    result = await client.call_tool(name, arguments)
    assert not result.is_error, text_of(result)
    return result


async def test_mcp_tools_cover_the_whole_lease(env: Env) -> None:
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    api_key, rest = await env.renter()
    async with mcp_client(env, api_key) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert set(tools) == set(MCP_TOOLS)
        assert list(tools["tap"].input_schema["properties"])[0] == "lease_id"
        assert tools["release_device"].annotations.destructive_hint is True

        offers = (await call(client, "list_devices", model="pixel-9")).structured_content["devices"]
        assert [o["model"] for o in offers] == ["Pixel 9"]
        balance = (await call(client, "get_balance")).structured_content
        assert balance["balance_uusd"] == 10_000_000

        rented = (await call(client, "rent_device", model="pixel-9", max_minutes=2)).structured_content
        lid = rented["lease"]["lease_id"]
        assert rented["lease"]["device_pub"] == host.device_pubs[1] and lid in rented["footer"]

        shot = await call(client, "screenshot", lease_id=lid, max_size=600)
        images = [b for b in shot.content if isinstance(b, ImageContent)]
        assert len(images) == 1 and images[0].mime_type == "image/jpeg"
        assert base64.b64decode(images[0].data)[:2] == b"\xff\xd8"
        assert "of a 1080x2400 screen: multiply x by" in text_of(shot) and f"lease {lid}:" in text_of(shot)
        meta = ActionResult.model_validate(shot.structured_content)
        assert meta.image_jpeg_b64 is None and meta.screenshot is not None and meta.screenshot.width <= 600

        elements = await call(client, "list_elements", lease_id=lid)
        first_ref = ActionResult.model_validate(elements.structured_content).elements[0].ref
        assert first_ref in text_of(elements)
        await call(client, "tap", lease_id=lid, ref=first_ref)
        await call(client, "tap", lease_id=lid, x=540, y=1200)
        await call(client, "long_press", lease_id=lid, x=540, y=1200, duration_ms=300)
        await call(client, "double_tap", lease_id=lid, x=540, y=1200)
        await call(client, "swipe", lease_id=lid, direction="down")
        await call(client, "swipe", lease_id=lid, x1=500, y1=1600, x2=500, y2=500)
        await call(client, "press_button", lease_id=lid, button="HOME")
        await call(client, "open_url", lease_id=lid, url="https://example.org/")
        await call(client, "type_text", lease_id=lid, text="spare", submit=False)
        apps = await call(client, "list_apps", lease_id=lid)
        assert "com.android.settings" in text_of(apps)
        await call(client, "launch_app", lease_id=lid, package="com.android.settings")
        await call(client, "stop_app", lease_id=lid, package="com.android.settings")
        await call(client, "install_apk", lease_id=lid, url="https://example.org/demo.apk")

        bad = await client.call_tool("tap", {"lease_id": lid, "x": 5})
        assert bad.is_error and "invalid arguments" in text_of(bad)
        unknown = await client.call_tool("list_apps", {"lease_id": "ls_" + "1" * 24})
        assert unknown.is_error and "lease_not_found" in text_of(unknown)

        extended = (await call(client, "extend_lease", lease_id=lid, minutes=1)).structured_content
        assert extended["lease"]["reserved_uusd"] == 90_000
        got = (await call(client, "get_lease", lease_id=lid)).structured_content
        assert got["status"] == "active" and got["expires_ms"] == extended["lease"]["expires_ms"]

        await asyncio.sleep(0.8)
        released = LeaseClosed.model_validate((await call(client, "release_device", lease_id=lid)).structured_content)
        assert released.lease.end_reason.value == "released" and released.leaf is not None
        spki = env.gw.registry.get(host.device_pubs[1]).identity_spki_der
        assert verify_receipts(released.receipts, spki, released.leaf, 500, 500).ok
        after = await client.call_tool("screenshot", {"lease_id": lid})
        assert after.is_error and "lease_not_active" in text_of(after)
    # REST sees the same lease (one LeaseService behind both).
    assert LeaseClosed.model_validate((await rest.get(f"/v1/leases/{lid}")).json()) == released


async def test_mcp_needs_a_valid_key_and_an_allowed_host(env: Env) -> None:
    raw = httpx2.AsyncClient(timeout=10)
    try:
        response = await raw.post(f"{env.url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                  headers={"Authorization": "Bearer spk_" + "0" * 40,
                                           "Accept": "application/json, text/event-stream"})
        assert response.status_code == 401
        api_key, _client = await env.renter(topup_uusd=0)
        response = await raw.post(f"{env.url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                  headers={"Authorization": f"Bearer {api_key}", "Host": "evil.example",
                                           "Accept": "application/json, text/event-stream"})
        assert response.status_code == 421
    finally:
        await raw.aclose()
    with pytest.raises(Exception):  # noqa: B017 - the client surfaces the 401 as a transport error
        async with mcp_client(env, "spk_" + "0" * 40) as client:
            await client.list_tools()
    # REST routes are unaffected by the MCP mount.
    assert (await env.client().get("/healthz")).json() == {"status": "ok"}


async def test_mcp_rent_device_reports_a_failed_provisioning_as_a_tool_error(env: Env) -> None:
    """Regression (integration): a phone that refuses the session yields a FAILED lease over REST and a tool error
    over MCP, never a usable lease handle."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    api_key, rest = await env.renter()
    host.faults.refuse_sessions = True
    async with mcp_client(env, api_key) as client:
        result = await client.call_tool("rent_device", {"max_minutes": 1})
    assert result.is_error and "no_device_available" in text_of(result) and "failed" in text_of(result)
    assert (await rest.get("/v1/balance")).json()["reserved_uusd"] == 0
