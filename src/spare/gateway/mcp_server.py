"""The MCP server at ``/mcp`` (D9, research brief 04): the same :class:`LeaseService` as REST.

Tool names are exactly :data:`spare.protocol.renter.MCP_TOOLS`. Every device tool takes ``lease_id`` first,
then the fields of the matching :data:`~spare.protocol.leases.Action` model. Rentals are explicit lease
handles, never MCP session state, so the server runs stateless (``stateless_http=True``, JSON responses).
``screenshot`` returns the JPEG plus a text with the coordinate mapping and a cost footer; every device tool
ends its text with the same footer. Authentication is the renter's API key as a bearer token, checked by the
shared :class:`~spare.gateway.auth.ApiKeyVerifier`.

This module deliberately has no ``from __future__ import annotations``: the SDK builds the tool schemas from
the real annotation objects.
"""

import logging
from typing import Annotated, Any
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, ImageContent, TextContent, ToolAnnotations
from pydantic import Field, TypeAdapter, ValidationError
from starlette.applications import Starlette

from ..protocol.common import LEASE_ID_PATTERN, WireModel
from ..protocol.devices import Offer
from ..protocol.leases import (
    Action,
    ActionResult,
    ActionType,
    Button,
    Lease,
    LeaseCreate,
    LeaseStatus,
    SwipeDirection,
)
from ..protocol.renter import MCP_DEVICE_TOOLS, Balance, ErrorCode, LeaseClosed
from .auth import Account, ApiKeyVerifier
from .context import Gateway
from .errors import ApiError
from .registry import DeviceFilter

log = logging.getLogger(__name__)

_ACTION: TypeAdapter[Any] = TypeAdapter(Action)
LeaseIdArg = Annotated[str, Field(pattern=LEASE_ID_PATTERN, description="lease handle from rent_device")]
Coord = Annotated[int, Field(ge=0, le=10_000, description="screen pixels (not screenshot pixels)")]
HttpsUrl = Annotated[str, Field(min_length=8, max_length=2_048, pattern=r"^https://")]
PACKAGE = r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$"

INSTRUCTIONS = (
    "Spare rents real, attested Android phones by the minute. rent_device is billed per minute from a prepaid "
    "balance: ask the user before renting. Every device tool takes the lease_id returned by rent_device. "
    "Coordinates are screen pixels; screenshot explains how to convert image pixels. Release the phone with "
    "release_device as soon as you are done."
)


class DeviceList(WireModel):
    devices: list[Offer]


class LeaseResult(WireModel):
    lease: Lease
    footer: str


DEVICE_TOOL_ACTIONS = {name: ActionType(value) for name, value in MCP_DEVICE_TOOLS.items()}
READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
DEVICE_WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)


def build_mcp(gw: Gateway) -> MCPServer:
    """The MCP server with every Spare tool, authenticated by API key."""
    server = MCPServer(
        name="spare", title="Spare", instructions=INSTRUCTIONS, website_url=gw.settings.gateway.public_url,
        token_verifier=ApiKeyVerifier(gw.auth),
        auth=AuthSettings(issuer_url=gw.settings.gateway.public_url, resource_server_url=None))
    _lease_tools(server, gw)
    _device_tools(server, gw)
    return server


def mcp_http_app(server: MCPServer, public_url: str) -> Starlette:
    """The streamable HTTP app to mount at ``/`` (serves ``/mcp`` directly, no redirect)."""
    host = urlsplit(public_url).netloc
    hostname = urlsplit(public_url).hostname or "127.0.0.1"
    allowed_hosts = sorted({host, f"{hostname}:*", "127.0.0.1:*", "localhost:*", "127.0.0.1", "localhost"})
    origin = f"{urlsplit(public_url).scheme}://{host}"
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts,
                                         allowed_origins=[origin, "http://127.0.0.1:*", "http://localhost:*"])
    return server.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, json_response=True,
                                      transport_security=security)


async def _caller(gw: Gateway) -> Account:
    token = get_access_token()
    account = await gw.auth.account(token.client_id) if token is not None else None
    if account is None or account.frozen:
        raise ToolError("unauthorized: use Authorization: Bearer <your spk_ API key>")
    return account


def _tool_error(exc: ApiError) -> ToolError:
    return ToolError(f"{exc.code.value}: {exc.message}")


# ---------------------------------------------------------------------------------------------- lease tools


def _lease_tools(server: MCPServer, gw: Gateway) -> None:
    @server.tool(annotations=READ_ONLY, description="List rentable phones (offers), optionally filtered.")
    async def list_devices(
        model: Annotated[str | None, Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", description="e.g. pixel-8a")] = None,
        country: Annotated[str | None, Field(pattern=r"^[A-Z]{2}$")] = None,
        android_min: Annotated[int | None, Field(ge=12, le=100)] = None,
    ) -> DeviceList:
        await _caller(gw)
        return DeviceList(devices=gw.registry.offers(DeviceFilter(model=model, country=country,
                                                                  android_min=android_min)))

    @server.tool(description="Rent a phone (billed per minute from your balance; ask the user first). Name an "
                             "exact device_pub, or filter by model, country and minimum Android version.",
                 annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True))
    async def rent_device(
        device_pub: Annotated[str | None, Field(pattern=r"^[0-9a-f]{64}$")] = None,
        model: Annotated[str | None, Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")] = None,
        country: Annotated[str | None, Field(pattern=r"^[A-Z]{2}$")] = None,
        android_min: Annotated[int | None, Field(ge=12, le=100)] = None,
        max_minutes: Annotated[int, Field(ge=1, le=240)] = 10,
    ) -> LeaseResult:
        account = await _caller(gw)
        try:
            request = LeaseCreate(device_pub=device_pub, model=model, country=country, android_min=android_min,
                                  max_minutes=max_minutes)
            lease = await gw.leases.create(account, request)
        except ApiError as exc:
            raise _tool_error(exc) from None
        except ValidationError as exc:
            raise ToolError(f"invalid arguments: {exc.errors()[0]['msg']}") from None
        if lease.status is LeaseStatus.FAILED:
            raise ToolError(f"{ErrorCode.NO_DEVICE_AVAILABLE.value}: the phone did not start the session (lease "
                            f"{lease.lease_id} failed, nothing was billed); rent another device")
        return LeaseResult(lease=lease, footer=gw.leases.footer(lease.lease_id))

    @server.tool(annotations=READ_ONLY, description="State, time and cost of a lease.")
    async def get_lease(lease_id: LeaseIdArg) -> Lease:
        account = await _caller(gw)
        try:
            found = await gw.leases.get(account, lease_id)
        except ApiError as exc:
            raise _tool_error(exc) from None
        return found.lease if isinstance(found, LeaseClosed) else found

    @server.tool(description="Add minutes to an active lease (reserved from your balance).",
                 annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False))
    async def extend_lease(lease_id: LeaseIdArg, minutes: Annotated[int, Field(ge=1, le=240)]) -> LeaseResult:
        account = await _caller(gw)
        try:
            lease = await gw.leases.extend(account, lease_id, minutes)
        except ApiError as exc:
            raise _tool_error(exc) from None
        return LeaseResult(lease=lease, footer=gw.leases.footer(lease_id))

    @server.tool(description="Release the phone now. The session's user and data are wiped; you pay only the "
                             "minutes used.",
                 annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False))
    async def release_device(lease_id: LeaseIdArg) -> LeaseClosed:
        account = await _caller(gw)
        try:
            return await gw.leases.release(account, lease_id)
        except ApiError as exc:
            raise _tool_error(exc) from None

    @server.tool(annotations=READ_ONLY, description="Your balance, reservations and daily cap (micro-USD).")
    async def get_balance() -> Balance:
        account = await _caller(gw)
        return await gw.billing.balance(account.account_id)


# ---------------------------------------------------------------------------------------------- device tools


async def _run(gw: Gateway, lease_id: str, action: ActionType, **fields: Any) -> ActionResult:
    account = await _caller(gw)
    payload = {"action": action.value, **{k: v for k, v in fields.items() if v is not None}}
    try:
        parsed = _ACTION.validate_python(payload)
    except ValidationError as exc:
        raise ToolError(f"invalid arguments: {exc.errors()[0]['msg']}") from None
    try:
        return await gw.leases.act(account, lease_id, parsed)
    except ApiError as exc:
        raise _tool_error(exc) from None


def _summary(result: ActionResult) -> str:
    if result.elements is not None:
        lines = []
        for e in result.elements:
            left, top, right, bottom = e.bounds
            label = e.text or e.content_desc
            lines.append(f"{e.ref} {e.class_name.rsplit('.', 1)[-1] or 'View'} text={label!r} "
                         f"at={(left + right) // 2},{(top + bottom) // 2} size={right - left}x{bottom - top}"
                         + (" clickable" if e.clickable else ""))
        return "\n".join(lines) or "no elements on screen"
    if result.apps is not None:
        return "\n".join(a.package + (f" ({a.label})" if a.label else "") for a in result.apps) or "no apps"
    if result.tapped is not None:
        return f"ok, tapped {result.tapped[0]},{result.tapped[1]}"
    return result.text or "ok"


def _structured(result: ActionResult) -> dict[str, Any]:
    return result.model_copy(update={"image_jpeg_b64": None}).model_dump(mode="json")


def _result(gw: Gateway, lease_id: str, result: ActionResult) -> CallToolResult:
    footer = gw.leases.footer(lease_id)
    if not result.ok:
        code = result.error_code.value if result.error_code else "error"
        return CallToolResult(is_error=True, content=[TextContent(type="text",
                                                                  text=f"{code}: {result.error or ''}\n{footer}")])
    return CallToolResult(content=[TextContent(type="text", text=f"{_summary(result)}\n{footer}")],
                          structured_content=_structured(result))


def _screenshot_result(gw: Gateway, lease_id: str, result: ActionResult) -> CallToolResult:
    if not result.ok or result.image_jpeg_b64 is None or result.screenshot is None:
        return _result(gw, lease_id, result)
    meta = result.screenshot
    mapping = (f"Screenshot {meta.width}x{meta.height} of a {meta.screen_width}x{meta.screen_height} screen: "
               f"multiply x by {meta.screen_width / meta.width:.4f} and y by {meta.screen_height / meta.height:.4f} "
               f"before tapping (tap and swipe take screen pixels).")
    return CallToolResult(
        content=[ImageContent(type="image", data=result.image_jpeg_b64, mime_type="image/jpeg"),
                 TextContent(type="text", text=f"{mapping}\n{gw.leases.footer(lease_id)}")],
        structured_content=_structured(result))


ToolResult = Annotated[CallToolResult, ActionResult]


def _device_tools(server: MCPServer, gw: Gateway) -> None:
    t = ActionType

    @server.tool(annotations=READ_ONLY, description="JPEG screenshot of the phone (long side <= max_size).")
    async def screenshot(lease_id: LeaseIdArg, max_size: Annotated[int, Field(ge=64, le=4096)] = 1024,
                         quality: Annotated[int, Field(ge=10, le=95)] = 75) -> ToolResult:
        result = await _run(gw, lease_id, t.SCREENSHOT, max_size=max_size, quality=quality)
        return _screenshot_result(gw, lease_id, result)

    @server.tool(annotations=READ_ONLY, description="UI elements on screen with refs (@e1...) usable by tap.")
    async def list_elements(lease_id: LeaseIdArg) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.LIST_ELEMENTS))

    @server.tool(annotations=DEVICE_WRITE, description="Tap at x,y (screen pixels) or on an element ref.")
    async def tap(lease_id: LeaseIdArg, x: Coord | None = None, y: Coord | None = None,
                  ref: Annotated[str | None, Field(pattern=r"^@e[0-9]{1,5}$")] = None) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.TAP, x=x, y=y, ref=ref))

    @server.tool(annotations=DEVICE_WRITE, description="Long-press at x,y (screen pixels).")
    async def long_press(lease_id: LeaseIdArg, x: Coord, y: Coord,
                         duration_ms: Annotated[int, Field(ge=100, le=10_000)] = 800) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.LONG_PRESS, x=x, y=y, duration_ms=duration_ms))

    @server.tool(annotations=DEVICE_WRITE, description="Double-tap at x,y (screen pixels).")
    async def double_tap(lease_id: LeaseIdArg, x: Coord, y: Coord) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.DOUBLE_TAP, x=x, y=y))

    @server.tool(annotations=DEVICE_WRITE, description="Swipe in a direction, or from x1,y1 to x2,y2.")
    async def swipe(lease_id: LeaseIdArg, direction: SwipeDirection | None = None, x1: Coord | None = None,
                    y1: Coord | None = None, x2: Coord | None = None, y2: Coord | None = None,
                    duration_ms: Annotated[int, Field(ge=50, le=5_000)] = 300) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.SWIPE, direction=direction, x1=x1, y1=y1, x2=x2,
                                                y2=y2, duration_ms=duration_ms))

    @server.tool(annotations=DEVICE_WRITE, description="Type text into the focused field; submit presses enter.")
    async def type_text(lease_id: LeaseIdArg, text: Annotated[str, Field(min_length=1, max_length=2_000)],
                        submit: bool = False) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.TYPE_TEXT, text=text, submit=submit))

    @server.tool(annotations=DEVICE_WRITE, description="Press a hardware or navigation button.")
    async def press_button(lease_id: LeaseIdArg, button: Button) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.PRESS_BUTTON, button=button))

    @server.tool(annotations=DEVICE_WRITE, description="Open an http(s) URL on the phone.")
    async def open_url(lease_id: LeaseIdArg,
                       url: Annotated[str, Field(min_length=8, max_length=2_048, pattern=r"^https?://")]) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.OPEN_URL, url=url))

    @server.tool(annotations=READ_ONLY, description="Apps installed for the session's user.")
    async def list_apps(lease_id: LeaseIdArg) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.LIST_APPS))

    @server.tool(annotations=DEVICE_WRITE, description="Launch an app by package name.")
    async def launch_app(lease_id: LeaseIdArg,
                         package: Annotated[str, Field(max_length=255, pattern=PACKAGE)]) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.LAUNCH_APP, package=package))

    @server.tool(annotations=DEVICE_WRITE, description="Force-stop an app by package name.")
    async def stop_app(lease_id: LeaseIdArg,
                       package: Annotated[str, Field(max_length=255, pattern=PACKAGE)]) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.STOP_APP, package=package))

    @server.tool(annotations=DEVICE_WRITE, description="Install an APK from an https URL (can take minutes).")
    async def install_apk(lease_id: LeaseIdArg, url: HttpsUrl) -> ToolResult:
        return _result(gw, lease_id, await _run(gw, lease_id, t.INSTALL_APK, url=url))


__all__ = ["DEVICE_TOOL_ACTIONS", "DeviceList", "LeaseResult", "build_mcp", "mcp_http_app"]
