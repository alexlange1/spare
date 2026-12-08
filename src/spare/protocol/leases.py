"""Leases and device actions (D9). REST and MCP are thin wrappers over these models."""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal

from pydantic import Field, model_validator

from .common import B64, CountryCode, Hex64, LeaseId, Slug, WireModel
from .devices import ScreenInfo

MAX_LEASE_MINUTES = 24 * 60  # total length including extensions


class LeaseStatus(str, Enum):
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    ENDED = "ended"
    FAILED = "failed"


class EndReason(str, Enum):
    RELEASED = "released"
    EXPIRED = "expired"
    INSUFFICIENT_FUNDS = "insufficient_funds"
    DEVICE_LOST = "device_lost"
    HOST_ERROR = "host_error"
    GATEWAY_SHUTDOWN = "gateway_shutdown"
    PROVISIONING_FAILED = "provisioning_failed"


class LeaseCreate(WireModel):
    """Rent a phone: either an exact ``device_pub`` or filters."""

    device_pub: Hex64 | None = None
    model: Slug | None = None
    country: CountryCode | None = None
    android_min: int | None = Field(default=None, ge=12, le=100)
    max_minutes: int = Field(default=10, ge=1, le=240)


class LeaseExtend(WireModel):
    minutes: int = Field(ge=1, le=240)


class Lease(WireModel):
    lease_id: LeaseId
    status: LeaseStatus
    device_pub: Hex64
    model: str
    country: CountryCode
    screen: ScreenInfo
    price_uusd_per_min: int
    reserved_uusd: int
    gateway_nonce: Hex64
    created_ms: int
    started_ms: int | None = None
    expires_ms: int | None = None
    ended_ms: int | None = None
    billed_ms: int | None = None
    cost_uusd: int | None = None
    end_reason: EndReason | None = None


class ActionType(str, Enum):
    SCREENSHOT = "screenshot"
    LIST_ELEMENTS = "list_elements"
    TAP = "tap"
    LONG_PRESS = "long_press"
    DOUBLE_TAP = "double_tap"
    SWIPE = "swipe"
    TYPE_TEXT = "type_text"
    PRESS_BUTTON = "press_button"
    OPEN_URL = "open_url"
    LIST_APPS = "list_apps"
    LAUNCH_APP = "launch_app"
    STOP_APP = "stop_app"
    INSTALL_APK = "install_apk"


# Per-action deadline the gateway passes to the host (ActionCommand.timeout_ms). Others use
# Timing.action_timeout_s.
ACTION_TIMEOUT_MS: dict[ActionType, int] = {
    ActionType.INSTALL_APK: 300_000,
    ActionType.LIST_ELEMENTS: 15_000,
}


class ActionError(str, Enum):
    INVALID_ARGS = "invalid_args"
    REF_NOT_FOUND = "ref_not_found"
    APP_NOT_FOUND = "app_not_found"
    NOT_IN_SESSION = "not_in_session"
    BLOCKED = "blocked"
    INSTALL_FAILED = "install_failed"
    TIMEOUT = "timeout"
    DEVICE_ERROR = "device_error"


class Button(str, Enum):
    HOME = "HOME"
    BACK = "BACK"
    ENTER = "ENTER"
    RECENTS = "RECENTS"
    VOLUME_UP = "VOLUME_UP"
    VOLUME_DOWN = "VOLUME_DOWN"


class SwipeDirection(str, Enum):
    UP = "up"
    DOWN = "down"
    LEFT = "left"
    RIGHT = "right"


_PACKAGE = r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$"


class ScreenshotAction(WireModel):
    action: Literal[ActionType.SCREENSHOT] = ActionType.SCREENSHOT
    max_size: int = Field(default=1024, ge=64, le=4096)
    quality: int = Field(default=75, ge=10, le=95)


class ListElementsAction(WireModel):
    action: Literal[ActionType.LIST_ELEMENTS] = ActionType.LIST_ELEMENTS


class TapAction(WireModel):
    action: Literal[ActionType.TAP] = ActionType.TAP
    x: int | None = Field(default=None, ge=0, le=10_000)
    y: int | None = Field(default=None, ge=0, le=10_000)
    ref: str | None = Field(default=None, pattern=r"^@e[0-9]{1,5}$")

    @model_validator(mode="after")
    def _point_or_ref(self) -> TapAction:
        if self.ref is None and (self.x is None or self.y is None):
            raise ValueError("tap needs x and y, or ref")
        if self.ref is not None and (self.x is not None or self.y is not None):
            raise ValueError("tap takes either x and y, or ref, not both")
        return self


class LongPressAction(WireModel):
    action: Literal[ActionType.LONG_PRESS] = ActionType.LONG_PRESS
    x: int = Field(ge=0, le=10_000)
    y: int = Field(ge=0, le=10_000)
    duration_ms: int = Field(default=800, ge=100, le=10_000)


class DoubleTapAction(WireModel):
    action: Literal[ActionType.DOUBLE_TAP] = ActionType.DOUBLE_TAP
    x: int = Field(ge=0, le=10_000)
    y: int = Field(ge=0, le=10_000)


class SwipeAction(WireModel):
    action: Literal[ActionType.SWIPE] = ActionType.SWIPE
    direction: SwipeDirection | None = None
    x1: int | None = Field(default=None, ge=0, le=10_000)
    y1: int | None = Field(default=None, ge=0, le=10_000)
    x2: int | None = Field(default=None, ge=0, le=10_000)
    y2: int | None = Field(default=None, ge=0, le=10_000)
    duration_ms: int = Field(default=300, ge=50, le=5_000)

    @model_validator(mode="after")
    def _direction_or_points(self) -> SwipeAction:
        points = (self.x1, self.y1, self.x2, self.y2)
        have_points = all(p is not None for p in points)
        if self.direction is None and not have_points:
            raise ValueError("swipe needs a direction, or x1, y1, x2 and y2")
        if self.direction is not None and any(p is not None for p in points):
            raise ValueError("swipe takes a direction or points, not both")
        return self


class TypeTextAction(WireModel):
    action: Literal[ActionType.TYPE_TEXT] = ActionType.TYPE_TEXT
    text: str = Field(min_length=1, max_length=2_000)
    submit: bool = False


class PressButtonAction(WireModel):
    action: Literal[ActionType.PRESS_BUTTON] = ActionType.PRESS_BUTTON
    button: Button


class OpenUrlAction(WireModel):
    action: Literal[ActionType.OPEN_URL] = ActionType.OPEN_URL
    url: str = Field(min_length=8, max_length=2_048, pattern=r"^https?://")


class ListAppsAction(WireModel):
    action: Literal[ActionType.LIST_APPS] = ActionType.LIST_APPS


class LaunchAppAction(WireModel):
    action: Literal[ActionType.LAUNCH_APP] = ActionType.LAUNCH_APP
    package: str = Field(max_length=255, pattern=_PACKAGE)


class StopAppAction(WireModel):
    action: Literal[ActionType.STOP_APP] = ActionType.STOP_APP
    package: str = Field(max_length=255, pattern=_PACKAGE)


class InstallApkAction(WireModel):
    action: Literal[ActionType.INSTALL_APK] = ActionType.INSTALL_APK
    url: str = Field(min_length=8, max_length=2_048, pattern=r"^https://")


Action = Annotated[
    ScreenshotAction
    | ListElementsAction
    | TapAction
    | LongPressAction
    | DoubleTapAction
    | SwipeAction
    | TypeTextAction
    | PressButtonAction
    | OpenUrlAction
    | ListAppsAction
    | LaunchAppAction
    | StopAppAction
    | InstallApkAction,
    Field(discriminator="action"),
]
"""Any device action. Parse with ``pydantic.TypeAdapter(Action).validate_python(obj)``."""


class UiElement(WireModel):
    ref: str = Field(pattern=r"^@e[0-9]{1,5}$")
    text: str = ""
    content_desc: str = ""
    class_name: str = ""
    resource_id: str = ""
    bounds: tuple[int, int, int, int] = Field(description="left, top, right, bottom in screen pixels")
    clickable: bool = False
    focused: bool = False


class AppInfo(WireModel):
    package: str
    label: str = ""
    system: bool = False


class ScreenshotMeta(WireModel):
    """``width``/``height`` of the returned JPEG and the phone's real screen size. Coordinates for tap and
    swipe are always in screen pixels: ``x_screen = round(x_image * screen_width / width)``."""

    width: int = Field(gt=0)
    height: int = Field(gt=0)
    screen_width: int = Field(gt=0)
    screen_height: int = Field(gt=0)


class ActionResult(WireModel):
    ok: bool
    action: ActionType
    latency_ms: int = Field(ge=0)
    error_code: ActionError | None = None
    error: str | None = Field(default=None, max_length=500)
    screenshot: ScreenshotMeta | None = None
    image_jpeg_b64: B64 | None = None
    elements: tuple[UiElement, ...] | None = None
    apps: tuple[AppInfo, ...] | None = None
    tapped: tuple[int, int] | None = Field(default=None, description="resolved screen point for ref taps")
    text: str | None = Field(default=None, max_length=2_000, description="free-form result text (e.g. install job)")
