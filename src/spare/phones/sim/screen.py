"""SimScreen: the rendered, Android-like UI of a simulated phone.

The screen is a small state machine (launcher, apps, recents, an on-screen keyboard) drawn with Pillow at the
phone's real resolution. Every renter action of :mod:`spare.protocol.leases` is supported and returns a typed
:class:`~spare.protocol.leases.ActionResult`, exactly like :class:`~spare.phones.adb.AdbPhone` does on hardware:

* a launcher with Settings, Browser, Notes and Files (plus fake-installed apps), a search pill and a clock;
* a Browser. ``http(s)://<host>/c/<token>`` is a validator's hidden-job check page: the browser fetches it over HTTP
  (:func:`fetch_page`, a short timeout, or the ``fetch`` given to the screen) when the action that opened it is done,
  and shows the text of each block of the HTML it got as one element (a load error page when the fetch failed, as
  on a phone without network). Every other URL renders a generic page offline, so renters cannot make a simulated
  phone fetch anything else;
* Notes with a multi-line text field, and an on-screen keyboard whose keys can be tapped by coordinates;
* HOME, BACK, RECENTS and ENTER semantics as on Android, vertical swipes scroll, a three-button navigation bar;
* ``list_elements`` with refs ``@e1``, ``@e2``, ... assigned in hierarchy order, so the same screen always yields
  the same refs; a ref tap resolves against the last ``list_elements`` result (like on a real phone).

Thread-safe: the SimPhone runs actions and frame captures on worker threads.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any

import httpx
from PIL import Image

from ...config import SimPhoneSpec
from ...protocol.agent import AGENT_PACKAGE
from ...protocol.common import b64e
from ...protocol.jobs import CHECK_PATH_RE
from ...protocol.leases import (
    Action,
    ActionError,
    ActionResult,
    ActionType,
    AppInfo,
    Button,
    DoubleTapAction,
    InstallApkAction,
    LaunchAppAction,
    ListAppsAction,
    ListElementsAction,
    LongPressAction,
    OpenUrlAction,
    PressButtonAction,
    ScreenshotAction,
    StopAppAction,
    SwipeAction,
    SwipeDirection,
    TapAction,
    TypeTextAction,
    UiElement,
)
from ..imaging import encode_jpeg
from .ui import (
    BODY,
    BODY_2,
    CENTERED,
    CLOCK,
    HEADLINE,
    SMALL,
    TITLE,
    Align,
    Color,
    Kind,
    Layout,
    Metrics,
    Section,
    Tap,
    TapKind,
    TextStyle,
    Weight,
    Widget,
    center,
    compose,
    render,
)

log = logging.getLogger(__name__)

SETTINGS_PACKAGE = "com.android.settings"
BROWSER_PACKAGE = "com.android.browser"
NOTES_PACKAGE = "com.android.notes"
FILES_PACKAGE = "com.android.documentsui"
SYSTEM_APPS: tuple[AppInfo, ...] = (
    AppInfo(package=SETTINGS_PACKAGE, label="Settings", system=True),
    AppInfo(package=BROWSER_PACKAGE, label="Browser", system=True),
    AppInfo(package=NOTES_PACKAGE, label="Notes", system=True),
    AppInfo(package=FILES_PACKAGE, label="Files", system=True),
)
INSTALLED_PREFIX = "app.sim."
MAX_INSTALLED_APPS = 32
MAX_NOTES_CHARS = 10_000
MAX_ADDRESS_CHARS = 2_048
MAX_HISTORY = 50
VOLUME_MAX = 15
SEARCH_URL = "https://search.spare.test/?q="
MAX_ERROR_CHARS = 500
PAGE_TIMEOUT_S = 3.0
MAX_PAGE_BYTES = 64 * 1024
MAX_PAGE_BLOCKS = 50
MAX_BLOCK_CHARS = 500

FIELD_ADDRESS = "address"
FIELD_NOTES = "notes"

_GLYPHS = {SETTINGS_PACKAGE: "settings", BROWSER_PACKAGE: "browser", NOTES_PACKAGE: "notes", FILES_PACKAGE: "files"}
_SCHEME = re.compile(r"^https?://", re.IGNORECASE)
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_SCROLL_TO_END = 2**31  # clamped to the content height on layout
_READ_ONLY = (ActionType.SCREENSHOT, ActionType.LIST_ELEMENTS, ActionType.LIST_APPS)

# Keyboard rows: (label, tap argument, width in key units, special).
_KEY_ROWS: tuple[tuple[tuple[str, str, float, bool], ...], ...] = (
    tuple((c, c, 1.0, False) for c in "qwertyuiop"),
    ((("", "", 0.5, False),) + tuple((c, c, 1.0, False) for c in "asdfghjkl")),
    ((("", "", 1.5, False),) + tuple((c, c, 1.0, False) for c in "zxcvbnm") + (("⌫", "\b", 1.5, True),)),
    ((",", ",", 1.5, True), ("space", " ", 5.0, False), (".", ".", 1.5, True), ("↵", "\n", 2.0, True)),
)
_KEY_ROW_DP = 52
_KEY_SPECIAL_FILL = (220, 220, 214)


PageFetch = Callable[[str], str]  # url -> the page's HTML; raises when the page cannot be loaded


class PageLoadError(Exception):
    """The browser could not load a page."""


def fetch_page(url: str) -> str:
    """GET ``url`` as the simulated browser does: no redirects, a :data:`PAGE_TIMEOUT_S` timeout, at most
    :data:`MAX_PAGE_BYTES`; the body as text.

    Raises:
        PageLoadError: no answer, an HTTP status other than 200, or a body that is too large.
    """
    try:
        with httpx.Client(timeout=PAGE_TIMEOUT_S, follow_redirects=False, trust_env=False) as client, \
                client.stream("GET", url) as response:
            if response.status_code != 200:
                raise PageLoadError(f"HTTP {response.status_code}")
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_PAGE_BYTES:
                    raise PageLoadError("the page is too large")
            return body.decode(response.encoding or "utf-8", errors="replace")
    except httpx.HTTPError as exc:
        raise PageLoadError(type(exc).__name__) from exc


class _WebText(HTMLParser):
    """The title and the text blocks of an HTML page (each block-level element's text; scripts and styles left
    out)."""

    _BLOCKS = frozenset({"address", "article", "aside", "blockquote", "body", "br", "dd", "div", "dl", "dt", "footer",
                         "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p",
                         "pre", "section", "table", "td", "th", "tr", "ul"})
    _HEADINGS = frozenset({"h1", "h2"})
    _HIDDEN = frozenset({"noscript", "script", "style", "template"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.blocks: list[tuple[str, bool]] = []  # (text, is a heading)
        self._text: list[str] = []
        self._heading = False
        self._hidden = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._HIDDEN:
            self._hidden += 1
        elif tag == "title":
            self._in_title = True
        elif tag in self._BLOCKS:
            self._flush()
            self._heading = tag in self._HEADINGS

    def handle_endtag(self, tag: str) -> None:
        if tag in self._HIDDEN:
            self._hidden = max(0, self._hidden - 1)
        elif tag == "title":
            self._in_title = False
        elif tag in self._BLOCKS:
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        elif not self._hidden:
            self._text.append(data)

    def close(self) -> None:
        super().close()
        self._flush()

    def _flush(self) -> None:
        text = " ".join("".join(self._text).split())
        if text and len(self.blocks) < MAX_PAGE_BLOCKS:
            self.blocks.append((text[:MAX_BLOCK_CHARS], self._heading))
        self._text, self._heading = [], False


def normalize_address(text: str) -> str | None:
    """Turn address-bar input into a URL: URLs stay, ``host.tld/...`` gets ``https://``, anything else is a
    search on the simulated search page. None for blank input."""
    value = text.strip()
    if not value:
        return None
    if _SCHEME.match(value):
        return value[:MAX_ADDRESS_CHARS]
    if " " not in value and "." in value:
        return ("https://" + value)[:MAX_ADDRESS_CHARS]
    return (SEARCH_URL + urllib.parse.quote_plus(value))[:MAX_ADDRESS_CHARS]


def apk_package(url: str) -> tuple[str, str]:
    """Package name and label a fake install gives the APK at ``url`` (from its file name)."""
    path = urllib.parse.urlsplit(url).path
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0] if path else ""
    words = [w for w in _NON_ALNUM.split(stem.lower()) if w]
    slug = "".join(words)[:40] or "app"
    label = " ".join(w.capitalize() for w in words)[:30] or "App"
    return INSTALLED_PREFIX + slug, label


class _Failed(Exception):
    def __init__(self, code: ActionError, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class _Browser:
    url: str | None = None
    history: list[str] = field(default_factory=list)
    draft: str = ""
    page: _Page | None = None  # a fetched page of ``url`` (None: not fetched, or still loading)


@dataclass
class _UserState:
    """Everything one (throwaway) user sees. A new session starts from a fresh instance."""

    idle: bool = False
    installed: dict[str, str] = field(default_factory=dict)  # package -> label
    foreground: str | None = None
    recents_open: bool = False
    recents: list[str] = field(default_factory=list)
    focus: str | None = None
    browser: _Browser = field(default_factory=_Browser)
    notes: str = ""
    taps: dict[str, int] = field(default_factory=dict)
    scroll: dict[str, int] = field(default_factory=dict)
    volume: int = 7


@dataclass(frozen=True)
class _Page:
    title: str
    blocks: tuple[tuple[str, TextStyle, str], ...]  # (text, style, resource id)


def _web_page(url: str, body: str) -> _Page:
    """A fetched page: its title, the host, then one element per text block."""
    parser = _WebText()
    parser.feed(body)
    parser.close()
    host = urllib.parse.urlsplit(url).hostname or url
    title = " ".join(parser.title.split())[:MAX_BLOCK_CHARS] or host
    blocks = tuple((text, TITLE if heading else BODY, "") for text, heading in parser.blocks)
    return _Page(title, ((host, SMALL, ""), *blocks))


def _error_page(url: str, reason: str) -> _Page:
    host = urllib.parse.urlsplit(url).hostname or url
    return _Page("Page not available", ((host, SMALL, ""), ("The page could not be loaded.", BODY, ""),
                                        (reason[:MAX_ERROR_CHARS], BODY_2, "")))


class SimScreen:
    """A rendered phone screen at the spec's resolution. Starts idle (user 0); :meth:`reset` opens the
    launcher of a fresh user."""

    def __init__(self, spec: SimPhoneSpec, *, wall_ms: Callable[[], int] | None = None, battery_pct: int = 100,
                 fetch: PageFetch | None = None) -> None:
        self._spec = spec
        self._fetch = fetch or fetch_page
        self._size = (spec.screen.width, spec.screen.height)
        self._m = Metrics(spec.screen.density_dpi)
        self._wall_ms = wall_ms or (lambda: time.time_ns() // 1_000_000)
        self._battery = max(0, min(100, battery_pct))
        self._lock = threading.RLock()
        self._state = _UserState(idle=True)
        self._version = 0
        self._refs: dict[str, tuple[int, int]] = {}
        self._cache: tuple[tuple[int, str], Layout, Image.Image | None] | None = None
        self._pending: tuple[_Browser, str] | None = None  # a page to fetch once the current action is done

    # ------------------------------------------------------------------ public

    @property
    def size(self) -> tuple[int, int]:
        """Screen size in pixels ``(width, height)``."""
        return self._size

    @property
    def foreground_package(self) -> str | None:
        """Package in the foreground, or None on the launcher, the recents screen and the idle screen."""
        with self._lock:
            state = self._state
            return None if state.idle or state.recents_open else state.foreground

    def reset(self, *, idle: bool = False) -> None:
        """Throw the current user's state away: a fresh launcher, or the idle (user 0) screen."""
        with self._lock:
            self._state = _UserState(idle=idle)
            self._refs = {}
            self._touch()

    def perform(self, action: Action) -> ActionResult:
        """Run one renter action. Never raises: failures are ``ActionResult(ok=False, error_code=...)``. An action
        that opens a check page returns once the page is loaded (or failed to load)."""
        started = time.monotonic()
        try:
            fields = self._run(action)
            self._load_pending()
        except _Failed as exc:
            return ActionResult(ok=False, action=action.action, latency_ms=_elapsed_ms(started), error_code=exc.code,
                                error=exc.message[:MAX_ERROR_CHARS])
        except Exception:  # an action must never take the phone down; report it as a device error
            log.exception("simulated screen failed on %s", action.action.value)
            return ActionResult(ok=False, action=action.action, latency_ms=_elapsed_ms(started),
                                error_code=ActionError.DEVICE_ERROR, error="simulated screen error")
        return ActionResult(ok=True, action=action.action, latency_ms=_elapsed_ms(started), **fields)

    def image(self) -> Image.Image:
        """The current screen as an RGB image at full resolution (a copy)."""
        return self._image().copy()

    def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        """The current screen as JPEG, longest side at most ``max_size``."""
        return encode_jpeg(self._image(), max_size=max_size, quality=quality).data

    def elements(self) -> tuple[UiElement, ...]:
        """The current UI tree (does not change what ref taps resolve against)."""
        with self._lock:
            return self._layout().elements()

    # ------------------------------------------------------------------ dispatch

    def _run(self, action: Action) -> dict[str, Any]:
        if isinstance(action, ScreenshotAction):
            jpeg = encode_jpeg(self._image(), max_size=action.max_size, quality=action.quality)
            return {"screenshot": jpeg.meta(), "image_jpeg_b64": b64e(jpeg.data)}
        with self._lock:
            fields = self._dispatch(action)
            if action.action not in _READ_ONLY:
                self._touch()
            return fields

    def _dispatch(self, action: Action) -> dict[str, Any]:
        match action:
            case ListElementsAction():
                return self._list_elements()
            case TapAction():
                return self._tap(action)
            case LongPressAction():
                self._long_press(action.x, action.y)
            case DoubleTapAction():
                self._tap_point(action.x, action.y)
                self._tap_point(action.x, action.y)
            case SwipeAction():
                self._swipe(action)
            case TypeTextAction():
                self._type(action.text)
                if action.submit:
                    self._press(Button.ENTER)
            case PressButtonAction():
                self._press(action.button)
            case OpenUrlAction():
                self._open_url(action.url)
            case ListAppsAction():
                return {"apps": self._apps()}
            case LaunchAppAction():
                self._launch(self._known_package(action.package))
            case StopAppAction():
                self._stop(self._known_package(action.package))
            case InstallApkAction():
                return self._install(action.url)
        return {}

    def _touch(self) -> None:
        self._version += 1

    def _load_pending(self) -> None:
        """Fetch the page the last action opened, without holding the lock (frames show it loading meanwhile), and
        show it if the browser is still on it."""
        with self._lock:
            pending, self._pending = self._pending, None
        if pending is None:
            return
        browser, url = pending
        try:
            page = _web_page(url, self._fetch(url))
        except Exception as exc:  # any failure is a load error, as in a browser
            page = _error_page(url, str(exc) or type(exc).__name__)
        with self._lock:
            if self._state.browser is browser and browser.url == url:
                browser.page = page
                self._touch()

    # ------------------------------------------------------------------ actions

    def _list_elements(self) -> dict[str, Any]:
        layout = self._layout()
        elements = layout.elements()
        self._refs = {element.ref: center(element.bounds) for element in elements}
        return {"elements": elements}

    def _tap(self, action: TapAction) -> dict[str, Any]:
        if action.ref is not None:
            point = self._refs.get(action.ref)
            if point is None:
                raise _Failed(ActionError.REF_NOT_FOUND, f"{action.ref} is not in the last list_elements result")
            self._tap_point(*point)
            return {"tapped": point}
        if action.x is None or action.y is None:
            raise _Failed(ActionError.INVALID_ARGS, "tap needs x and y, or ref")
        self._tap_point(action.x, action.y)
        return {}

    def _tap_point(self, x: int, y: int) -> None:
        placed = self._layout().hit(x, y)
        if placed is not None and placed.widget.tap is not None:
            self._apply(placed.widget.tap)

    def _long_press(self, x: int, y: int) -> None:
        placed = self._layout().hit(x, y)
        if placed is not None and placed.widget.tap is not None and placed.widget.tap.kind is TapKind.FOCUS:
            self._apply(placed.widget.tap)

    def _swipe(self, action: SwipeAction) -> None:
        if action.direction is not None:
            x1, y1, x2, y2 = swipe_points(action.direction, *self._size)
        elif None not in (action.x1, action.y1, action.x2, action.y2):
            x1, y1, x2, y2 = (int(v or 0) for v in (action.x1, action.y1, action.x2, action.y2))
        else:
            raise _Failed(ActionError.INVALID_ARGS, "swipe needs a direction, or x1, y1, x2 and y2")
        dx, dy = x2 - x1, y2 - y1
        layout = self._layout()
        if layout.scroll_key is None or abs(dy) <= abs(dx):
            return
        current = min(self._state.scroll.get(layout.scroll_key, 0), layout.max_scroll)
        self._state.scroll[layout.scroll_key] = max(0, min(layout.max_scroll, current - dy))

    def _type(self, text: str) -> None:
        state = self._state
        if state.idle or state.recents_open or state.focus is None:
            return  # like `input text` with nothing focused: the keystrokes go nowhere
        for char in text:
            self._key(char)

    def _key(self, char: str) -> None:
        state = self._state
        if char == "\n":
            self._press(Button.ENTER)
        elif state.focus == FIELD_ADDRESS:
            draft = state.browser.draft
            state.browser.draft = draft[:-1] if char == "\b" else (draft + char)[:MAX_ADDRESS_CHARS]
        elif state.focus == FIELD_NOTES:
            notes = state.notes
            state.notes = notes[:-1] if char == "\b" else (notes + char)[:MAX_NOTES_CHARS]
            state.scroll[NOTES_PACKAGE] = _SCROLL_TO_END  # keep the caret in view

    def _press(self, button: Button) -> None:
        state = self._state
        if state.idle:
            return
        if button is Button.HOME:
            state.foreground, state.recents_open, state.focus = None, False, None
        elif button is Button.BACK:
            self._back()
        elif button is Button.RECENTS:
            state.recents_open, state.focus = not state.recents_open, None
        elif button is Button.ENTER:
            self._enter()
        elif button is Button.VOLUME_UP:
            state.volume = min(VOLUME_MAX, state.volume + 1)
        elif button is Button.VOLUME_DOWN:
            state.volume = max(0, state.volume - 1)

    def _back(self) -> None:
        state = self._state
        if state.recents_open:
            state.recents_open = False
        elif state.focus is not None:
            state.focus = None
        elif state.foreground == BROWSER_PACKAGE and state.browser.history:
            self._show(state.browser.history.pop())
        else:
            state.foreground = None

    def _enter(self) -> None:
        state = self._state
        if state.recents_open:
            return
        if state.focus == FIELD_ADDRESS:
            url = normalize_address(state.browser.draft)
            if url is not None:
                self._navigate(url)
                state.focus = None
        elif state.focus == FIELD_NOTES:
            self._key_notes_newline()

    def _key_notes_newline(self) -> None:
        self._state.notes = (self._state.notes + "\n")[:MAX_NOTES_CHARS]

    def _apply(self, tap: Tap) -> None:
        state = self._state
        match tap.kind:
            case TapKind.LAUNCH | TapKind.OPEN_RECENT:
                self._launch(tap.arg)
            case TapKind.NAV:
                self._press({"back": Button.BACK, "home": Button.HOME, "recents": Button.RECENTS}[tap.arg])
            case TapKind.FOCUS:
                if tap.arg == FIELD_ADDRESS and state.focus != FIELD_ADDRESS:
                    state.browser.draft = ""
                state.focus = tap.arg
            case TapKind.SEARCH:
                self._launch(BROWSER_PACKAGE)
                state.browser.draft, state.focus = "", FIELD_ADDRESS
            case TapKind.KEY:
                self._key(tap.arg)
            case TapKind.CLEAR_RECENTS:
                state.recents, state.recents_open, state.foreground = [], False, None
            case TapKind.COUNT:
                state.taps[tap.arg] = state.taps.get(tap.arg, 0) + 1
            case TapKind.CLEAR_NOTES:
                state.notes = ""
            case TapKind.GO:
                self._enter()

    def _open_url(self, url: str) -> None:
        if self._state.idle:
            raise _Failed(ActionError.NOT_IN_SESSION, "no user session is in the foreground")
        self._launch(BROWSER_PACKAGE)
        self._navigate(url[:MAX_ADDRESS_CHARS])

    def _navigate(self, url: str) -> None:
        browser = self._state.browser
        if browser.url is not None and browser.url != url:
            browser.history = (browser.history + [browser.url])[-MAX_HISTORY:]
        self._show(url)

    def _show(self, url: str) -> None:
        """Put ``url`` in the browser; a check page is fetched once the action is done (:meth:`_load_pending`)."""
        browser = self._state.browser
        browser.url, browser.page = url, None
        self._state.scroll[BROWSER_PACKAGE] = 0
        if CHECK_PATH_RE.match(urllib.parse.urlsplit(url).path):
            self._pending = (browser, url)

    def _apps(self) -> tuple[AppInfo, ...]:
        installed = [AppInfo(package=p, label=label, system=False) for p, label in self._state.installed.items()]
        return tuple(sorted([*SYSTEM_APPS, *installed], key=lambda app: app.package))

    def _labels(self) -> dict[str, str]:
        labels = {app.package: app.label for app in SYSTEM_APPS}
        labels.update(self._state.installed)
        return labels

    def _known_package(self, package: str) -> str:
        if package == AGENT_PACKAGE:
            raise _Failed(ActionError.BLOCKED, "the Spare agent cannot be controlled by renters")
        if self._state.idle:
            raise _Failed(ActionError.NOT_IN_SESSION, "no user session is in the foreground")
        if package not in self._labels():
            raise _Failed(ActionError.APP_NOT_FOUND, f"{package} is not installed")
        return package

    def _launch(self, package: str) -> None:
        state = self._state
        state.foreground, state.recents_open, state.focus = package, False, None
        state.recents = [package] + [p for p in state.recents if p != package]

    def _stop(self, package: str) -> None:
        state = self._state
        if state.foreground == package:
            state.foreground, state.focus = None, None
        state.recents = [p for p in state.recents if p != package]
        state.taps.pop(package, None)
        state.scroll.pop(package, None)
        if package == BROWSER_PACKAGE:
            state.browser = _Browser()

    def _install(self, url: str) -> dict[str, Any]:
        if self._state.idle:
            raise _Failed(ActionError.NOT_IN_SESSION, "no user session is in the foreground")
        package, label = apk_package(url)
        installed = self._state.installed
        if package not in installed and len(installed) >= MAX_INSTALLED_APPS:
            raise _Failed(ActionError.INSTALL_FAILED, "INSTALL_FAILED_INSUFFICIENT_STORAGE")
        installed[package] = label
        return {"text": f"installed {package}"}

    # ------------------------------------------------------------------ layout + render

    def _clock_key(self) -> str:
        moment = datetime.fromtimestamp(self._wall_ms() / 1000, tz=UTC)
        return f"{moment:%H:%M}|{moment:%A}, {moment.day} {moment:%B}"

    def _layout(self) -> Layout:
        key = (self._version, self._clock_key())
        if self._cache is not None and self._cache[0] == key:
            return self._cache[1]
        layout = _Builder(self._spec, self._m, self._size, self._state, key[1], self._battery, self._labels()).build()
        self._cache = (key, layout, None)
        return layout

    def _image(self) -> Image.Image:
        with self._lock:
            layout = self._layout()
            assert self._cache is not None
            key, _, image = self._cache
            if image is None:
                image = render(layout, self._size, self._m)
                self._cache = (key, layout, image)
            return image


def swipe_points(direction: SwipeDirection, width: int, height: int) -> tuple[int, int, int, int]:
    """Finger path of a direction swipe (``up`` moves the finger up, as in mobile-mcp and the adb phone)."""
    cx, cy = width // 2, height // 2
    top, bottom = height * 3 // 10, height * 7 // 10
    left, right = width * 2 // 10, width * 8 // 10
    return {
        SwipeDirection.UP: (cx, bottom, cx, top),
        SwipeDirection.DOWN: (cx, top, cx, bottom),
        SwipeDirection.LEFT: (right, cy, left, cy),
        SwipeDirection.RIGHT: (left, cy, right, cy),
    }[direction]


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


# ---------------------------------------------------------------------------------------------- builder


class _Builder:
    """Lays out one screen state. All geometry in pixels, designed in dp through :class:`Metrics`."""

    def __init__(self, spec: SimPhoneSpec, m: Metrics, size: tuple[int, int], state: _UserState, clock_key: str,
                 battery: int, labels: dict[str, str]) -> None:
        self.spec, self.m, self.state, self.labels = spec, m, state, labels
        self.w, self.h = size
        self.clock_text, self.date_text = clock_key.split("|", 1)
        self.battery = battery
        self.status_h = m.px(28)
        self.nav_h = m.px(48)
        self.appbar_h = m.px(64)
        self.keyboard_h = m.px(4 * _KEY_ROW_DP + 16)
        self.pad = m.px(24)

    # -------------------------------------------------------------- frame

    def build(self) -> Layout:
        state = self.state
        keyboard = (not state.idle and not state.recents_open and state.focus is not None
                    and state.foreground is not None)
        bottom = self.h - self.nav_h - (self.keyboard_h if keyboard else 0)
        has_appbar = not state.idle and not state.recents_open and state.foreground is not None
        top = self.status_h + (self.appbar_h if has_appbar else 0)
        content = Section(clip=(0, top, self.w, bottom))
        chrome = Section(clip=(0, 0, self.w, self.h))
        overlay = Section(clip=(0, 0, self.w, self.h))
        system = Section(clip=(0, 0, self.w, self.h))
        scroll_key, content_height = self._screen(content, chrome)
        if keyboard:
            self._keyboard(overlay, bottom)
        self._system_bars(system)
        if scroll_key is not None:
            viewport = bottom - top
            max_scroll = max(0, content_height - viewport)
            content.offset = min(max(0, state.scroll.get(scroll_key, 0)), max_scroll)
        return compose(content=content, chrome=chrome, overlay=overlay, system=system, scroll_key=scroll_key,
                       content_height=content_height)

    def _screen(self, content: Section, chrome: Section) -> tuple[str | None, int]:
        """Lay out the current screen; returns its scroll key and content height (from the content top)."""
        state = self.state
        if state.idle:
            self._idle(content)
            return None, 0
        if state.recents_open:
            return "recents", self._recents(content)
        if state.foreground is None:
            self._launcher(content)
            return None, 0
        package = state.foreground
        if package == BROWSER_PACKAGE:
            self._browser_bar(chrome)
            return package, self._browser_page(content)
        self._app_bar(chrome, self.labels.get(package, package), package)
        if package == NOTES_PACKAGE:
            return package, self._notes(content, chrome)
        if package == SETTINGS_PACKAGE:
            return package, self._settings(content)
        if package == FILES_PACKAGE:
            return package, self._files(content)
        return package, self._installed_app(content, package)

    def _system_bars(self, system: Section) -> None:
        m, w = self.m, self.w
        system.add(Widget(Kind.PANEL, (0, 0, w, self.status_h), export=False, fill=Color.BG))
        style = TextStyle(13, Weight.MEDIUM)
        clock_top = (self.status_h - m.line_px(style)) // 2 + m.px(1)
        system.add(Widget(Kind.TEXT, (m.px(20), clock_top, w // 2, self.status_h), text=self.clock_text,
                          export=False, style=style))
        system.add(Widget(Kind.STATUS, (w // 2, 0, w - m.px(20), self.status_h), text=str(self.battery),
                          export=False))
        nav_top = self.h - self.nav_h
        system.add(Widget(Kind.PANEL, (0, nav_top, w, self.h), export=False, fill=Color.BG))
        for glyph, desc, rid, frac in (("back", "Back", "back", 1), ("home", "Home", "home", 2),
                                       ("recents", "Overview", "recent_apps", 3)):
            cx = w * frac // 4
            system.add(Widget(Kind.NAV, (cx - m.px(36), nav_top, cx + m.px(36), self.h), desc=desc, glyph=glyph,
                              class_name="android.widget.ImageView", resource_id=f"com.android.systemui:id/{rid}",
                              tap=Tap(TapKind.NAV, glyph)))

    def _keyboard(self, overlay: Section, top: int) -> None:
        m = self.m
        overlay.add(Widget(Kind.PANEL, (0, top, self.w, self.h - self.nav_h), export=False, fill=Color.SURFACE_ALT))
        unit = (self.w - 2 * m.px(4)) / 10
        row_h = m.px(_KEY_ROW_DP)
        for row_index, row in enumerate(_KEY_ROWS):
            y = top + m.px(8) + row_index * row_h
            x = float(m.px(4))
            for label, arg, width, special in row:
                left, right = round(x), round(x + width * unit)
                x += width * unit
                if not arg:
                    continue
                overlay.add(Widget(Kind.KEY, (left, y, right, y + row_h), text=label, export=False,
                                   tap=Tap(TapKind.KEY, arg), fill=_KEY_SPECIAL_FILL if special else Color.SURFACE))

    def _app_bar(self, chrome: Section, title: str, package: str) -> None:
        m = self.m
        chrome.add(Widget(Kind.PANEL, (0, self.status_h, self.w, self.status_h + self.appbar_h), export=False,
                          fill=Color.BG))
        top = self.status_h + (self.appbar_h - m.line_px(TITLE)) // 2
        chrome.add(self._text((m.px(20), top), title, TITLE, f"{package}:id/title", width=self.w - m.px(140)))

    def _text(self, origin: tuple[int, int], text: str, style: TextStyle, resource_id: str = "", *,
              width: int | None = None) -> Widget:
        """A wrapped TextView at ``origin`` (left, top); centred styles span the full width."""
        left, top = (0, origin[1]) if style.align is Align.CENTER else origin
        width = width if width is not None else (self.w - left - (0 if style.align is Align.CENTER else self.pad))
        lines = self.m.wrap(text, style, width - (2 * self.pad if style.align is Align.CENTER else 0))
        bottom = top + len(lines) * self.m.line_px(style)
        return Widget(Kind.TEXT, (left, top, left + width, bottom), text=text, class_name="android.widget.TextView",
                      resource_id=resource_id, lines=lines, style=style)

    # -------------------------------------------------------------- screens

    def _idle(self, content: Section) -> None:
        m = self.m
        mid = (self.status_h + self.h - self.nav_h) // 2
        content.add(self._text((0, mid - m.px(40)), "Spare", TextStyle(34, Weight.SEMIBOLD, align=Align.CENTER)))
        content.add(self._text((0, mid + m.px(12)), "Ready for the next session", CENTERED))

    def _launcher(self, content: Section) -> None:
        m, w = self.m, self.w
        launcher = "com.android.launcher3:id"
        clock = content.add(self._text((0, self.status_h + m.px(56)), self.clock_text, CLOCK, f"{launcher}/clock"))
        content.add(self._text((0, clock.box[3] + m.px(4)), self.date_text, CENTERED, f"{launcher}/date"))
        cols, cell_h = 4, m.px(104)
        side = m.px(16)
        cell_w = (w - 2 * side) // cols
        grid_top = self.status_h + m.px(240)
        for index, (package, label) in enumerate(self.labels.items()):
            row, col = divmod(index, cols)
            left, top = side + col * cell_w, grid_top + row * cell_h
            content.add(Widget(Kind.ICON, (left, top, left + cell_w, top + cell_h), text=label, desc=label,
                               class_name="android.widget.TextView", resource_id=f"{launcher}/icon",
                               tap=Tap(TapKind.LAUNCH, package), glyph=_GLYPHS.get(package, label)))
        bottom = self.h - self.nav_h - m.px(24)
        content.add(Widget(Kind.FIELD, (m.px(24), bottom - m.px(52), w - m.px(24), bottom), desc="Search",
                           class_name="android.widget.TextView", resource_id=f"{launcher}/search",
                           tap=Tap(TapKind.SEARCH), secondary="Search the web", lines=("",)))

    def _recents(self, content: Section) -> int:
        m, w = self.m, self.w
        y = self.status_h + m.px(24)
        title = content.add(self._text((m.px(20), y), "Recent apps", TITLE, "com.android.launcher3:id/title"))
        y = title.box[3] + m.px(16)
        if not self.state.recents:
            content.add(self._text((0, y + m.px(120)), "No recent items", CENTERED))
            return y + m.px(160) - self.status_h
        for package in self.state.recents:
            label = self.labels.get(package, package)
            content.add(Widget(Kind.CARD, (m.px(16), y, w - m.px(16), y + m.px(132)), text=label,
                               class_name="android.widget.FrameLayout", resource_id="com.android.launcher3:id/task",
                               tap=Tap(TapKind.OPEN_RECENT, package), glyph=_GLYPHS.get(package, label),
                               secondary="Tap to open"))
            y += m.px(132 + 12)
        chip_w = m.px(120)
        content.add(Widget(Kind.CHIP, ((w - chip_w) // 2, y + m.px(8), (w + chip_w) // 2, y + m.px(52)),
                           text="Clear all", class_name="android.widget.Button",
                           resource_id="com.android.launcher3:id/clear_all", tap=Tap(TapKind.CLEAR_RECENTS)))
        return y + m.px(72) - self.status_h

    def _browser_bar(self, chrome: Section) -> None:
        m, w = self.m, self.w
        state = self.state
        chrome.add(Widget(Kind.PANEL, (0, self.status_h, w, self.status_h + self.appbar_h), export=False,
                          fill=Color.BG))
        focused = state.focus == FIELD_ADDRESS
        right = w - m.px(12) - (m.px(72) if focused else 0)
        box = (m.px(12), self.status_h + m.px(8), right, self.status_h + self.appbar_h - m.px(8))
        url = state.browser.url
        shown = state.browser.draft if focused else _display_url(url)
        hint = _display_url(url) if focused and url else "Search or type web address"
        text_w = box[2] - box[0] - m.px(32)
        line = self._ellipsize(shown, BODY, text_w)
        chrome.add(Widget(Kind.FIELD, box, text=shown, class_name="android.widget.EditText",
                          resource_id=f"{BROWSER_PACKAGE}:id/url_bar", tap=Tap(TapKind.FOCUS, FIELD_ADDRESS),
                          focused=focused, lines=(line,), secondary=self._ellipsize(hint, BODY, text_w), style=BODY))
        if focused:
            chrome.add(Widget(Kind.BUTTON, (right + m.px(8), box[1] + m.px(4), w - m.px(12), box[3] - m.px(4)),
                              text="Go", class_name="android.widget.Button", resource_id=f"{BROWSER_PACKAGE}:id/go",
                              tap=Tap(TapKind.GO)))

    def _browser_page(self, content: Section) -> int:
        m = self.m
        page = self._page(self.state.browser.url)
        y = self.status_h + self.appbar_h + m.px(24)
        heading = content.add(self._text((self.pad, y), page.title, HEADLINE, f"{BROWSER_PACKAGE}:id/page_title"))
        y = heading.box[3] + m.px(16)
        for text, style, resource_id in page.blocks:
            block = content.add(self._text((self.pad, y), text, style, resource_id))
            y = block.box[3] + m.px(12)
        return y + m.px(24) - (self.status_h + self.appbar_h)

    def _page(self, url: str | None) -> _Page:
        if url is None:
            return _Page("New tab", (("Type a web address in the bar above.", BODY_2, ""),))
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or url
        if CHECK_PATH_RE.match(parts.path):
            return self.state.browser.page or _Page("Loading…", ((host, SMALL, ""), ("Loading the page", BODY_2, "")))
        if url.startswith(SEARCH_URL):
            query = urllib.parse.parse_qs(parts.query).get("q", [""])[0]
            return _Page("Search", ((f"Results for {query}", BODY, ""),
                                    ("The simulated phone renders pages offline, so there are no results.", BODY_2,
                                     "")))
        return _Page(host, (("Simulated page", BODY_2, ""),
                            ("This phone is simulated, so every page is rendered offline.", BODY, ""),
                            (url, SMALL, f"{BROWSER_PACKAGE}:id/page_url")))

    def _notes(self, content: Section, chrome: Section) -> int:
        m, w = self.m, self.w
        chip_w = m.px(84)
        chip_top = self.status_h + (self.appbar_h - m.px(40)) // 2
        chrome.add(Widget(Kind.CHIP, (w - m.px(16) - chip_w, chip_top, w - m.px(16), chip_top + m.px(40)),
                          text="Clear", class_name="android.widget.Button", resource_id=f"{NOTES_PACKAGE}:id/clear",
                          tap=Tap(TapKind.CLEAR_NOTES)))
        top = self.status_h + self.appbar_h + m.px(8)
        inner = w - 2 * m.px(16) - 2 * m.px(16)
        notes = self.state.notes
        lines = self.m.wrap(notes, BODY, inner) if notes else ("",)
        text_h = len(lines) * m.line_px(BODY) + 2 * m.px(16)
        keyboard = self.state.focus is not None
        viewport_bottom = self.h - self.nav_h - (self.keyboard_h if keyboard else 0) - m.px(16)
        bottom = max(viewport_bottom, top + text_h)
        content.add(Widget(Kind.FIELD, (m.px(16), top, w - m.px(16), bottom), text=notes,
                           class_name="android.widget.EditText", resource_id=f"{NOTES_PACKAGE}:id/body",
                           tap=Tap(TapKind.FOCUS, FIELD_NOTES), focused=self.state.focus == FIELD_NOTES, lines=lines,
                           secondary="Start typing", style=BODY))
        return bottom + m.px(16) - (self.status_h + self.appbar_h)

    def _rows(self, content: Section, rows: list[tuple[str, str]], package: str) -> int:
        m, w = self.m, self.w
        y = self.status_h + self.appbar_h + m.px(8)
        for title, secondary in rows:
            if not secondary:
                header = content.add(self._text((m.px(20), y + m.px(16)), title, SMALL, f"{package}:id/header"))
                y = header.box[3] + m.px(4)
                continue
            box = (0, y, w, y + m.px(72))
            content.add(Widget(Kind.ROW, box, text=title, secondary=secondary, export=False))
            mid = (box[1] + box[3]) // 2
            content.add(_label(m.px(20), mid - m.px(24), w - m.px(20), mid, title, "android:id/title"))
            content.add(_label(m.px(20), mid, w - m.px(20), mid + m.px(22), secondary, "android:id/summary"))
            y = box[3]
        return y + m.px(16) - (self.status_h + self.appbar_h)

    def _settings(self, content: Section) -> int:
        spec = self.spec
        patch = f"{spec.patch_level // 100}-{spec.patch_level % 100:02d}"
        screen = spec.screen
        return self._rows(content, [
            ("Wi-Fi", "Connected"),
            ("Battery", f"{self.battery}%"),
            ("Display", f"{screen.width} x {screen.height}, {screen.density_dpi} dpi"),
            ("Sound", f"Volume {self.state.volume} of {VOLUME_MAX}"),
            ("About phone", ""),
            ("Model", spec.model),
            ("Manufacturer", spec.manufacturer),
            ("Android version", spec.android_release),
            ("Android security update", patch),
        ], SETTINGS_PACKAGE)

    def _files(self, content: Section) -> int:
        count = len(self.state.installed)
        apps = "No apps" if count == 0 else f"{count} installed"
        return self._rows(content, [("Downloads", "No files"), ("Images", "No files"), ("Documents", "No files"),
                                    ("Apps", apps)], FILES_PACKAGE)

    def _installed_app(self, content: Section, package: str) -> int:
        m, w = self.m, self.w
        y = self.status_h + self.appbar_h + m.px(48)
        intro = content.add(self._text((0, y), "Simulated app", CENTERED, f"{package}:id/intro"))
        y = intro.box[3] + m.px(32)
        button_w = m.px(160)
        content.add(Widget(Kind.BUTTON, ((w - button_w) // 2, y, (w + button_w) // 2, y + m.px(48)), text="Tap",
                           class_name="android.widget.Button", resource_id=f"{package}:id/tap",
                           tap=Tap(TapKind.COUNT, package)))
        taps = self.state.taps.get(package, 0)
        counter = content.add(self._text((0, y + m.px(72)), f"Tapped {taps} {'time' if taps == 1 else 'times'}",
                                         CENTERED, f"{package}:id/count"))
        return counter.box[3] + m.px(24) - (self.status_h + self.appbar_h)

    def _ellipsize(self, text: str, style: TextStyle, width: int) -> str:
        if self.m.text_width(text, style) <= width:
            return text
        low, high = 0, len(text)
        while low < high:
            mid = (low + high + 1) // 2
            if self.m.text_width(text[:mid] + "…", style) <= width:
                low = mid
            else:
                high = mid - 1
        return text[:low] + "…"


def _label(left: int, top: int, right: int, bottom: int, text: str, resource_id: str) -> Widget:
    """An exported TextView whose pixels are drawn by its container (e.g. a list row)."""
    return Widget(Kind.LABEL, (left, top, right, bottom), text=text, class_name="android.widget.TextView",
                  resource_id=resource_id)


def _display_url(url: str | None) -> str:
    if url is None:
        return ""
    return _SCHEME.sub("", url)

