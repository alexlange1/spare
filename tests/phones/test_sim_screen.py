"""SimScreen: rendering, UI tree, taps by coordinates and by ref, typing, browser pages (check pages fetched over
HTTP) and button semantics."""

from __future__ import annotations

import base64
import contextlib
import http.server
import io
import re
import socket
import threading
from collections.abc import Iterator
from urllib.parse import urlsplit

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from PIL import Image
from pydantic import TypeAdapter

from spare.config import SimPhoneSpec
from spare.phones.sim import PageFetch, PageLoadError, SimScreen, fetch_page
from spare.phones.sim.screen import (
    BROWSER_PACKAGE,
    MAX_INSTALLED_APPS,
    NOTES_PACKAGE,
    SETTINGS_PACKAGE,
    SYSTEM_APPS,
    apk_package,
    normalize_address,
)
from spare.protocol import jobs
from spare.protocol.agent import AGENT_PACKAGE
from spare.protocol.devices import ScreenInfo
from spare.protocol.leases import Action, ActionError, ActionResult, UiElement
from spare.validator.check_page import page_html

ACTION = TypeAdapter(Action)
NOW_MS = 1_796_731_200_000  # 2026-12-08 12:00 UTC
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
SECRET = b"validator test secret"


def check_texts(token: str) -> tuple[str, ...]:
    return jobs.check_page_texts(token, model="Galaxy S24", android_release="15", width=1080, height=2340,
                                 code=jobs.check_code(SECRET, token))


def validator_page(url: str) -> str:
    """A validator serving the check page of any token, as the browser's page loader."""
    match = jobs.CHECK_PATH_RE.match(urlsplit(url).path)
    assert match is not None, url
    return page_html(check_texts(match.group(1)))


def make_screen(spec: SimPhoneSpec | None = None, *, idle: bool = False,
                fetch: PageFetch = validator_page) -> SimScreen:
    screen = SimScreen(spec or SimPhoneSpec(index=0), wall_ms=lambda: NOW_MS, battery_pct=87, fetch=fetch)
    if not idle:
        screen.reset()
    return screen


def do(screen: SimScreen, **action: object) -> ActionResult:
    return screen.perform(ACTION.validate_python(action))


def ok(screen: SimScreen, **action: object) -> ActionResult:
    result = do(screen, **action)
    assert result.ok, (result.error_code, result.error)
    return result


def elements(screen: SimScreen) -> tuple[UiElement, ...]:
    result = ok(screen, action="list_elements")
    assert result.elements is not None
    return result.elements


def find(screen: SimScreen, text: str = "", *, desc: str = "", rid: str = "") -> UiElement:
    for element in elements(screen):
        if (text and element.text == text) or (desc and element.content_desc == desc) or (
                rid and element.resource_id == rid):
            return element
    raise AssertionError(f"no element {text or desc or rid!r}")


def texts(screen: SimScreen) -> list[str]:
    return [e.text for e in elements(screen) if e.text]


def middle(element: UiElement) -> tuple[int, int]:
    left, top, right, bottom = element.bounds
    return (left + right) // 2, (top + bottom) // 2


@pytest.fixture
def screen() -> SimScreen:
    return make_screen()


# ---------------------------------------------------------------------------------------------- tree + refs


def test_launcher_lists_the_apps_with_sequential_refs(screen: SimScreen) -> None:
    tree = elements(screen)
    assert [e.ref for e in tree] == [f"@e{i}" for i in range(1, len(tree) + 1)]
    icons = [e for e in tree if e.resource_id == "com.android.launcher3:id/icon"]
    assert [e.text for e in icons] == ["Settings", "Browser", "Notes", "Files"]
    assert all(e.clickable for e in icons)
    assert {e.content_desc for e in tree if e.class_name == "android.widget.ImageView"} == {"Back", "Home", "Overview"}
    assert "12:00" in texts(screen)


def test_refs_are_stable_for_the_same_screen(screen: SimScreen) -> None:
    assert elements(screen) == elements(screen)
    assert make_screen().elements() == screen.elements()


def test_bounds_are_on_screen(screen: SimScreen) -> None:
    width, height = screen.size
    for element in elements(screen):
        left, top, right, bottom = element.bounds
        assert 0 <= left < right <= width and 0 <= top < bottom <= height


def test_tap_by_ref_and_by_coordinates(screen: SimScreen) -> None:
    notes = find(screen, "Notes")
    result = ok(screen, action="tap", ref=notes.ref)
    assert result.tapped == middle(notes)
    assert screen.foreground_package == NOTES_PACKAGE
    ok(screen, action="press_button", button="HOME")
    x, y = middle(find(screen, "Settings"))
    assert ok(screen, action="tap", x=x, y=y).tapped is None
    assert screen.foreground_package == SETTINGS_PACKAGE


def test_ref_taps_need_a_previous_list_elements(screen: SimScreen) -> None:
    result = do(screen, action="tap", ref="@e1")
    assert result.error_code is ActionError.REF_NOT_FOUND
    elements(screen)
    assert do(screen, action="tap", ref="@e999").error_code is ActionError.REF_NOT_FOUND
    screen.reset()
    assert do(screen, action="tap", ref="@e1").error_code is ActionError.REF_NOT_FOUND


def test_tapping_empty_space_does_nothing(screen: SimScreen) -> None:
    before = screen.elements()
    ok(screen, action="tap", x=5, y=600)
    ok(screen, action="tap", x=9_999, y=9_999)
    assert screen.elements() == before


# ---------------------------------------------------------------------------------------------- browser


def test_check_page_is_loaded_from_its_validator_and_shown() -> None:
    fetched: list[str] = []

    def validator(url: str) -> str:
        fetched.append(url)
        return validator_page(url)

    screen = make_screen(fetch=validator)
    ok(screen, action="open_url", url="https://spare.test/c/Tok_en-123")
    assert fetched == ["https://spare.test/c/Tok_en-123"]
    assert screen.foreground_package == BROWSER_PACKAGE
    expected = check_texts("Tok_en-123")
    assert expected[:4] == ("Spare check Tok_en-123", "Model: Galaxy S24", "Android: 15", "Screen: 1080x2340")
    assert re.fullmatch(r"Code: [0-9a-f]{8}", expected[4])
    page = texts(screen)
    positions = [page.index(text) for text in expected]
    assert positions == sorted(positions)  # one element each, in the page's order
    assert "Spare check" in page  # the page's title
    assert find(screen, rid=f"{BROWSER_PACKAGE}:id/url_bar").text == "spare.test/c/Tok_en-123"


def test_the_page_shows_what_the_validator_served_not_the_phone_facts() -> None:
    screen = make_screen(SimPhoneSpec(index=0, model="Pixel 8a", android_release="16"))
    ok(screen, action="open_url", url=jobs.check_url("https://validator.example/c/", "hidden-job_0042"))
    page = texts(screen)
    assert "Model: Galaxy S24" in page and "Model: Pixel 8a" not in page


def test_a_check_page_that_cannot_load_shows_an_error() -> None:
    def offline(url: str) -> str:
        raise PageLoadError("ConnectError")

    screen = make_screen(fetch=offline)
    ok(screen, action="open_url", url="https://spare.test/c/abcdefgh")  # the browser opened; the page did not load
    page = texts(screen)
    assert "Page not available" in page and "ConnectError" in page
    assert not any(text.startswith("Spare check") for text in page)


def test_a_page_loads_outside_the_screen_lock_and_is_dropped_after_a_reset() -> None:
    started, release = threading.Event(), threading.Event()

    def slow(url: str) -> str:
        started.set()
        release.wait(5)
        return validator_page(url)

    screen = make_screen(fetch=slow)
    opener = threading.Thread(target=lambda: do(screen, action="open_url", url="https://spare.test/c/abcdefgh"))
    opener.start()
    assert started.wait(5)
    assert any(e.text == "Loading…" for e in screen.elements())  # frames and trees still work while it loads
    screen.reset()  # a new session starts before the page arrives
    release.set()
    opener.join(5)
    assert screen.foreground_package is None and not any("Spare check" in e.text for e in screen.elements())


def test_only_check_pages_are_fetched() -> None:
    fetched: list[str] = []

    def validator(url: str) -> str:
        fetched.append(url)
        return validator_page(url)

    screen = make_screen(fetch=validator)
    ok(screen, action="open_url", url="https://spare.test/x/c/abcdefgh")
    ok(screen, action="open_url", url="https://example.org/c")
    assert fetched == []
    assert not any(text.startswith("Spare check") for text in texts(screen))
    ok(screen, action="open_url", url="http://validator.example:8720/c/abc/")
    assert fetched == ["http://validator.example:8720/c/abc/"] and "Spare check abc" in texts(screen)


@contextlib.contextmanager
def http_validator() -> Iterator[int]:
    """A real HTTP server with the check page of token ``abcdefgh`` (anything else is 404)."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 (http.server's name)
            found = self.path == "/c/abcdefgh"
            body = (validator_page("http://x" + self.path) if found else "<p>no such check</p>").encode()
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_the_default_loader_fetches_over_http() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
    with http_validator() as port:
        screen = make_screen(fetch=fetch_page)
        ok(screen, action="open_url", url=f"http://127.0.0.1:{port}/c/abcdefgh")
        page = texts(screen)
        assert all(text in page for text in check_texts("abcdefgh"))
        ok(screen, action="open_url", url=f"http://127.0.0.1:{port}/c/unknown1")
        assert "HTTP 404" in texts(screen)
        with pytest.raises(PageLoadError):
            fetch_page(f"http://127.0.0.1:{closed_port}/c/abcdefgh")


def test_generic_page_and_history(screen: SimScreen) -> None:
    ok(screen, action="open_url", url="https://example.org/a")
    assert "example.org" in texts(screen) and "https://example.org/a" in texts(screen)
    ok(screen, action="open_url", url="https://spare.test/c/second")
    ok(screen, action="press_button", button="BACK")
    assert "https://example.org/a" in texts(screen)
    ok(screen, action="press_button", button="BACK")
    assert screen.foreground_package is None


def test_address_bar_typing_and_submit(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=BROWSER_PACKAGE)
    assert "New tab" in texts(screen)
    bar = find(screen, rid=f"{BROWSER_PACKAGE}:id/url_bar")
    ok(screen, action="tap", ref=bar.ref)
    assert find(screen, rid=f"{BROWSER_PACKAGE}:id/url_bar").focused
    ok(screen, action="type_text", text="spare.test/c/typed", submit=True)
    assert "Spare check typed" in texts(screen)
    assert not find(screen, rid=f"{BROWSER_PACKAGE}:id/url_bar").focused


def test_go_button_and_search(screen: SimScreen) -> None:
    search = find(screen, desc="Search")
    ok(screen, action="tap", ref=search.ref)
    assert screen.foreground_package == BROWSER_PACKAGE
    ok(screen, action="type_text", text="cheap phones")
    ok(screen, action="tap", ref=find(screen, "Go").ref)
    assert "Results for cheap phones" in texts(screen)


@given(st.text(max_size=300))
def test_normalize_address_property(text: str) -> None:
    url = normalize_address(text)
    if not text.strip():
        assert url is None
    else:
        assert url is not None and url.lower().startswith(("http://", "https://")) and len(url) <= 2048


# ---------------------------------------------------------------------------------------------- notes + keyboard


def test_notes_typing_and_keyboard(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    body = find(screen, rid=f"{NOTES_PACKAGE}:id/body")
    assert body.text == "" and not body.focused
    ok(screen, action="type_text", text="ignored")  # nothing focused yet
    assert find(screen, rid=f"{NOTES_PACKAGE}:id/body").text == ""
    ok(screen, action="tap", x=middle(body)[0], y=body.bounds[1] + 40)
    ok(screen, action="type_text", text="Hello", submit=True)
    ok(screen, action="type_text", text="world")
    body = find(screen, rid=f"{NOTES_PACKAGE}:id/body")
    assert body.text == "Hello\nworld" and body.focused


def test_keyboard_keys_type_by_coordinates(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    body = find(screen, rid=f"{NOTES_PACKAGE}:id/body")
    ok(screen, action="tap", ref=body.ref)
    width, height = screen.size
    nav, row = round(48 * 420 / 160), round(52 * 420 / 160)
    keyboard_top = height - nav - round((4 * 52 + 16) * 420 / 160)
    unit = (width - 2 * round(4 * 420 / 160)) / 10
    first_row_y = keyboard_top + round(8 * 420 / 160) + row // 2
    q_x = round(4 * 420 / 160 + unit / 2)
    w_x = round(4 * 420 / 160 + 1.5 * unit)
    ok(screen, action="tap", x=q_x, y=first_row_y)
    ok(screen, action="tap", x=w_x, y=first_row_y)
    ok(screen, action="double_tap", x=q_x, y=first_row_y)
    delete_x = round(4 * 420 / 160 + 9.25 * unit)
    ok(screen, action="tap", x=delete_x, y=first_row_y + 2 * row)
    assert find(screen, rid=f"{NOTES_PACKAGE}:id/body").text == "qwq"


def test_back_hides_the_keyboard_first(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    ok(screen, action="tap", ref=find(screen, rid=f"{NOTES_PACKAGE}:id/body").ref)
    ok(screen, action="press_button", button="BACK")
    assert screen.foreground_package == NOTES_PACKAGE
    assert not find(screen, rid=f"{NOTES_PACKAGE}:id/body").focused
    ok(screen, action="press_button", button="BACK")
    assert screen.foreground_package is None


def test_clear_notes(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    ok(screen, action="long_press", x=500, y=1000)  # long press on the field focuses it
    ok(screen, action="type_text", text="draft")
    ok(screen, action="tap", ref=find(screen, "Clear").ref)
    assert find(screen, rid=f"{NOTES_PACKAGE}:id/body").text == ""


def test_swipe_scrolls_long_notes(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    ok(screen, action="tap", ref=find(screen, rid=f"{NOTES_PACKAGE}:id/body").ref)
    ok(screen, action="type_text", text="\n".join(f"line {i}" for i in range(80)))
    ok(screen, action="press_button", button="BACK")
    scrolled = find(screen, rid=f"{NOTES_PACKAGE}:id/body").bounds
    ok(screen, action="swipe", direction="down")
    ok(screen, action="swipe", direction="down")
    ok(screen, action="swipe", direction="down")
    top = find(screen, rid=f"{NOTES_PACKAGE}:id/body").bounds
    assert top[1] > scrolled[1]  # back at the top: the field starts below the app bar again
    ok(screen, action="swipe", x1=500, y1=1800, x2=500, y2=600)
    assert find(screen, rid=f"{NOTES_PACKAGE}:id/body").bounds[1] < top[1]
    before = screen.elements()
    ok(screen, action="swipe", direction="left")  # horizontal swipes do not scroll
    assert screen.elements() == before


# ---------------------------------------------------------------------------------------------- buttons + apps


def test_home_recents_and_clear_all(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=NOTES_PACKAGE)
    ok(screen, action="launch_app", package=SETTINGS_PACKAGE)
    ok(screen, action="press_button", button="RECENTS")
    cards = [e for e in elements(screen) if e.resource_id == "com.android.launcher3:id/task"]
    assert [c.text for c in cards] == ["Settings", "Notes"]
    ok(screen, action="tap", ref=cards[1].ref)
    assert screen.foreground_package == NOTES_PACKAGE
    ok(screen, action="press_button", button="RECENTS")
    ok(screen, action="press_button", button="RECENTS")
    assert screen.foreground_package == NOTES_PACKAGE
    ok(screen, action="press_button", button="RECENTS")
    ok(screen, action="tap", ref=find(screen, "Clear all").ref)
    assert screen.foreground_package is None
    ok(screen, action="press_button", button="RECENTS")
    assert "No recent items" in texts(screen)
    ok(screen, action="press_button", button="BACK")
    ok(screen, action="press_button", button="HOME")
    assert screen.foreground_package is None


def test_nav_bar_buttons_are_tappable(screen: SimScreen) -> None:
    ok(screen, action="launch_app", package=SETTINGS_PACKAGE)
    ok(screen, action="tap", ref=find(screen, desc="Home").ref)
    assert screen.foreground_package is None
    ok(screen, action="tap", ref=find(screen, desc="Overview").ref)
    assert "Recent apps" in texts(screen)
    ok(screen, action="tap", ref=find(screen, desc="Back").ref)
    assert "Recent apps" not in texts(screen)


def test_volume_buttons_show_in_settings(screen: SimScreen) -> None:
    for _ in range(20):
        ok(screen, action="press_button", button="VOLUME_UP")
    ok(screen, action="press_button", button="VOLUME_DOWN")
    ok(screen, action="launch_app", package=SETTINGS_PACKAGE)
    page = texts(screen)
    assert "Volume 14 of 15" in page and "87%" in page and "Pixel 8a" in page and "2026-11" in page


def test_list_launch_stop_apps(screen: SimScreen) -> None:
    apps = ok(screen, action="list_apps").apps
    assert apps is not None
    assert [a.package for a in apps] == sorted(a.package for a in SYSTEM_APPS)
    assert all(a.system for a in apps)
    assert do(screen, action="launch_app", package="com.example.none").error_code is ActionError.APP_NOT_FOUND
    assert do(screen, action="stop_app", package="com.example.none").error_code is ActionError.APP_NOT_FOUND
    assert do(screen, action="launch_app", package=AGENT_PACKAGE).error_code is ActionError.BLOCKED
    assert do(screen, action="stop_app", package=AGENT_PACKAGE).error_code is ActionError.BLOCKED
    ok(screen, action="open_url", url="https://example.org/")
    ok(screen, action="stop_app", package=BROWSER_PACKAGE)
    assert screen.foreground_package is None
    ok(screen, action="launch_app", package=BROWSER_PACKAGE)
    assert "New tab" in texts(screen)  # stopping the app dropped its page


def test_install_apk_adds_a_launchable_app(screen: SimScreen) -> None:
    result = ok(screen, action="install_apk", url="https://example.com/dl/My-Game_v2.apk")
    assert result.text == "installed app.sim.mygamev2"
    apps = ok(screen, action="list_apps").apps
    assert apps is not None
    game = next(a for a in apps if a.package == "app.sim.mygamev2")
    assert (game.label, game.system) == ("My Game V2", False)
    assert find(screen, "My Game V2").clickable
    ok(screen, action="launch_app", package="app.sim.mygamev2")
    ok(screen, action="tap", ref=find(screen, "Tap").ref)
    ok(screen, action="tap", ref=find(screen, "Tap").ref)
    assert "Tapped 2 times" in texts(screen)
    ok(screen, action="launch_app", package="com.android.documentsui")
    assert "1 installed" in texts(screen)
    screen.reset()
    assert all(a.system for a in ok(screen, action="list_apps").apps or ())


def test_install_capacity(screen: SimScreen) -> None:
    for i in range(MAX_INSTALLED_APPS):
        ok(screen, action="install_apk", url=f"https://example.com/app{i}.apk")
    full = do(screen, action="install_apk", url="https://example.com/one-more.apk")
    assert full.error_code is ActionError.INSTALL_FAILED
    ok(screen, action="install_apk", url="https://example.com/app0.apk")  # reinstalling still works


@given(st.text(max_size=80))
def test_apk_package_property(name: str) -> None:
    package, label = apk_package("https://example.com/" + name.replace("/", "_") + ".apk")
    assert PACKAGE_RE.match(package) and len(package) <= 255 and label


# ---------------------------------------------------------------------------------------------- idle + images


def test_idle_screen_refuses_session_actions() -> None:
    screen = make_screen(idle=True)
    assert "Ready for the next session" in texts(screen)
    assert do(screen, action="open_url", url="https://spare.test/c/x").error_code is ActionError.NOT_IN_SESSION
    assert do(screen, action="launch_app", package=NOTES_PACKAGE).error_code is ActionError.NOT_IN_SESSION
    ok(screen, action="press_button", button="HOME")
    assert screen.foreground_package is None


def test_screenshot_is_a_scaled_jpeg(screen: SimScreen) -> None:
    result = ok(screen, action="screenshot", max_size=1024, quality=70)
    meta = result.screenshot
    assert meta is not None and result.image_jpeg_b64 is not None
    assert (meta.screen_width, meta.screen_height) == (1080, 2400)
    assert max(meta.width, meta.height) == 1024
    image = Image.open(io.BytesIO(base64.b64decode(result.image_jpeg_b64)))
    assert image.format == "JPEG" and image.size == (meta.width, meta.height)


def test_frame_and_full_resolution(screen: SimScreen) -> None:
    frame = Image.open(io.BytesIO(screen.frame(max_size=400, quality=50)))
    assert frame.format == "JPEG" and max(frame.size) == 400
    assert screen.image().size == (1080, 2400)
    other = make_screen(SimPhoneSpec(index=0, screen=ScreenInfo(width=720, height=1600, density_dpi=320)))
    assert other.image().size == (720, 1600)


def test_rendering_is_deterministic() -> None:
    a, b = make_screen(), make_screen()
    for screen in (a, b):
        ok(screen, action="open_url", url="https://spare.test/c/det")
    assert a.image().tobytes() == b.image().tobytes()
    ok(b, action="press_button", button="HOME")
    assert a.image().tobytes() != b.image().tobytes()


def test_screen_reflects_changes_after_a_cached_render(screen: SimScreen) -> None:
    before = screen.image().tobytes()
    ok(screen, action="launch_app", package=SETTINGS_PACKAGE)
    assert screen.image().tobytes() != before


_ACTIONS = st.one_of(
    st.builds(lambda x, y: {"action": "tap", "x": x, "y": y}, st.integers(0, 1100), st.integers(0, 2450)),
    st.builds(lambda r: {"action": "tap", "ref": f"@e{r}"}, st.integers(1, 30)),
    st.builds(lambda x, y: {"action": "long_press", "x": x, "y": y}, st.integers(0, 1080), st.integers(0, 2400)),
    st.builds(lambda d: {"action": "swipe", "direction": d}, st.sampled_from(["up", "down", "left", "right"])),
    st.builds(lambda t, s: {"action": "type_text", "text": t, "submit": s}, st.text(min_size=1, max_size=40),
              st.booleans()),
    st.builds(lambda b: {"action": "press_button", "button": b},
              st.sampled_from(["HOME", "BACK", "ENTER", "RECENTS", "VOLUME_UP", "VOLUME_DOWN"])),
    st.builds(lambda p: {"action": "launch_app", "package": p}, st.sampled_from([a.package for a in SYSTEM_APPS])),
    st.just({"action": "list_elements"}),
    st.just({"action": "open_url", "url": "https://spare.test/c/fuzz"}),
)


@settings(max_examples=40, deadline=None)
@given(st.lists(_ACTIONS, max_size=25))
def test_random_action_sequences_never_break_the_screen(actions: list[dict[str, object]]) -> None:
    screen = make_screen()
    width, height = screen.size
    for action in actions:
        result = do(screen, **action)
        assert result.ok or result.error_code is ActionError.REF_NOT_FOUND
    for element in screen.elements():
        left, top, right, bottom = element.bounds
        assert 0 <= left < right <= width and 0 <= top < bottom <= height
