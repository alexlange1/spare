"""AdbPhone against a scripted adb and an in-test agent: connection, keys, sessions, actions and failure modes."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import struct
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st
from PIL import Image
from pydantic import TypeAdapter

from spare.attestation.bundle import verify_nonce_signature
from spare.phones.adb import (
    KEYCODES,
    AdbPhone,
    AdbPhoneError,
    AdbPhoneTimeouts,
    action_deadline_s,
    encode_input_text,
    swipe_points,
)
from spare.phones.adbtool import Adb, AdbResult, quote_command
from spare.phones.transport import PhoneError, PhoneTransport
from spare.protocol.leases import Action, ActionError, ActionResult, Button, SwipeDirection
from spare.protocol.receipts import ReceiptKind
from tests.fixtures.phones.fakes import (
    ALICE,
    CERT_A,
    CERT_B,
    DEVICE_PUB,
    GATEWAY_NONCE,
    KID_SPKI,
    LEASE_ID,
    SERIAL,
    VALIDATOR,
    FakeAdb,
    FakeAgent,
    fail,
    ok,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "phones"
ACTION = TypeAdapter(Action)
PUBLIC_IP = "93.184.216.34"
APK = b"PK\x03\x04" + b"\x00" * 1000


def action(**kwargs: Any) -> Any:
    return ACTION.validate_python(kwargs)


def raw_screencap(width: int, height: int) -> bytes:
    return struct.pack("<IIII", width, height, 1, 0) + b"\x20\x40\x60\xff" * (width * height)


@dataclass
class ApkHost:
    """httpx mock transport: URL -> response factory; records requested URLs."""

    routes: dict[str, Callable[[httpx.Request], httpx.Response]] = field(default_factory=dict)
    requested: list[str] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requested.append(str(request.url))
        route = self.routes.get(str(request.url))
        return route(request) if route else httpx.Response(404)


@dataclass
class Rig:
    phone: AdbPhone
    adb: FakeAdb
    agent: FakeAgent
    host: ApkHost
    private_hosts: set[str]


@pytest.fixture
async def agent() -> AsyncIterator[FakeAgent]:
    fake = FakeAgent()
    yield fake
    await fake.stop()


@pytest.fixture
async def rig(agent: FakeAgent) -> AsyncIterator[Rig]:
    port = await agent.listen()
    fake_adb = FakeAdb(port=port)
    host = ApkHost()
    private: set[str] = set()

    async def resolve(name: str) -> list[str]:
        if name == "unresolvable.example":
            raise OSError("no such host")
        return ["192.168.1.20"] if name in private else [PUBLIC_IP]

    phone = AdbPhone(
        SERIAL,
        adb=Adb(SERIAL, runner=fake_adb),
        timeouts=AdbPhoneTimeouts(action_s=2.0, agent_s=2.0, session_s=2.0, attest_s=2.0, status_s=1.0, adb_s=2.0),
        http_transport=httpx.MockTransport(host.handler),
        resolver=resolve,
        max_apk_bytes=4096,
    )
    yield Rig(phone, fake_adb, agent, host, private)
    await phone.close()


async def in_session(rig: Rig) -> None:
    await rig.phone.start_session(LEASE_ID, GATEWAY_NONCE, ALICE)


def assert_failed(result: ActionResult, code: ActionError) -> None:
    assert not result.ok, result
    assert result.error_code is code, result
    assert result.error and SERIAL not in result.error


# ------------------------------------------------------------------ connection and description


async def test_open_is_idempotent_and_close_removes_forward(rig: Rig) -> None:
    assert isinstance(rig.phone, PhoneTransport)
    assert rig.phone.transport_id == f"adb:{SERIAL}"
    await rig.phone.open()
    await rig.phone.open()
    assert [c for c in rig.adb.calls if c[0] == "forward"] == [["forward", "tcp:0", "localabstract:spare-agent"]]
    assert rig.agent.ops() == ["hello"]
    assert rig.phone.boot_id == "boot-1"
    await rig.phone.close()
    assert rig.adb.calls[-1] == ["forward", "--remove", f"tcp:{rig.adb.forward_port}"]
    assert not rig.adb.forwards
    await rig.phone.close()


async def test_spec_and_capabilities(rig: Rig) -> None:
    spec = await rig.phone.spec()
    assert (spec.manufacturer, spec.model, spec.model_slug) == ("Google", "Pixel 8a", "pixel-8a")
    assert spec.sdk_int == 36 and spec.os_patch_level == 202611 and spec.abi == "arm64-v8a"
    assert spec.security_level.value == "strongbox"
    assert spec.screen.width == 1080
    caps = await rig.phone.capabilities()
    assert caps.device_owner and caps.id_attestation and caps.strongbox
    assert caps.extra["agent_version"] == "0.1.0"
    assert (caps.extra["headless_system_user"], caps.extra["multi_user"]) == ("false", "true")


async def test_capabilities_carry_the_hello_user_flags(rig: Rig) -> None:
    def headless(args: dict[str, Any]) -> dict[str, Any]:
        return {**rig.agent.handle_hello(args), "headless_system_user": True, "multi_user": False}

    rig.agent.overrides["hello"] = headless
    caps = await rig.phone.capabilities()
    assert (caps.extra["headless_system_user"], caps.extra["multi_user"]) == ("true", "false")


async def test_spec_rejects_unsupported_phone(rig: Rig) -> None:
    def old_phone(args: dict[str, Any]) -> dict[str, Any]:
        return {**rig.agent.handle_hello(args), "sdk_int": 30}

    rig.agent.overrides["hello"] = old_phone
    with pytest.raises(AdbPhoneError, match="unsupported spec"):
        await rig.phone.spec()


async def test_open_refuses_offline_device(rig: Rig) -> None:
    rig.adb.on(lambda a: a == ["get-state"], fail("error: device offline"))
    with pytest.raises(AdbPhoneError, match="offline"):
        await rig.phone.open()
    assert not any(c[0] == "forward" for c in rig.adb.calls)


async def test_open_cleans_up_forward_when_agent_is_unreachable(rig: Rig) -> None:
    await rig.agent.stop()  # nothing listens behind the forward any more
    with pytest.raises(AdbPhoneError, match="cannot reach the agent"):
        await rig.phone.open()
    assert not rig.adb.forwards
    health = await rig.phone.health()
    assert not health.online and health.detail


async def test_health_reports_agent_status(rig: Rig) -> None:
    health = await rig.phone.health()
    assert health.online and health.boot_id == "boot-1"
    assert health.battery_pct == 80 and health.charging and health.temp_c == 31.5 and health.thermal_status == 0
    assert health.open_lease_id is None
    assert await rig.phone.apply_policy() == ["no_factory_reset", "no_safe_boot"]


# ------------------------------------------------------------------ keys


async def test_identity_chain_existing_and_enrollment(rig: Rig) -> None:
    assert await rig.phone.identity_chain(ALICE) == [CERT_A, CERT_B]
    assert "enroll" not in rig.agent.ops()
    rig.agent.enrolled = False
    assert await rig.phone.identity_chain(ALICE) == [CERT_A, CERT_B]
    enroll = [r for r in rig.agent.requests if r["op"] == "enroll"]
    assert enroll[0]["args"] == {"miner_hotkey": ALICE, "force": False}


async def test_the_agent_must_prove_its_identity_key_after_every_connect(rig: Rig) -> None:
    assert await rig.phone.identity_chain(ALICE) == [CERT_A, CERT_B]
    proofs = [r["args"] for r in rig.agent.requests if r["op"] == "sign_nonce"]
    assert len(proofs) == 1 and proofs[0]["validator_hotkey"] == ALICE  # a fresh nonce bound to the miner hotkey
    # The agent died and an app squats its socket name: it answers hello and status, but cannot sign with K_id.
    rig.agent.overrides["sign_nonce"] = lambda args: {"sig_b64": base64.b64encode(b"\x30\x06forged").decode()}
    await rig.agent.drop_connections()
    health = await rig.phone.health()
    assert not health.online and "identity key" in health.detail
    with pytest.raises(AdbPhoneError, match="identity key"):
        await rig.phone.open()
    assert not rig.adb.forwards  # the impostor's connection and the forward are gone
    del rig.agent.overrides["sign_nonce"]  # the real agent is back
    assert (await rig.phone.health()).online


async def test_after_a_restart_an_impostor_with_its_own_identity_is_refused(rig: Rig) -> None:
    """INC-DT-9: after a host restart the host expects the identity it pinned. An app that answers first on the
    agent's socket name with a key of its own (and proves it) is refused and disconnected instead of becoming the
    phone's identity, so the real agent is accepted once it answers again."""
    assert rig.phone.pin_key == hashlib.sha256(SERIAL.encode()).hexdigest() and SERIAL not in rig.phone.pin_key
    rig.phone.expect_identity(DEVICE_PUB)
    rig.agent.squat()
    with pytest.raises(AdbPhoneError, match="another identity"):
        await rig.phone.identity_chain(ALICE)
    assert not rig.adb.forwards and "sign_nonce" not in rig.agent.ops()  # dropped before it was asked to prove
    rig.agent.overrides.clear()  # the real agent is back
    await rig.agent.drop_connections()
    assert await rig.phone.identity_chain(ALICE) == [CERT_A, CERT_B]
    await rig.agent.drop_connections()
    assert (await rig.phone.health()).online  # and it proves the pinned key after every connect
    assert [r["op"] for r in rig.agent.requests].count("sign_nonce") == 2


async def test_an_agent_without_the_key_is_refused_at_enrollment(rig: Rig) -> None:
    rig.agent.overrides["sign_nonce"] = lambda args: {"sig_b64": base64.b64encode(b"\x30\x06forged").decode()}
    with pytest.raises(AdbPhoneError, match="identity key"):
        await rig.phone.identity_chain(ALICE)
    assert not rig.adb.forwards


async def test_serial_attestation_and_nonce(rig: Rig) -> None:
    proof = await rig.phone.serial_attestation("ef" * 32, ALICE)
    assert proof.serial_chain[1] == CERT_B and proof.identity_sig == b"bundle-sig"
    signature = await rig.phone.sign_nonce("01" * 32, VALIDATOR)
    assert verify_nonce_signature(KID_SPKI, "01" * 32, VALIDATOR, DEVICE_PUB, signature)


# ------------------------------------------------------------------ sessions


async def test_session_receipts_and_idempotent_end(rig: Rig) -> None:
    start = await rig.phone.start_session(LEASE_ID, GATEWAY_NONCE, ALICE)
    assert start.body.kind is ReceiptKind.START
    tick = await rig.phone.tick(LEASE_ID, 1)
    assert tick.body.seq == 1
    assert await rig.phone.tick(LEASE_ID, 1) == tick  # its answer was lost: the same tick again
    end = await rig.phone.end_session(LEASE_ID)
    assert end is not None and end.body.kind is ReceiptKind.END
    assert await rig.phone.end_session(LEASE_ID) is None


async def test_actions_need_a_session(rig: Rig) -> None:
    result = await rig.phone.perform(action(action="tap", x=1, y=2))
    assert_failed(result, ActionError.NOT_IN_SESSION)
    assert not rig.adb.shell_calls("input")
    assert issubclass(AdbPhoneError, PhoneError)
    with pytest.raises(PhoneError, match="no open session"):
        await rig.phone.frame()
    assert not rig.adb.calls or all(c[:1] != ["exec-out"] for c in rig.adb.calls)


async def test_frame_capture_failure_is_a_phone_error(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("screencap", fail(f"error: device '{SERIAL}' not found"))
    with pytest.raises(PhoneError) as info:
        await rig.phone.frame()
    assert SERIAL not in str(info.value)
    rig.adb.on_exec_out("screencap", ok(b"not an image"))
    with pytest.raises(AdbPhoneError, match="screen capture failed"):
        await rig.phone.frame()


async def test_reboot_drops_session(rig: Rig) -> None:
    await in_session(rig)
    rig.agent.boot_id, rig.agent.open_lease = "boot-2", None
    await rig.agent.drop_connections()
    health = await rig.phone.health()  # reconnects and sees the new boot
    assert health.online and health.boot_id == "boot-2" and rig.phone.boot_id == "boot-2"
    result = await rig.phone.perform(action(action="press_button", button="HOME"))
    assert_failed(result, ActionError.NOT_IN_SESSION)
    assert not rig.adb.shell_calls("input")
    assert await rig.phone.end_session(LEASE_ID) is None
    removes = [i for i, c in enumerate(rig.adb.calls) if c[:2] == ["forward", "--remove"]]
    forwards = [i for i, c in enumerate(rig.adb.calls) if c[:2] == ["forward", "tcp:0"]]
    assert len(forwards) == 2 and removes and removes[0] < forwards[1]  # stale forward removed first


async def test_boot_change_without_disconnect_is_detected_per_action(rig: Rig) -> None:
    await in_session(rig)
    rig.agent.boot_id = "boot-9"
    result = await rig.phone.perform(action(action="tap", x=5, y=5))
    assert_failed(result, ActionError.NOT_IN_SESSION)


async def test_resume_session_adopts_the_session_after_a_host_restart(rig: Rig) -> None:
    await in_session(rig)
    await rig.phone.close()  # the host stops; the agent keeps the session open
    rig.adb.on_shell("input", ok())
    assert_failed(await rig.phone.perform(action(action="tap", x=1, y=2)), ActionError.NOT_IN_SESSION)
    assert not await rig.phone.resume_session("ls_" + "e" * 24)  # not the lease the phone runs
    assert await rig.phone.resume_session(LEASE_ID)
    assert (await rig.phone.perform(action(action="tap", x=1, y=2))).ok
    assert rig.adb.shell_calls("input") == ["input tap 1 2"]
    assert (await rig.phone.tick(LEASE_ID, 1)).body.kind is ReceiptKind.TICK
    end = await rig.phone.end_session(LEASE_ID)
    assert end is not None and not await rig.phone.resume_session(LEASE_ID)


async def test_resume_session_refuses_user_0_and_another_boot(rig: Rig) -> None:
    await in_session(rig)
    await rig.phone.close()
    rig.agent.user_id = 0  # the lease is open, but user 0 is in the foreground: never hand it to a renter
    assert not await rig.phone.resume_session(LEASE_ID)
    rig.agent.user_id = 10
    rig.agent.boot_id = "boot-7"  # the phone reports another boot than the one this connection said hello on
    assert not await rig.phone.resume_session(LEASE_ID)
    assert_failed(await rig.phone.perform(action(action="tap", x=1, y=2)), ActionError.NOT_IN_SESSION)


async def test_foreground_user_mismatch_blocks_actions(rig: Rig) -> None:
    await in_session(rig)

    def user_zero(args: dict[str, Any]) -> dict[str, Any]:
        return {**rig.agent.handle_status(args), "current_user": 0}

    rig.agent.overrides["status"] = user_zero
    assert_failed(await rig.phone.perform(action(action="tap", x=5, y=5)), ActionError.NOT_IN_SESSION)
    del rig.agent.overrides["status"]
    # the session is dropped for good: actions stay refused until a new session starts
    assert_failed(await rig.phone.perform(action(action="tap", x=5, y=5)), ActionError.NOT_IN_SESSION)


# ------------------------------------------------------------------ input actions


async def test_tap_long_press_double_tap_and_buttons(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("input", ok())
    for act in (action(action="tap", x=10, y=20), action(action="long_press", x=3, y=4, duration_ms=900),
                action(action="double_tap", x=7, y=8), action(action="press_button", button="RECENTS")):
        result = await rig.phone.perform(act)
        assert result.ok and result.tapped is None
    assert rig.adb.shell_calls("input") == [
        "input tap 10 20",
        "input swipe 3 4 3 4 900",
        "input tap 7 8 && input tap 7 8",
        "input keyevent 187",
    ]


@pytest.mark.parametrize(("button", "code"), list(KEYCODES.items()))
async def test_button_keycodes(rig: Rig, button: Button, code: int) -> None:
    await in_session(rig)
    rig.adb.on_shell("input", ok())
    assert (await rig.phone.perform(action(action="press_button", button=button.value))).ok
    assert rig.adb.shell_calls("input")[-1] == f"input keyevent {code}"


async def test_swipe_points_and_directions(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("input", ok())
    await rig.phone.perform(action(action="swipe", x1=1, y1=2, x2=3, y2=4, duration_ms=250))
    await rig.phone.perform(action(action="swipe", direction="up"))
    assert rig.adb.shell_calls("input") == ["input swipe 1 2 3 4 250", "input swipe 540 1680 540 720 300"]


def test_swipe_points_geometry() -> None:
    assert swipe_points(SwipeDirection.DOWN, 1000, 2000) == (500, 600, 500, 1400)
    assert swipe_points(SwipeDirection.LEFT, 1000, 2000) == (800, 1000, 200, 1000)
    assert swipe_points(SwipeDirection.RIGHT, 1000, 2000) == (200, 1000, 800, 1000)


async def test_type_text_escaping_and_submit(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("input", ok())
    text = "it's 100%sure; $(reboot) & `id`"
    result = await rig.phone.perform(action(action="type_text", text=text, submit=True))
    assert result.ok
    chunks = encode_input_text(text)
    expected = " && ".join(quote_command(["input", "text", c]) for c in chunks) + " && input keyevent 66"
    assert rig.adb.shell_calls("input") == [expected]
    assert chunks == ["it's%s100%", "sure;%s$(reboot)%s&%s`id`"]


async def test_type_text_rejects_non_ascii(rig: Rig) -> None:
    await in_session(rig)
    result = await rig.phone.perform(action(action="type_text", text="Grüße"))
    assert_failed(result, ActionError.INVALID_ARGS)
    assert not rig.adb.shell_calls("input")


def android_send_text(arg: str) -> str:
    """Port of AOSP InputShellCommand.sendText's ``%s`` handling."""
    buff = list(arg)
    escape = False
    i = 0
    while i < len(buff):
        if escape:
            escape = False
            if buff[i] == "s":
                buff[i] = " "
                i -= 1
                del buff[i]
        if buff[i] == "%":
            escape = True
        i += 1
    return "".join(buff)


@given(st.text(alphabet=st.sampled_from(list(" %sab\\'\"&;$`") + [chr(c) for c in range(0x20, 0x7F)]),
               min_size=1, max_size=80))
def test_encode_input_text_types_exactly(text: str) -> None:
    chunks = encode_input_text(text)
    assert "".join(android_send_text(chunk) for chunk in chunks) == text
    assert all(chunk for chunk in chunks)


# ------------------------------------------------------------------ screen and UI tree


async def test_screenshot_and_display_tracking(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("screencap", ok(raw_screencap(240, 108)))  # landscape capture
    result = await rig.phone.perform(action(action="screenshot", max_size=120, quality=60))
    assert result.ok and result.screenshot is not None and result.image_jpeg_b64 is not None
    assert (result.screenshot.width, result.screenshot.height) == (120, 54)
    assert (result.screenshot.screen_width, result.screenshot.screen_height) == (240, 108)
    assert Image.open(io.BytesIO(base64.b64decode(result.image_jpeg_b64))).size == (120, 54)
    rig.adb.on_shell("input", ok())
    await rig.phone.perform(action(action="swipe", direction="left"))  # uses the landscape size now
    assert rig.adb.shell_calls("input")[-1] == "input swipe 192 54 48 54 300"
    frame = await rig.phone.frame(max_size=60, quality=50)
    assert Image.open(io.BytesIO(frame)).size == (60, 27)


async def test_screenshot_garbage_is_device_error(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("screencap", ok(b"not an image"))
    assert_failed(await rig.phone.perform(action(action="screenshot")), ActionError.DEVICE_ERROR)


async def test_list_elements_then_tap_ref(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("uiautomator dump /dev/tty", ok((FIXTURES / "uiautomator_login.txt").read_bytes()))
    rig.adb.on_shell("input", ok())
    listed = await rig.phone.perform(action(action="list_elements"))
    assert listed.ok and listed.elements is not None and len(listed.elements) == 6
    tapped = await rig.phone.perform(action(action="tap", ref="@e4"))
    assert tapped.ok and tapped.tapped == (540, 2170)
    assert rig.adb.shell_calls("input")[-1] == "input tap 540 2170"
    assert_failed(await rig.phone.perform(action(action="tap", ref="@e40")), ActionError.REF_NOT_FOUND)


async def test_refs_do_not_survive_a_new_session(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("uiautomator", ok((FIXTURES / "uiautomator_login.txt").read_bytes()))
    assert (await rig.phone.perform(action(action="list_elements"))).ok
    await rig.phone.end_session(LEASE_ID)
    await in_session(rig)
    assert_failed(await rig.phone.perform(action(action="tap", ref="@e1")), ActionError.REF_NOT_FOUND)


async def test_ui_dump_error_is_device_error(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_exec_out("uiautomator", ok("ERROR: could not get idle state.\n"))
    result = await rig.phone.perform(action(action="list_elements"))
    assert_failed(result, ActionError.DEVICE_ERROR)
    assert "idle state" in (result.error or "")


# ------------------------------------------------------------------ apps and URLs


async def test_open_url_in_renter_user(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("am start", ok("Starting: Intent { act=android.intent.action.VIEW }\n"))
    url = "https://example.com/a?b=1&c='x'"
    assert (await rig.phone.perform(action(action="open_url", url=url))).ok
    assert rig.adb.shell_calls("am start")[-1] == quote_command(
        ["am", "start", "--user", "10", "-a", "android.intent.action.VIEW", "-d", url])


async def test_open_url_without_handler(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("am start", ok("Starting: Intent\nError: Activity not started, unable to resolve Intent { }\n"))
    assert_failed(await rig.phone.perform(action(action="open_url", url="https://x.example")),
                  ActionError.APP_NOT_FOUND)
    rig.adb.on_shell("am start", ok("Error: java.lang.SecurityException: denied\n"))
    assert_failed(await rig.phone.perform(action(action="open_url", url="https://x.example")),
                  ActionError.DEVICE_ERROR)


async def test_list_apps(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("pm list packages --user 10 -3", ok("package:com.zeta\npackage:com.alpha\n"))
    rig.adb.on_shell("pm list packages --user 10 -s",
                     ok("package:com.android.chrome\npackage:network.spare.agent\npackage:com.alpha\n\n"))
    result = await rig.phone.perform(action(action="list_apps"))
    assert result.ok and result.apps is not None
    assert [(a.package, a.system) for a in result.apps] == [
        ("com.alpha", False), ("com.android.chrome", True), ("com.zeta", False)]


async def test_launch_app(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("cmd package resolve-activity",
                     ok("priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\n"
                        "com.example.shop/.MainActivity\n"))
    rig.adb.on_shell("am start", ok("Starting: Intent\n"))
    assert (await rig.phone.perform(action(action="launch_app", package="com.example.shop"))).ok
    resolve = rig.adb.shell_calls("cmd package resolve-activity")[-1]
    assert "--user 10" in resolve and resolve.endswith("com.example.shop")
    assert rig.adb.shell_calls("am start")[-1].endswith("-n com.example.shop/.MainActivity")
    assert "--user 10" in rig.adb.shell_calls("am start")[-1]


@pytest.mark.parametrize("output", ["No activity found\n", "priority=0\ncom.other.app/.Main\n", ""])
async def test_launch_app_not_found(rig: Rig, output: str) -> None:
    await in_session(rig)
    rig.adb.on_shell("cmd package resolve-activity", ok(output))
    assert_failed(await rig.phone.perform(action(action="launch_app", package="com.example.shop")),
                  ActionError.APP_NOT_FOUND)
    assert not rig.adb.shell_calls("am start")


async def test_agent_package_is_blocked(rig: Rig) -> None:
    await in_session(rig)
    for name in ("launch_app", "stop_app"):
        assert_failed(await rig.phone.perform(action(action=name, package="network.spare.agent")),
                      ActionError.BLOCKED)
    assert not rig.adb.shell_calls("am") and not rig.adb.shell_calls("cmd")


async def test_stop_app(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("pm path --user 10 com.example.shop", ok("package:/data/app/base.apk\n"))
    rig.adb.on_shell("am force-stop", ok())
    assert (await rig.phone.perform(action(action="stop_app", package="com.example.shop"))).ok
    assert rig.adb.shell_calls("am force-stop") == ["am force-stop --user 10 com.example.shop"]
    rig.adb.on_shell("pm path", fail(""))
    assert_failed(await rig.phone.perform(action(action="stop_app", package="com.missing.app")),
                  ActionError.APP_NOT_FOUND)


# ------------------------------------------------------------------ install_apk


def serve(rig: Rig, url: str, body: bytes = APK, status: int = 200, headers: dict[str, str] | None = None) -> None:
    rig.host.routes[url] = lambda request: httpx.Response(status, content=body, headers=headers)


def install_succeeds(rig: Rig) -> list[bytes]:
    seen: list[bytes] = []

    def install(args: list[str]) -> AdbResult:
        seen.append(Path(args[-1]).read_bytes())
        return ok("Performing Streamed Install\nSuccess\n")

    rig.adb.on(lambda a: a[0] == "install", install)
    return seen


async def test_install_apk(rig: Rig) -> None:
    await in_session(rig)
    serve(rig, "https://apps.example/app.apk")
    seen = install_succeeds(rig)
    result = await rig.phone.perform(action(action="install_apk", url="https://apps.example/app.apk"))
    assert result.ok and result.text == f"installed ({len(APK)} bytes)"
    assert seen == [APK]
    install = next(c for c in rig.adb.calls if c[0] == "install")
    assert install[:4] == ["install", "-r", "--user", "10"]
    assert not await asyncio.to_thread(Path(install[-1]).exists)  # temp file removed
    assert rig.adb.timeouts[rig.adb.calls.index(install)] == 300


async def test_install_follows_https_redirects(rig: Rig) -> None:
    await in_session(rig)
    serve(rig, "https://short.example/x", status=302, headers={"location": "https://cdn.example/app.apk"})
    serve(rig, "https://cdn.example/app.apk")
    install_succeeds(rig)
    assert (await rig.phone.perform(action(action="install_apk", url="https://short.example/x"))).ok
    assert rig.host.requested == ["https://short.example/x", "https://cdn.example/app.apk"]


async def test_install_refuses_http_redirect_and_private_hosts(rig: Rig) -> None:
    await in_session(rig)
    serve(rig, "https://short.example/x", status=301, headers={"location": "http://cdn.example/app.apk"})
    assert_failed(await rig.phone.perform(action(action="install_apk", url="https://short.example/x")),
                  ActionError.INVALID_ARGS)
    rig.private_hosts.add("nas.example")
    serve(rig, "https://nas.example/app.apk")
    assert_failed(await rig.phone.perform(action(action="install_apk", url="https://nas.example/app.apk")),
                  ActionError.BLOCKED)
    assert "https://nas.example/app.apk" not in rig.host.requested
    assert_failed(await rig.phone.perform(action(action="install_apk", url="https://unresolvable.example/a")),
                  ActionError.INSTALL_FAILED)
    assert not any(c[0] == "install" for c in rig.adb.calls)


async def test_install_redirect_loop(rig: Rig) -> None:
    await in_session(rig)
    serve(rig, "https://loop.example/a", status=302, headers={"location": "/a"})
    result = await rig.phone.perform(action(action="install_apk", url="https://loop.example/a"))
    assert_failed(result, ActionError.INSTALL_FAILED)
    assert "redirects" in (result.error or "")


@pytest.mark.parametrize(
    ("body", "status", "headers", "needle"),
    [
        (APK, 404, None, "HTTP 404"),
        (b"<html>nope</html>", 200, None, "not an APK"),
        (APK, 200, {"content-length": "999999"}, "larger than"),
        (APK + b"\x00" * 5000, 200, None, "larger than"),
    ],
)
async def test_install_download_failures(rig: Rig, body: bytes, status: int, headers: dict[str, str] | None,
                                         needle: str) -> None:
    await in_session(rig)
    url = "https://apps.example/bad.apk"
    if headers and "content-length" in headers:
        rig.host.routes[url] = lambda request: httpx.Response(
            200, headers=headers, stream=httpx.ByteStream(body))
    else:
        serve(rig, url, body=body, status=status)
    result = await rig.phone.perform(action(action="install_apk", url=url))
    assert_failed(result, ActionError.INSTALL_FAILED)
    assert needle in (result.error or "")
    assert not any(c[0] == "install" for c in rig.adb.calls)


async def test_install_network_error(rig: Rig) -> None:
    await in_session(rig)

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    rig.host.routes["https://apps.example/app.apk"] = broken
    result = await rig.phone.perform(action(action="install_apk", url="https://apps.example/app.apk"))
    assert_failed(result, ActionError.INSTALL_FAILED)
    assert "ConnectError" in (result.error or "")


async def test_install_failure_reason(rig: Rig) -> None:
    await in_session(rig)
    serve(rig, "https://apps.example/app.apk")
    rig.adb.on(lambda a: a[0] == "install",
               fail("adb: failed to install /tmp/x.apk: Failure [INSTALL_FAILED_VERSION_DOWNGRADE]"))
    result = await rig.phone.perform(action(action="install_apk", url="https://apps.example/app.apk"))
    assert_failed(result, ActionError.INSTALL_FAILED)
    assert result.error == "INSTALL_FAILED_VERSION_DOWNGRADE"
    rig.adb.on(lambda a: a[0] == "install", fail("adb: connect error for write: closed"))
    result = await rig.phone.perform(action(action="install_apk", url="https://apps.example/app.apk"))
    assert_failed(result, ActionError.INSTALL_FAILED)


# ------------------------------------------------------------------ timeouts, errors, concurrency


async def test_action_deadline_maps_to_timeout(rig: Rig) -> None:
    await in_session(rig)

    async def hang(args: list[str]) -> AdbResult:
        await asyncio.sleep(30)
        return ok()

    rig.adb.on_shell("input", hang)
    loop = asyncio.get_running_loop()
    started = loop.time()
    result = await rig.phone.perform(action(action="tap", x=1, y=1))
    assert_failed(result, ActionError.TIMEOUT)
    assert loop.time() - started < 5 and 1500 <= result.latency_ms < 5000


async def test_caller_deadline_overrides_the_default(rig: Rig) -> None:
    await in_session(rig)

    async def slow(args: list[str]) -> AdbResult:
        await asyncio.sleep(0.4)
        return ok()

    rig.adb.on_shell("input", slow)
    started = asyncio.get_running_loop().time()
    result = await rig.phone.perform(action(action="tap", x=1, y=1), timeout_s=0.1)
    assert_failed(result, ActionError.TIMEOUT)
    assert "0.1 s" in (result.error or "") and asyncio.get_running_loop().time() - started < 0.35
    assert (await rig.phone.perform(action(action="tap", x=1, y=1), timeout_s=1.5)).ok
    assert_failed(await rig.phone.perform(action(action="tap", x=1, y=1), timeout_s=0), ActionError.TIMEOUT)


def test_action_deadline_defaults() -> None:
    tap, install = action(action="tap", x=1, y=1), action(action="install_apk", url="https://a.example/x.apk")
    assert action_deadline_s(tap, None, 15.0) == 15.0
    assert action_deadline_s(install, None, 15.0) == 300.0
    assert action_deadline_s(action(action="list_elements"), None, 2.0) == 15.0
    assert action_deadline_s(install, 4.5, 15.0) == 4.5  # the caller's deadline wins
    assert action_deadline_s(tap, -1, 15.0) == 0.0


async def test_unreachable_device_is_device_error(rig: Rig) -> None:
    await in_session(rig)
    rig.adb.on_shell("input", fail(f"error: device '{SERIAL}' not found"))
    result = await rig.phone.perform(action(action="tap", x=1, y=1))
    assert_failed(result, ActionError.DEVICE_ERROR)
    rig.adb.on_shell("input", fail("java.lang.SecurityException: Injecting to another application"))
    assert_failed(await rig.phone.perform(action(action="tap", x=1, y=1)), ActionError.DEVICE_ERROR)


async def test_agent_failure_during_check_is_device_error(rig: Rig) -> None:
    await in_session(rig)

    async def slow_status(args: dict[str, Any]) -> dict[str, Any]:
        await asyncio.sleep(30)
        return {}

    rig.agent.overrides["status"] = slow_status
    result = await rig.phone.perform(action(action="tap", x=1, y=1))
    assert_failed(result, ActionError.TIMEOUT)


async def test_long_action_does_not_block_keys_or_ticks(rig: Rig) -> None:
    await in_session(rig)
    release = asyncio.Event()

    async def slow_capture(args: list[str]) -> AdbResult:
        await release.wait()
        return ok(raw_screencap(10, 20))

    rig.adb.on_exec_out("screencap", slow_capture)
    shot = asyncio.create_task(rig.phone.perform(action(action="screenshot")))
    await asyncio.sleep(0.05)
    sig = await asyncio.wait_for(rig.phone.sign_nonce("02" * 32, VALIDATOR), 1.0)
    tick = await asyncio.wait_for(rig.phone.tick(LEASE_ID, 1), 1.0)
    health = await asyncio.wait_for(rig.phone.health(), 1.0)
    assert sig and tick.body.kind is ReceiptKind.TICK and health.open_lease_id == LEASE_ID
    assert not shot.done()
    release.set()
    assert (await shot).ok
