"""Adb wrapper: argv construction, quoting, state and forward parsing, error mapping and the subprocess runner."""

from __future__ import annotations

import asyncio
import shlex
import sys
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.phones.adbtool import (
    Adb,
    AdbDeviceGoneError,
    AdbError,
    AdbTimeoutError,
    DeviceState,
    quote_command,
    subprocess_runner,
)
from spare.phones.transport import PhoneError
from tests.fixtures.phones.fakes import SERIAL, FakeAdb, fail, ok

APK_PATH = "renter.apk"


@pytest.fixture
def fake() -> FakeAdb:
    return FakeAdb()


@pytest.fixture
def adb(fake: FakeAdb) -> Adb:
    return Adb(SERIAL, runner=fake, default_timeout_s=3.0)


async def test_run_targets_serial_and_passes_timeout(adb: Adb, fake: FakeAdb) -> None:
    fake.on(lambda a: a == ["version"], ok("Android Debug Bridge\n"))
    result = await adb.run("version", timeout_s=1.5)
    assert result.text.startswith("Android Debug Bridge")
    assert fake.calls[-1] == ["version"] and fake.timeouts[-1] == 1.5
    await adb.run("version")
    assert fake.timeouts[-1] == 3.0


async def test_shell_quotes_every_argument(adb: Adb, fake: FakeAdb) -> None:
    fake.on_shell("input", ok())
    await adb.shell(["input", "text", "a b'c;$(reboot)"])
    assert fake.calls[-1] == ["shell", "input text 'a b'\"'\"'c;$(reboot)'"]
    assert shlex.split(fake.calls[-1][1]) == ["input", "text", "a b'c;$(reboot)"]


async def test_shell_script_chains_with_and(adb: Adb, fake: FakeAdb) -> None:
    fake.on_shell("input", ok())
    await adb.shell_script([["input", "tap", "1", "2"], ["input", "text", "x y"]])
    assert fake.calls[-1] == ["shell", "input tap 1 2 && input text 'x y'"]
    with pytest.raises(ValueError):
        await adb.shell_script([])
    with pytest.raises(ValueError):
        quote_command([])


async def test_exec_out_returns_bytes(adb: Adb, fake: FakeAdb) -> None:
    fake.on_exec_out("screencap", ok(b"\x00\xff\x10"))
    assert await adb.exec_out(["screencap"]) == b"\x00\xff\x10"
    assert fake.calls[-1] == ["exec-out", "screencap"]


async def test_getprop_strips(adb: Adb) -> None:
    assert await adb.getprop("ro.product.cpu.abi") == "arm64-v8a"


async def test_nonzero_exit_raises_with_redacted_serial(adb: Adb, fake: FakeAdb) -> None:
    fake.on_shell("pm", fail("Error: unknown option"))
    with pytest.raises(AdbError) as err:
        await adb.shell(["pm", "list"])
    assert not isinstance(err.value, AdbDeviceGoneError)
    assert err.value.returncode == 1 and "adb shell pm" in str(err.value)
    fake.on_shell("input", fail(f"error: device '{SERIAL}' not found"))
    with pytest.raises(AdbDeviceGoneError) as gone:
        await adb.shell(["input", "tap", "1", "1"])
    assert SERIAL not in str(gone.value) and SERIAL not in gone.value.stderr
    result = await adb.shell(["pm", "list"], check=False)
    assert result.returncode == 1 and result.error_text == "Error: unknown option"


def test_adb_errors_are_phone_errors() -> None:
    """Callers that handle transport failures (``PhoneError``) also handle adb failures."""
    for cls in (AdbError, AdbDeviceGoneError, AdbTimeoutError):
        assert issubclass(cls, PhoneError) and issubclass(cls, RuntimeError)
    assert issubclass(AdbTimeoutError, TimeoutError)


@pytest.mark.parametrize(
    ("result", "state"),
    [
        (ok("device\n"), DeviceState.DEVICE),
        (ok("bootloader\n"), DeviceState.BOOTLOADER),
        (ok("weird\n"), DeviceState.UNKNOWN),
        (fail("error: device offline"), DeviceState.OFFLINE),
        (fail("error: device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is not set"), DeviceState.UNAUTHORIZED),
        (fail(f"error: device '{SERIAL}' not found"), DeviceState.MISSING),
    ],
)
async def test_get_state(adb: Adb, fake: FakeAdb, result: object, state: DeviceState) -> None:
    fake.on(lambda a: a == ["get-state"], result)  # type: ignore[arg-type]
    assert await adb.get_state() is state


async def test_forward_parses_port_and_remove_is_tolerant(adb: Adb, fake: FakeAdb) -> None:
    port = await adb.forward("localabstract:spare-agent")
    assert port == fake.forward_port
    assert fake.calls[-1] == ["forward", "tcp:0", "localabstract:spare-agent"]
    await adb.remove_forward(port)
    assert fake.calls[-1] == ["forward", "--remove", f"tcp:{port}"]
    assert not fake.forwards
    await adb.remove_forward(port)  # already gone: logged, not raised


@pytest.mark.parametrize("stdout", ["", "garbage\n", "0\n", "70000\n"])
async def test_forward_rejects_bad_port(adb: Adb, fake: FakeAdb, stdout: str) -> None:
    fake.on(lambda a: a[:2] == ["forward", "tcp:0"], ok(stdout))
    with pytest.raises(AdbError):
        await adb.forward("localabstract:spare-agent")


async def test_install_arguments(adb: Adb, fake: FakeAdb) -> None:
    fake.on(lambda a: a[0] == "install", ok("Success\n"))
    await adb.install(APK_PATH, user=11, timeout_s=300)
    assert fake.calls[-1] == ["install", "-r", "--user", "11", APK_PATH]
    assert fake.timeouts[-1] == 300
    fake.on(lambda a: a[0] == "install", fail("adb: failed to install: Failure [INSTALL_FAILED_X]"))
    result = await adb.install(APK_PATH)
    assert fake.calls[-1] == ["install", "-r", APK_PATH] and result.returncode == 1


def test_constructor_validation() -> None:
    for bad in ("", "-s", "a b"):
        with pytest.raises(ValueError):
            Adb(bad)
    with pytest.raises(ValueError):
        Adb(SERIAL, default_timeout_s=0)


@given(argv=st.lists(st.text(alphabet=st.characters(blacklist_characters="\x00", blacklist_categories=("Cs",))),
                     min_size=1, max_size=6))
def test_quote_command_round_trips(argv: list[str]) -> None:
    assert shlex.split(quote_command(argv)) == argv


# ------------------------------------------------------------------ real subprocesses


async def test_subprocess_runner_collects_output() -> None:
    code = "import sys; sys.stdout.write('out'); sys.stderr.write('err'); sys.exit(3)"
    result = await subprocess_runner([sys.executable, "-c", code], timeout_s=20)
    assert (result.returncode, result.stdout, result.stderr) == (3, b"out", b"err")


async def test_subprocess_runner_kills_on_timeout() -> None:
    started = time.monotonic()
    with pytest.raises(AdbTimeoutError) as err:
        await subprocess_runner([sys.executable, "-c", "import time; time.sleep(30)", "-s", SERIAL], timeout_s=0.3)
    assert time.monotonic() - started < 10
    assert isinstance(err.value, TimeoutError)


async def test_subprocess_runner_kills_on_cancel() -> None:
    task = asyncio.create_task(subprocess_runner([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=60))
    await asyncio.sleep(0.3)
    started = time.monotonic()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert time.monotonic() - started < 10
