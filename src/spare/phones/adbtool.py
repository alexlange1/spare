"""Async wrapper around the ``adb`` command-line client, always targeting one device serial.

Every call is a separate ``adb`` subprocess with its own timeout, so a slow call (``install``, ``uiautomator
dump``) never blocks a quick one. Remote shell commands are built from argument lists and quoted with POSIX
single quotes, which Android's ``sh`` (mksh/toybox) understands, so renter-supplied strings can never break
out into the shell. The subprocess runner is injectable for tests.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from .transport import PhoneError

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 15.0
_GONE_MARKERS = ("not found", "device offline", "no devices/emulators found", "unauthorized", "device still")


class AdbError(PhoneError):
    """An adb invocation failed (non-zero exit, or output that signals failure). A transport failure, so a
    :class:`~spare.phones.transport.PhoneError` (and still a ``RuntimeError``)."""

    def __init__(self, message: str, *, returncode: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class AdbTimeoutError(AdbError, TimeoutError):
    """The adb invocation did not finish before its deadline and was killed."""


class AdbDeviceGoneError(AdbError):
    """adb cannot reach the device (missing, offline or unauthorized)."""


class DeviceState(str, Enum):  # noqa: UP042 - keeps str() and format() of the members unchanged
    """``adb get-state`` values, plus MISSING when adb does not know the serial."""

    DEVICE = "device"
    OFFLINE = "offline"
    UNAUTHORIZED = "unauthorized"
    BOOTLOADER = "bootloader"
    RECOVERY = "recovery"
    SIDELOAD = "sideload"
    MISSING = "missing"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AdbResult:
    """Exit status and raw output of one adb invocation."""

    returncode: int
    stdout: bytes
    stderr: bytes

    @property
    def text(self) -> str:
        """stdout decoded as UTF-8 (invalid bytes replaced)."""
        return self.stdout.decode("utf-8", errors="replace")

    @property
    def error_text(self) -> str:
        """stderr decoded as UTF-8 (invalid bytes replaced), stripped."""
        return self.stderr.decode("utf-8", errors="replace").strip()


class CommandRunner(Protocol):
    """Runs one command line and returns its result; raises :class:`AdbTimeoutError` on timeout."""

    async def __call__(self, argv: Sequence[str], *, timeout_s: float) -> AdbResult: ...


async def subprocess_runner(argv: Sequence[str], *, timeout_s: float) -> AdbResult:
    """Default :class:`CommandRunner`: an asyncio subprocess, killed on timeout or cancellation."""
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout_s)
    except TimeoutError as exc:
        raise AdbTimeoutError(f"{_describe(argv)} timed out after {timeout_s:g} s") from exc
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
    return AdbResult(returncode=proc.returncode or 0, stdout=stdout, stderr=stderr)


def quote_command(argv: Sequence[str]) -> str:
    """Join ``argv`` into one remote shell command line with every argument single-quoted as needed."""
    if not argv:
        raise ValueError("empty command")
    return " ".join(shlex.quote(arg) for arg in argv)


def _describe(argv: Sequence[str]) -> str:
    """Short description of ``adb -s <serial> <sub> ...`` for logs and errors: the subcommand and, for remote
    commands, the remote program. Never the serial (it is usually the hardware serial number) and never the
    remaining arguments (they may hold renter text)."""
    if len(argv) < 4:
        return "adb"
    sub = argv[3]
    if sub in ("shell", "exec-out") and len(argv) > 4:
        return f"adb {sub} {argv[4].split(' ', 1)[0]}"
    return f"adb {sub}"


class Adb:
    """adb client bound to one device serial. Error messages never contain the serial."""

    def __init__(self, serial: str, *, adb_path: str = "adb", default_timeout_s: float = DEFAULT_TIMEOUT_S,
                 runner: CommandRunner | None = None) -> None:
        if not serial or serial.startswith("-") or any(c.isspace() for c in serial):
            raise ValueError("invalid adb serial")
        if default_timeout_s <= 0:
            raise ValueError("default_timeout_s must be > 0")
        self.serial = serial
        self._adb_path = adb_path
        self._default_timeout_s = default_timeout_s
        self._runner: CommandRunner = runner or subprocess_runner

    async def run(self, *args: str, timeout_s: float | None = None, check: bool = True) -> AdbResult:
        """Run ``adb -s <serial> <args...>``.

        With ``check`` a non-zero exit raises :class:`AdbError` (:class:`AdbDeviceGoneError` when adb cannot
        reach the device)."""
        argv = [self._adb_path, "-s", self.serial, *args]
        result = await self._runner(argv, timeout_s=timeout_s if timeout_s is not None else self._default_timeout_s)
        if check and result.returncode != 0:
            raise self._error(argv, result)
        return result

    def _error(self, argv: Sequence[str], result: AdbResult) -> AdbError:
        detail = (result.error_text or result.text.strip()).replace(self.serial, "<serial>")[:300]
        message = f"{_describe(argv)} exited {result.returncode}: {detail}"
        if any(marker in detail for marker in _GONE_MARKERS) and detail.startswith(("error:", "adb: ")):
            return AdbDeviceGoneError(message, returncode=result.returncode, stderr=detail)
        return AdbError(message, returncode=result.returncode, stderr=detail)

    async def shell(self, argv: Sequence[str], *, timeout_s: float | None = None, check: bool = True) -> AdbResult:
        """Run one remote command (``adb shell``) built from an argument list; each argument is quoted."""
        return await self.run("shell", quote_command(argv), timeout_s=timeout_s, check=check)

    async def shell_script(self, commands: Sequence[Sequence[str]], *, timeout_s: float | None = None,
                           check: bool = True) -> AdbResult:
        """Run several remote commands in one ``adb shell`` call, chained with ``&&`` (stops at a failure)."""
        if not commands:
            raise ValueError("no commands")
        script = " && ".join(quote_command(cmd) for cmd in commands)
        return await self.run("shell", script, timeout_s=timeout_s, check=check)

    async def exec_out(self, argv: Sequence[str], *, timeout_s: float | None = None) -> bytes:
        """Run a remote command with ``adb exec-out`` (binary-safe stdout, no pty)."""
        result = await self.run("exec-out", quote_command(argv), timeout_s=timeout_s)
        return result.stdout

    async def getprop(self, name: str, *, timeout_s: float | None = None) -> str:
        """Value of a system property (empty string when unset)."""
        result = await self.shell(["getprop", name], timeout_s=timeout_s)
        return result.text.strip()

    async def get_state(self, *, timeout_s: float | None = None) -> DeviceState:
        """Connection state of the device as adb sees it. Never raises for a missing device."""
        result = await self.run("get-state", timeout_s=timeout_s, check=False)
        if result.returncode == 0:
            word = result.text.strip()
            try:
                return DeviceState(word)
            except ValueError:
                return DeviceState.UNKNOWN
        detail = result.error_text
        if "offline" in detail:
            return DeviceState.OFFLINE
        if "unauthorized" in detail:
            return DeviceState.UNAUTHORIZED
        return DeviceState.MISSING

    async def forward(self, remote: str, *, timeout_s: float | None = None) -> int:
        """``adb forward tcp:0 <remote>``: let adb pick a free local port and return it."""
        result = await self.run("forward", "tcp:0", remote, timeout_s=timeout_s)
        text = result.text.strip()
        try:
            port = int(text.splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise AdbError(f"adb forward printed no port: {text[:100]!r}") from exc
        if not 0 < port < 65536:
            raise AdbError(f"adb forward printed an invalid port {port}")
        return port

    async def remove_forward(self, local_port: int, *, timeout_s: float | None = None) -> None:
        """Remove the forward on ``tcp:<local_port>``. A forward that is already gone is not an error."""
        result = await self.run("forward", "--remove", f"tcp:{local_port}", timeout_s=timeout_s, check=False)
        if result.returncode != 0:
            log.debug("adb forward --remove tcp:%d: %s", local_port, result.error_text[:200])

    async def install(self, apk_path: str, *, user: int | None = None, timeout_s: float | None = None) -> AdbResult:
        """``adb install -r [--user N] <apk>``. Returns the result unchecked: install failures are reported
        in the output (``Failure [INSTALL_FAILED_...]``) and the caller maps them."""
        args = ["install", "-r"]
        if user is not None:
            args += ["--user", str(user)]
        return await self.run(*args, apk_path, timeout_s=timeout_s, check=False)
