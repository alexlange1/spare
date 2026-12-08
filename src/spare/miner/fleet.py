"""The host's phones: loading, enrollment, announcements and health (docs/ARCHITECTURE.md §8).

Each phone sits behind a :class:`~spare.phones.transport.PhoneTransport`. :class:`Fleet` opens every phone,
enrolls ``K_id`` for the miner hotkey (the key persists in the phone; a re-run returns the same chain, hence the
same ``device_pub``), reads the spec, and announces enrolled phones. A health loop polls every phone, notices
reboots (a new ``boot_id``; the spec is read again, since OTA updates install with a reboot), lost and returning
phones, retries enrollment of phones that were offline at start, and ends stray sessions a phone reports but the
host does not own.

Phones the agent reports as unsuitable are refused, never enrolled: not device owner, headless system user,
or no multi-user support (a lease runs in a throwaway secondary user).

Identity pins (DT-9): an adb phone's agent socket name can be taken by any app while the agent is down, so after a
host restart the first answer is not trusted to name the phone's identity. For a :class:`PinnedTransport` the host
keeps the ``device_pub`` it first enrolled (:class:`IdentityPins`, keyed by :attr:`PinnedTransport.pin_key`, the
SHA-256 of the serial) and hands it to the transport before asking for the chain, so a peer with another identity
is refused and the phone stays pending until its agent answers. Only the operator replaces a pin (``reenroll``, e.g.
after a factory reset gave the phone a new ``K_id``).

Concurrency: :attr:`ManagedPhone.action_lock` serializes ``perform``, ``start_session`` and ``end_session`` per
phone, as the transport contract requires; everything else may run alongside.

Nonces: one validator may have one nonce signed by a phone at a time, and at most
:data:`~spare.protocol.hub.NONCES_PER_PROBE_INTERVAL` per probe interval (a token bucket per validator and phone),
whichever path the request came by (probe link, gateway hub, public endpoint). Requests beyond that are answered
``busy`` or ``rate_limited`` without touching the phone, so one validator cannot starve the phone's signer, its
receipts or other validators' probes. The admission (:meth:`Fleet.admit_nonce`) never waits, so a link can refuse a
request inline and start a signing task only for an admitted one (:meth:`Fleet.sign_nonce`).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, runtime_checkable

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..net.ratelimit import TokenBucket
from ..phones.agent_client import AgentClientError
from ..phones.transport import PhoneCapabilities, PhoneError, PhoneHealth, PhoneTransport
from ..protocol.attest import device_pub_from_spki
from ..protocol.common import b64e
from ..protocol.devices import DeviceAnnouncement, DeviceSpec, DeviceStatus, HostInfo
from ..protocol.hub import NONCES_PER_PROBE_INTERVAL, NonceSigned, SignNonce

log = logging.getLogger(__name__)

#: Consecutive failed health checks before a phone counts as lost.
LOST_AFTER_FAILURES = 2
NONCE_UNKNOWN_DEVICE = "unknown_device"
NONCE_OFFLINE = "device_offline"
NONCE_BUSY = "busy"  # this validator's previous nonce for the phone is still being signed
NONCE_RATE_LIMITED = "rate_limited"  # this validator asked the phone for too many nonces


class PhoneState(StrEnum):
    PENDING = "pending"  # not enrolled yet (offline at start, or enrollment failed)
    READY = "ready"  # enrolled and online
    LOST = "lost"  # enrolled, currently unreachable
    REFUSED = "refused"  # unsuitable phone, never enrolled


class PhoneEventKind(StrEnum):
    ENROLLED = "enrolled"  # first enrollment in this process
    REBOOTED = "rebooted"  # boot_id changed (any open session is gone)
    LOST = "lost"
    BACK = "back"
    STATUS = "status"  # announcement status changed (leased / available)
    GONE = "gone"  # a device_pub is no longer served by this host (``device_pub`` names it)


@dataclass(frozen=True)
class PhoneEvent:
    kind: PhoneEventKind
    phone: ManagedPhone
    device_pub: str | None = None  # for GONE: the identity that went away


PhoneListener = Callable[[PhoneEvent], Awaitable[None]]


class EnrollmentRefused(PhoneError):
    """The phone cannot host Spare leases (the reason is safe to log and show)."""


@runtime_checkable
class PinnedTransport(Protocol):
    """A transport whose identity answer may come from an impostor until its identity is pinned (an adb phone)."""

    @property
    def pin_key(self) -> str:
        """A stable key for the phone that does not reveal it (e.g. the SHA-256 hex of its serial)."""
        ...

    def expect_identity(self, device_pub: str) -> None:
        """Refuse identity chains of any other ``device_pub`` from now on."""
        ...


class IdentityPins(Protocol):
    """Where the host keeps each pinned phone's first enrolled identity (the miner store)."""

    async def pinned_identity(self, pin_key: str) -> str | None: ...

    async def pin_identity(self, pin_key: str, device_pub: str, pinned_ms: int) -> None: ...

    async def forget_identity(self, pin_key: str) -> bool: ...


def device_pub_of_chain(identity_chain: Sequence[bytes]) -> str:
    """``device_pub`` of a ``K_id`` chain: SHA256(tag || SPKI of the leaf certificate)."""
    if not identity_chain:
        raise PhoneError("empty identity chain")
    try:
        leaf = x509.load_der_x509_certificate(identity_chain[0])
    except ValueError as exc:
        raise PhoneError("identity chain leaf is not a DER certificate") from exc
    spki = leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return device_pub_from_spki(spki)


def nonce_refused(req: SignNonce, error: str) -> NonceSigned:
    """The answer to a nonce request the phone was not asked to sign."""
    return NonceSigned(req_id=req.req_id, device_pub=req.device_pub, nonce=req.nonce, error=error)


def check_capabilities(caps: PhoneCapabilities) -> None:
    """Refuse phones that cannot run leases. ``extra`` may carry the agent hello's ``headless_system_user`` and
    ``multi_user`` flags as ``"true"``/``"false"``.

    Raises:
        EnrollmentRefused: not device owner, headless system user mode, or no multi-user support.
    """
    if not caps.device_owner:
        raise EnrollmentRefused("the agent is not device owner")
    if caps.extra.get("headless_system_user", "false").lower() == "true":
        raise EnrollmentRefused("headless system user mode is not supported")
    if caps.extra.get("multi_user", "true").lower() == "false":
        raise EnrollmentRefused("the phone does not support multiple users")


@dataclass
class ManagedPhone:
    """One phone as the host manages it. ``label`` is a local, non-identifying name (never the serial)."""

    transport: PhoneTransport
    label: str
    state: PhoneState = PhoneState.PENDING
    device_pub: str | None = None
    identity_chain: list[bytes] = field(default_factory=list)
    spec: DeviceSpec | None = None
    boot_id: str = ""
    health: PhoneHealth | None = None
    lease_id: str | None = None  # set by the session manager while a lease runs
    refused_reason: str | None = None
    failures: int = 0
    action_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    @property
    def enrolled(self) -> bool:
        return self.device_pub is not None and self.spec is not None

    @property
    def online(self) -> bool:
        return self.state is PhoneState.READY

    @property
    def status(self) -> DeviceStatus:
        if not self.online:
            return DeviceStatus.OFFLINE
        return DeviceStatus.LEASED if self.lease_id else DeviceStatus.AVAILABLE

    def announcement(self, host: HostInfo) -> DeviceAnnouncement:
        """The phone's ``DeviceAnnouncement`` (only for enrolled phones)."""
        if self.device_pub is None or self.spec is None:
            raise PhoneError(f"{self.label} is not enrolled")
        return DeviceAnnouncement(device_pub=self.device_pub, spec=self.spec, host=host, status=self.status,
                                  identity_chain=[b64e(cert) for cert in self.identity_chain])


class Fleet:
    """All phones of one host."""

    def __init__(self, transports: Sequence[PhoneTransport], *, miner_hotkey: str, host: HostInfo,
                 health_interval_s: float = 2.0, health_timeout_s: float = 10.0,
                 enroll_timeout_s: float = 120.0, probe_interval_s: float = 1.0, pins: IdentityPins | None = None,
                 reenroll: Collection[str] = ()) -> None:
        """``pins`` keeps the identity of every :class:`PinnedTransport` (None: nothing is pinned); ``reenroll``
        names transports (``transport_id``) whose pin :meth:`start` forgets, so they enroll whatever identity they
        report now."""
        self._phones = [ManagedPhone(transport=t, label=f"phone-{i}") for i, t in enumerate(transports)]
        self._miner_hotkey = miner_hotkey
        self._host = host
        self._health_interval_s = health_interval_s
        self._health_timeout_s = health_timeout_s
        self._enroll_timeout_s = enroll_timeout_s
        self._pins = pins
        self._reenroll = frozenset(reenroll)
        self._listeners: list[PhoneListener] = []
        self._nonce_bucket = TokenBucket(NONCES_PER_PROBE_INTERVAL / probe_interval_s, NONCES_PER_PROBE_INTERVAL)
        self._nonces_signing: set[tuple[str, str]] = set()  # (validator hotkey, device_pub) being signed now

    # ------------------------------------------------------------------ views

    @property
    def host_info(self) -> HostInfo:
        return self._host

    @property
    def phones(self) -> tuple[ManagedPhone, ...]:
        return tuple(self._phones)

    def enrolled(self) -> list[ManagedPhone]:
        return [p for p in self._phones if p.enrolled and p.state is not PhoneState.REFUSED]

    def ready(self) -> list[ManagedPhone]:
        return [p for p in self._phones if p.enrolled and p.online]

    def by_pub(self, device_pub: str) -> ManagedPhone | None:
        for phone in self._phones:
            if phone.device_pub == device_pub:
                return phone
        return None

    def announcements(self) -> list[DeviceAnnouncement]:
        """Announcements of every enrolled phone (offline ones with status ``offline``)."""
        return [p.announcement(self._host) for p in self.enrolled()]

    def add_listener(self, listener: PhoneListener) -> None:
        self._listeners.append(listener)

    async def emit(self, kind: PhoneEventKind, phone: ManagedPhone, *, device_pub: str | None = None) -> None:
        """Tell every listener; a failing listener is logged and does not stop the others."""
        event = PhoneEvent(kind, phone, device_pub)
        for listener in list(self._listeners):
            try:
                await listener(event)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("phone listener failed", extra={"event": "phone_listener_error",
                                                               "device_pub": phone.device_pub})

    # ------------------------------------------------------------------ enrollment

    async def start(self) -> None:
        """Open and enroll every phone concurrently (after forgetting the pins of the phones to re-enroll). Phones
        that fail stay PENDING and are retried by :meth:`run_health`."""
        for phone in self._phones:
            transport = phone.transport
            if (self._pins is not None and isinstance(transport, PinnedTransport)
                    and transport.transport_id in self._reenroll
                    and await self._pins.forget_identity(transport.pin_key)):
                log.warning("%s re-enrolls: its pinned identity is forgotten", phone.label,
                            extra={"event": "phone_identity_forgotten"})
        await asyncio.gather(*(self._try_enroll(p) for p in self._phones))
        log.info("fleet ready: %d of %d phones enrolled", len(self.ready()), len(self._phones),
                 extra={"event": "fleet_started"})

    async def _try_enroll(self, phone: ManagedPhone) -> None:
        try:
            async with asyncio.timeout(self._enroll_timeout_s):
                await self._enroll(phone)
        except EnrollmentRefused as exc:
            phone.state = PhoneState.REFUSED
            phone.refused_reason = str(exc)
            log.warning("%s refused: %s", phone.label, exc, extra={"event": "phone_refused", "reason": str(exc)})
            with contextlib.suppress(Exception):
                await phone.transport.close()
        except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
            phone.failures += 1
            log.warning("%s enrollment failed: %s", phone.label, type(exc).__name__,
                        extra={"event": "phone_enroll_failed", "reason": type(exc).__name__})

    async def _enroll(self, phone: ManagedPhone) -> None:
        transport = phone.transport
        await transport.open()
        check_capabilities(await transport.capabilities())
        spec = await transport.spec()
        pinned: str | None = None
        if self._pins is not None and isinstance(transport, PinnedTransport):
            pinned = await self._pins.pinned_identity(transport.pin_key)
            if pinned is not None:
                transport.expect_identity(pinned)  # an impostor's chain is refused: the phone stays pending
        chain = await transport.identity_chain(self._miner_hotkey)
        device_pub = device_pub_of_chain(chain)
        old_pub = phone.device_pub
        if old_pub is not None and old_pub != device_pub:
            log.warning("%s has a new identity key", phone.label, extra={"event": "phone_identity_changed",
                                                                         "device_pub": device_pub})
        other = self.by_pub(device_pub)
        if other is not None and other is not phone:
            raise EnrollmentRefused("two phones report the same identity key")
        health = await transport.health()
        if pinned is None and self._pins is not None and isinstance(transport, PinnedTransport):
            await self._pins.pin_identity(transport.pin_key, device_pub, time.time_ns() // 1_000_000)
            transport.expect_identity(device_pub)
            log.info("%s identity pinned", phone.label, extra={"event": "phone_identity_pinned",
                                                               "device_pub": device_pub})
        first = old_pub != device_pub
        phone.device_pub, phone.identity_chain, phone.spec = device_pub, list(chain), spec
        phone.health, phone.boot_id = health, health.boot_id
        phone.failures = 0
        phone.state = PhoneState.READY if health.online else PhoneState.LOST
        log.info("%s enrolled", phone.label, extra={"event": "phone_enrolled", "device_pub": device_pub,
                                                    "model": spec.model_slug})
        if old_pub is not None and old_pub != device_pub:
            await self.emit(PhoneEventKind.GONE, phone, device_pub=old_pub)
        if first:
            await self.emit(PhoneEventKind.ENROLLED, phone)

    # ------------------------------------------------------------------ health

    async def run_health(self) -> None:
        """Poll every phone forever (cancel to stop)."""
        while True:
            await asyncio.sleep(self._health_interval_s)
            await self.check_all()

    async def check_all(self) -> None:
        """One health round over every phone (concurrently)."""
        await asyncio.gather(*(self.check(p) for p in self._phones))

    async def check(self, phone: ManagedPhone) -> None:
        """One health check: enroll pending phones, track boot ids, lost and returning phones."""
        if phone.state is PhoneState.REFUSED:
            return
        if not phone.enrolled:
            await self._try_enroll(phone)
            return
        try:
            async with asyncio.timeout(self._health_timeout_s):
                health = await phone.transport.health()
        except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
            health = PhoneHealth(online=False, boot_id=phone.boot_id, detail=type(exc).__name__)
        phone.health = health
        if not health.online:
            phone.failures += 1
            if phone.state is PhoneState.READY and phone.failures >= LOST_AFTER_FAILURES:
                phone.state = PhoneState.LOST
                log.warning("%s lost", phone.label, extra={"event": "phone_lost", "device_pub": phone.device_pub})
                await self.emit(PhoneEventKind.LOST, phone)
            return
        phone.failures = 0
        rebooted = bool(phone.boot_id) and health.boot_id != phone.boot_id
        phone.boot_id = health.boot_id
        if rebooted:
            log.warning("%s rebooted", phone.label, extra={"event": "phone_rebooted", "device_pub": phone.device_pub})
            await self._refresh_spec(phone)
            await self.emit(PhoneEventKind.REBOOTED, phone)
        if phone.state is PhoneState.LOST:
            phone.state = PhoneState.READY
            log.info("%s is back", phone.label, extra={"event": "phone_back", "device_pub": phone.device_pub})
            await self.emit(PhoneEventKind.BACK, phone)
        await self._end_stray_session(phone, health)

    async def _refresh_spec(self, phone: ManagedPhone) -> None:
        """Read the spec again after a reboot (a new patch level or Android release after an OTA update), so the
        next announcement carries it. The old spec stays if the phone cannot tell right now."""
        try:
            async with asyncio.timeout(self._health_timeout_s):
                spec = await phone.transport.spec()
        except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
            log.warning("%s spec not re-read: %s", phone.label, type(exc).__name__)
            return
        if spec != phone.spec:
            log.info("%s reports a new spec", phone.label, extra={"event": "phone_spec_changed",
                                                                  "device_pub": phone.device_pub})
            phone.spec = spec

    async def _end_stray_session(self, phone: ManagedPhone, health: PhoneHealth) -> None:
        """End a session the phone reports but the host does not run (e.g. left over from a crash)."""
        stray = health.open_lease_id
        if stray is None or stray == phone.lease_id or phone.action_lock.locked():
            return
        async with phone.action_lock:
            if phone.lease_id == stray:  # a lease started meanwhile
                return
            try:
                await phone.transport.end_session(stray)
            except (PhoneError, AgentClientError, OSError) as exc:
                log.warning("%s could not end a stray session: %s", phone.label, type(exc).__name__)
                return
        log.warning("%s ended a stray session", phone.label, extra={"event": "stray_session_ended",
                                                                     "lease_id": stray})

    def admit_nonce(self, req: SignNonce) -> str | None:
        """Admit a validator's nonce request without waiting: None when the phone may sign it now, else the refusal
        (unknown or offline phone, this validator's previous nonce for it still signing, its budget spent; see the
        module docstring). An admitted request has taken one of the validator's tokens for the phone and holds its
        signing slot until :meth:`release_nonce`; :meth:`sign_nonce` has the phone sign it."""
        phone = self.by_pub(req.device_pub)
        key = (req.validator_hotkey, req.device_pub)
        if phone is None or not phone.enrolled:
            return NONCE_UNKNOWN_DEVICE
        if not phone.online:
            return NONCE_OFFLINE
        if key in self._nonces_signing:
            return NONCE_BUSY
        if not self._nonce_bucket.allow(f"{req.validator_hotkey}|{req.device_pub}"):
            return NONCE_RATE_LIMITED
        self._nonces_signing.add(key)
        return None

    def release_nonce(self, req: SignNonce) -> None:
        """Give back the signing slot an admitted request holds (exactly once per admission)."""
        self._nonces_signing.discard((req.validator_hotkey, req.device_pub))

    async def sign_nonce(self, req: SignNonce, timeout_s: float) -> NonceSigned:
        """Have the phone sign an admitted request's liveness nonce (built on the phone); errors become ``error``."""
        phone = self.by_pub(req.device_pub)
        signature: str | None = None
        error: str | None = None
        try:
            if phone is None:
                raise PhoneError("the phone's identity changed")
            async with asyncio.timeout(timeout_s):
                signature = b64e(await phone.transport.sign_nonce(req.nonce, req.validator_hotkey))
        except TimeoutError:
            error = "timeout"
        except (PhoneError, AgentClientError, OSError) as exc:
            error = f"device_error: {type(exc).__name__}"
        if error is not None:
            log.info("nonce not signed: %s", error, extra={"event": "nonce_failed", "device_pub": req.device_pub,
                                                            "reason": error})
        return NonceSigned(req_id=req.req_id, device_pub=req.device_pub, nonce=req.nonce, signature=signature,
                           error=error)

    async def answer_nonce(self, req: SignNonce, timeout_s: float) -> NonceSigned:
        """Admit and sign a nonce request in one step (gateway hub, public endpoint): a refusal is answered without
        asking the phone (logged at debug level only, it costs a flooding caller nothing to send)."""
        refusal = self.admit_nonce(req)
        if refusal is not None:
            log.debug("nonce refused: %s", refusal, extra={"event": "nonce_refused", "reason": refusal})
            return nonce_refused(req, refusal)
        try:
            return await self.sign_nonce(req, timeout_s)
        finally:
            self.release_nonce(req)

    async def set_lease(self, phone: ManagedPhone, lease_id: str | None) -> None:
        """Record which lease runs on ``phone`` and announce the status change."""
        if phone.lease_id == lease_id:
            return
        phone.lease_id = lease_id
        await self.emit(PhoneEventKind.STATUS, phone)

    async def close(self) -> None:
        """Close every transport (phone-side state such as keys and open sessions is kept)."""
        for phone in self._phones:
            try:
                await phone.transport.close()
            except Exception:  # closing is best effort
                log.warning("%s did not close cleanly", phone.label, exc_info=True)
