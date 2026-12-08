"""Observability shared by every Spare process (docs/ARCHITECTURE.md §15).

* :func:`setup_logging`: JSON lines on stderr, one object per record with ``ts``, ``level``, ``component``,
  ``instance``, ``event``, ``logger``, ``msg`` and every ``extra`` field (``lease_id``, ``period``,
  ``device_pub``, ``miner_hotkey``, ``reason``, ...). Fields whose names suggest a secret or a serial number
  are redacted, as a last line of defence: callers must still never log them.
* :class:`MetricsRegistry`: a small thread-safe registry of counters and gauges with labels, rendered in the
  Prometheus text format (0.0.4). A metric holds at most :data:`MAX_SERIES` label combinations; samples for
  further ones are added to one series whose label values are all :data:`OVERFLOW_LABEL`.
* :func:`ops_router`: ``GET /healthz`` (alive), ``GET /readyz`` (a pluggable readiness callback) and
  ``GET /metrics``, which answers loopback clients only unless a metrics token is configured; then every client
  must send it as ``Authorization: Bearer <token>`` (:func:`metrics_refusal`).

Usage::

    setup_logging("gateway", settings.instance)
    REQUESTS = METRICS.counter("spare_gateway_requests_total", "Renter API requests.", ("route", "status"))
    REQUESTS.inc(route="/v1/leases", status="200")
    app.include_router(ops_router(ready=lambda: {"chain": chain_ok(), "hub": hub_ok()}))
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import ipaddress
import json as _json
import logging
import math
import re
import sys
import threading
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import IO, Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import SecretStr

log = logging.getLogger(__name__)

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
REDACTED = "[redacted]"
DEFAULT_EVENT = "log"

# LogRecord attributes that are not ``extra`` fields.
_RECORD_FIELDS = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName"}
_SENSITIVE = re.compile(r"(serial|mnemonic|secret|password|passphrase|api_?key|private|seed|token|cookie|"
                        r"authorization|signature)", re.IGNORECASE)
_HANDLER_MARK = "_spare_obs_handler"


# ---------------------------------------------------------------------------------------------- logging


def _jsonable(value: Any) -> Any:
    """A JSON-safe version of an extra field value (finite numbers, strings, lists, dicts; else ``str``)."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(v) for v in value]
    if hasattr(value, "value") and isinstance(value.value, str | int):  # enums
        return value.value
    return str(value)


def extra_fields(record: logging.LogRecord) -> dict[str, Any]:
    """The ``extra`` fields of a record, JSON-safe, with sensitive-looking names redacted."""
    fields: dict[str, Any] = {}
    for key, value in record.__dict__.items():
        if key in _RECORD_FIELDS or key.startswith("_") or key == "event":
            continue
        fields[key] = REDACTED if _SENSITIVE.search(key) else _jsonable(value)
    return fields


class JsonFormatter(logging.Formatter):
    """One JSON object per record, on one line."""

    def __init__(self, component: str, instance: str) -> None:
        super().__init__()
        self._component = component
        self._instance = instance

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "component": self._component,
            "instance": self._instance,
            "event": str(getattr(record, "event", None) or DEFAULT_EVENT),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, value in extra_fields(record).items():
            entry.setdefault(key, value)
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return _json.dumps(entry, ensure_ascii=False, separators=(",", ":"), default=str)


class TextFormatter(logging.Formatter):
    """Human-readable lines for local development: ``ts level component/instance logger: msg event key=value``."""

    def __init__(self, component: str, instance: str) -> None:
        super().__init__()
        self._prefix = f"{component}/{instance}"

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=UTC).strftime("%H:%M:%S.%f")[:-3]
        parts = [ts, f"{record.levelname:<7}", self._prefix, f"{record.name}:", record.getMessage()]
        event = getattr(record, "event", None)
        if event:
            parts.append(f"[{event}]")
        parts.extend(f"{key}={value}" for key, value in extra_fields(record).items())
        line = " ".join(parts)
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


def setup_logging(component: str, instance: str, json: bool = True, *, level: int | str = logging.INFO,
                  stream: IO[str] | None = None) -> logging.Handler:
    """Route all logging through one handler on the root logger (idempotent: replaces an earlier one).

    ``json=True`` writes JSON lines (production); ``json=False`` human-readable lines. Returns the handler.
    """
    if not component or not instance:
        raise ValueError("component and instance must be non-empty")
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_MARK, False):
            root.removeHandler(handler)
            handler.close()
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(JsonFormatter(component, instance) if json else TextFormatter(component, instance))
    setattr(handler, _HANDLER_MARK, True)
    root.addHandler(handler)
    root.setLevel(level)
    return handler


# ---------------------------------------------------------------------------------------------- metrics

_METRIC_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL_NAME = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
LabelKey = tuple[str, ...]
MAX_SERIES = 1000  # label combinations per metric (label values must come from small fixed sets)
OVERFLOW_LABEL = "_overflow"


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _escape_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _format_value(value: float) -> str:
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if float(value).is_integer() and abs(value) < 2**53:
        return str(int(value))
    return repr(float(value))


class _Metric:
    """A named family of samples, one per label-value combination."""

    kind = "untyped"

    def __init__(self, name: str, help_text: str, labelnames: Iterable[str]) -> None:
        if not _METRIC_NAME.match(name):
            raise ValueError(f"invalid metric name {name!r}")
        labels = tuple(labelnames)
        for label in labels:
            if not _LABEL_NAME.match(label) or label.startswith("__"):
                raise ValueError(f"invalid label name {label!r}")
        if len(set(labels)) != len(labels):
            raise ValueError("duplicate label names")
        self.name = name
        self.help = help_text
        self.labelnames = labels
        self._values: dict[LabelKey, float] = {}
        self._lock = threading.Lock()

    def _key(self, labels: Mapping[str, object]) -> LabelKey:
        if set(labels) != set(self.labelnames):
            raise ValueError(f"{self.name} takes labels {list(self.labelnames)}, got {sorted(labels)}")
        return tuple(str(labels[name]) for name in self.labelnames)

    def _slot(self, key: LabelKey) -> LabelKey:
        """``key``, or the overflow series once :data:`MAX_SERIES` other combinations exist (call under the lock)."""
        if key in self._values or len(self._values) < MAX_SERIES:
            return key
        return (OVERFLOW_LABEL,) * len(key)

    def value(self, **labels: object) -> float:
        """Current value for these labels (0 if never set)."""
        key = self._key(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def remove(self, **labels: object) -> None:
        """Drop the sample for these labels (e.g. a device that went away)."""
        key = self._key(labels)
        with self._lock:
            self._values.pop(key, None)

    def samples(self) -> list[tuple[LabelKey, float]]:
        """``(label values, value)`` pairs, sorted by label values."""
        with self._lock:
            items = list(self._values.items())
        if not items and not self.labelnames:
            items = [((), 0.0)]
        return sorted(items)

    def render(self) -> str:
        lines = [f"# HELP {self.name} {_escape_help(self.help)}", f"# TYPE {self.name} {self.kind}"]
        for key, value in self.samples():
            if key:
                labels = ",".join(f'{n}="{_escape_label(v)}"' for n, v in zip(self.labelnames, key, strict=True))
                lines.append(f"{self.name}{{{labels}}} {_format_value(value)}")
            else:
                lines.append(f"{self.name} {_format_value(value)}")
        return "\n".join(lines) + "\n"


class Counter(_Metric):
    """A value that only goes up (reset on process restart)."""

    kind = "counter"

    def inc(self, amount: float = 1.0, **labels: object) -> None:
        """Add ``amount`` (>= 0) to the sample for these labels."""
        if amount < 0 or math.isnan(amount):
            raise ValueError("a counter can only increase")
        key = self._key(labels)
        with self._lock:
            key = self._slot(key)
            self._values[key] = self._values.get(key, 0.0) + amount


class Gauge(_Metric):
    """A value that can go up and down."""

    kind = "gauge"

    def set(self, value: float, **labels: object) -> None:
        key = self._key(labels)
        with self._lock:
            self._values[self._slot(key)] = float(value)

    def inc(self, amount: float = 1.0, **labels: object) -> None:
        key = self._key(labels)
        with self._lock:
            key = self._slot(key)
            self._values[key] = self._values.get(key, 0.0) + amount

    def dec(self, amount: float = 1.0, **labels: object) -> None:
        self.inc(-amount, **labels)


class MetricsRegistry:
    """Thread-safe collection of metrics, rendered in the Prometheus text format."""

    def __init__(self) -> None:
        self._metrics: dict[str, _Metric] = {}
        self._lock = threading.Lock()

    def _register(self, cls: type[_Metric], name: str, help_text: str, labelnames: Iterable[str]) -> Any:
        metric = cls(name, help_text, labelnames)
        with self._lock:
            existing = self._metrics.get(name)
            if existing is None:
                self._metrics[name] = metric
                return metric
        if type(existing) is not cls or existing.labelnames != metric.labelnames:
            raise ValueError(f"metric {name!r} is already registered with another type or labels")
        return existing

    def counter(self, name: str, help_text: str, labelnames: Iterable[str] = ()) -> Counter:
        """The counter ``name`` (created on first use; the same object afterwards)."""
        return self._register(Counter, name, help_text, labelnames)  # type: ignore[no-any-return]

    def gauge(self, name: str, help_text: str, labelnames: Iterable[str] = ()) -> Gauge:
        """The gauge ``name`` (created on first use; the same object afterwards)."""
        return self._register(Gauge, name, help_text, labelnames)  # type: ignore[no-any-return]

    def get(self, name: str) -> _Metric | None:
        with self._lock:
            return self._metrics.get(name)

    def render(self) -> str:
        """Every metric in the Prometheus text exposition format, sorted by name."""
        with self._lock:
            metrics = [self._metrics[name] for name in sorted(self._metrics)]
        return "".join(metric.render() for metric in metrics)


#: The process-wide registry used when no other is given.
METRICS = MetricsRegistry()


# ---------------------------------------------------------------------------------------------- ops routes

#: A readiness callback: returns ``True``/``False`` or named checks (``{"chain": True, "hub": False}``),
#: synchronously or as an awaitable. Ready means every check passed.
Readiness = Callable[[], bool | Mapping[str, bool] | Awaitable[bool | Mapping[str, bool]]]


async def check_readiness(ready: Readiness | None, timeout_s: float) -> tuple[bool, dict[str, Any]]:
    """Run a readiness callback: ``(ready, body)``. A failing, hanging or malformed callback means not ready."""
    if ready is None:
        return True, {"ready": True}
    try:
        outcome = ready()
        if inspect.isawaitable(outcome):
            async with asyncio.timeout(timeout_s):
                outcome = await outcome
    except TimeoutError:
        log.warning("readiness check timed out", extra={"event": "readiness_timeout"})
        return False, {"ready": False, "error": "timeout"}
    except Exception as exc:  # any failure of the check means "not ready"
        log.warning("readiness check failed: %s", type(exc).__name__, extra={"event": "readiness_error"})
        return False, {"ready": False, "error": type(exc).__name__}
    if isinstance(outcome, bool):
        return outcome, {"ready": outcome}
    if isinstance(outcome, Mapping):
        checks = {str(name): bool(ok) for name, ok in outcome.items()}
        ok = all(checks.values())
        return ok, {"ready": ok, "checks": checks}
    log.warning("readiness check returned %s", type(outcome).__name__, extra={"event": "readiness_error"})
    return False, {"ready": False, "error": "bad readiness result"}


def is_loopback(host: str | None) -> bool:
    """True for a loopback client address (``127.0.0.0/8``, ``::1``, also IPv4-mapped)."""
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def metrics_refusal(request: Request, token: SecretStr | None) -> JSONResponse | None:
    """Who may read ``/metrics``: with a (non-empty) ``token`` every client must send ``Authorization: Bearer
    <token>`` (compared in constant time), else 401; without one only loopback clients may, else 403. Returns the
    refusal, or None when the request may read the metrics."""
    secret = token.get_secret_value() if token is not None else ""
    if secret:
        scheme, _, credentials = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer" and hmac.compare_digest(credentials.strip().encode(), secret.encode()):
            return None
        return JSONResponse({"error": "unauthorized", "message": "metrics need Authorization: Bearer <token>"},
                            status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if is_loopback(request.client.host if request.client else None):
        return None
    return JSONResponse({"error": "forbidden", "message": "metrics are served to loopback clients only"},
                        status_code=403)


def ops_router(*, ready: Readiness | None = None, registry: MetricsRegistry | None = None,
               ready_timeout_s: float = 5.0, metrics_token: SecretStr | None = None) -> APIRouter:
    """``/healthz``, ``/readyz`` and ``/metrics`` for a FastAPI app (``app.include_router(ops_router(...))``).

    ``/healthz`` answers 200 while the process serves requests. ``/readyz`` answers 200 when ``ready`` says so
    and 503 otherwise (also when it raises or takes longer than ``ready_timeout_s``). ``/metrics`` renders
    ``registry`` (default :data:`METRICS`) for the clients :func:`metrics_refusal` lets in (``metrics_token``).
    """
    metrics = registry if registry is not None else METRICS
    router = APIRouter(tags=["ops"])

    @router.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @router.get("/readyz", include_in_schema=False)
    async def readyz() -> JSONResponse:
        ok, body = await check_readiness(ready, ready_timeout_s)
        return JSONResponse(body, status_code=200 if ok else 503)

    @router.get("/metrics", include_in_schema=False)
    async def metrics_text(request: Request) -> Response:
        refusal = metrics_refusal(request, metrics_token)
        if refusal is not None:
            return refusal
        return PlainTextResponse(metrics.render(), media_type=PROMETHEUS_CONTENT_TYPE)

    return router


__all__ = [
    "DEFAULT_EVENT",
    "MAX_SERIES",
    "METRICS",
    "OVERFLOW_LABEL",
    "PROMETHEUS_CONTENT_TYPE",
    "REDACTED",
    "Counter",
    "Gauge",
    "JsonFormatter",
    "MetricsRegistry",
    "Readiness",
    "TextFormatter",
    "check_readiness",
    "extra_fields",
    "is_loopback",
    "metrics_refusal",
    "ops_router",
    "setup_logging",
]
