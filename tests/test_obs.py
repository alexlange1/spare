"""spare.obs: JSON logging, the metrics registry and the ops routes."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import threading
from collections.abc import Iterator
from enum import Enum

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr

from spare.obs import (
    MAX_SERIES,
    OVERFLOW_LABEL,
    PROMETHEUS_CONTENT_TYPE,
    REDACTED,
    MetricsRegistry,
    Readiness,
    check_readiness,
    ops_router,
    setup_logging,
)
from spare.protocol.status import RejectReason


@pytest.fixture
def restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    for handler in list(root.handlers):
        if handler not in handlers:
            root.removeHandler(handler)
            handler.close()
    root.setLevel(level)


def lines(stream: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in stream.getvalue().splitlines()]


# ---------------------------------------------------------------------------------------------- logging


class Color(Enum):
    RED = "red"


def test_json_lines_carry_component_instance_event_and_extras(restore_logging: None) -> None:
    stream = io.StringIO()
    setup_logging("gateway", "g1", stream=stream)
    logger = logging.getLogger("spare.test.obs")
    logger.info("period file built", extra={"event": "period_built", "period": 7, "lease_id": "ls_" + "0" * 24,
                                             "reason": RejectReason.OVERLAP, "tags": ("a", Color.RED),
                                             "ratio": float("nan")})
    logger.warning("plain %s", "message")
    first, second = lines(stream)
    assert first["component"] == "gateway" and first["instance"] == "g1" and first["event"] == "period_built"
    assert first["level"] == "info" and first["logger"] == "spare.test.obs" and first["msg"] == "period file built"
    assert first["period"] == 7 and first["reason"] == "overlap" and first["tags"] == ["a", "red"]
    assert first["ratio"] == "nan" and str(first["ts"]).endswith("+00:00")
    assert second["event"] == "log" and second["msg"] == "plain message" and second["level"] == "warning"


def test_sensitive_fields_are_redacted(restore_logging: None) -> None:
    stream = io.StringIO()
    setup_logging("miner", "m1", stream=stream)
    logging.getLogger("spare.test.obs").info(
        "x", extra={"serial": "R58N12ABCDE", "api_key": "spk_" + "a" * 40, "mnemonic": "word " * 12,
                    "device_pub": "ab" * 32})
    entry = lines(stream)[0]
    assert entry["serial"] == entry["api_key"] == entry["mnemonic"] == REDACTED
    assert entry["device_pub"] == "ab" * 32
    assert "R58N12ABCDE" not in stream.getvalue()


def test_exceptions_and_idempotent_setup(restore_logging: None) -> None:
    first, second = io.StringIO(), io.StringIO()
    setup_logging("validator", "v1", stream=first)
    setup_logging("validator", "v1", stream=second, level=logging.DEBUG)
    ours = [h for h in logging.getLogger().handlers if getattr(h, "_spare_obs_handler", False)]
    assert len(ours) == 1
    try:
        raise ValueError("boom")
    except ValueError:
        logging.getLogger("spare.test.obs").exception("failed", extra={"event": "crash"})
    logging.getLogger("spare.test.obs").debug("detail")
    assert first.getvalue() == ""
    entries = lines(second)
    assert entries[0]["event"] == "crash" and "ValueError: boom" in str(entries[0]["exc"])
    assert entries[1]["msg"] == "detail"


def test_text_format_for_development(restore_logging: None) -> None:
    stream = io.StringIO()
    setup_logging("gateway", "dev", json=False, stream=stream)
    logging.getLogger("spare.x").info("hello", extra={"event": "greet", "period": 3, "token": "t"})
    line = stream.getvalue().strip()
    assert "gateway/dev" in line and "spare.x: hello [greet]" in line and "period=3" in line
    assert f"token={REDACTED}" in line


def test_setup_logging_rejects_empty_names() -> None:
    with pytest.raises(ValueError):
        setup_logging("", "x")


# ---------------------------------------------------------------------------------------------- metrics


def test_counters_and_gauges_render_prometheus_text() -> None:
    reg = MetricsRegistry()
    leases = reg.counter("spare_leases_total", "Leases started.", ("rail",))
    leases.inc(rail="card")
    leases.inc(2, rail="fake")
    leases.inc(rail="card")
    phones = reg.gauge("spare_phones_online", "Phones online.\nPer host.")
    phones.set(3)
    phones.dec()
    temp = reg.gauge("spare_phone_temp_c", "Temperature.", ("device_pub",))
    temp.set(36.6, device_pub='a"b\\c')
    temp.set(float("inf"), device_pub="z")
    assert leases.value(rail="card") == 2 and phones.value() == 2
    assert reg.render() == (
        "# HELP spare_leases_total Leases started.\n"
        "# TYPE spare_leases_total counter\n"
        'spare_leases_total{rail="card"} 2\n'
        'spare_leases_total{rail="fake"} 2\n'
        "# HELP spare_phone_temp_c Temperature.\n"
        "# TYPE spare_phone_temp_c gauge\n"
        'spare_phone_temp_c{device_pub="a\\"b\\\\c"} 36.6\n'
        'spare_phone_temp_c{device_pub="z"} +Inf\n'
        "# HELP spare_phones_online Phones online.\\nPer host.\n"
        "# TYPE spare_phones_online gauge\n"
        "spare_phones_online 2\n"
    )
    temp.remove(device_pub="z")
    assert 'device_pub="z"' not in reg.render()


def test_unlabelled_metrics_render_zero_before_use() -> None:
    reg = MetricsRegistry()
    reg.counter("spare_errors_total", "Errors.")
    reg.counter("spare_by_kind_total", "By kind.", ("kind",))
    text = reg.render()
    assert "spare_errors_total 0\n" in text and "spare_by_kind_total{" not in text


def test_registration_rules() -> None:
    reg = MetricsRegistry()
    counter = reg.counter("spare_x_total", "X.", ("a",))
    assert reg.counter("spare_x_total", "X again.", ("a",)) is counter and reg.get("spare_x_total") is counter
    with pytest.raises(ValueError, match="already registered"):
        reg.gauge("spare_x_total", "X.", ("a",))
    with pytest.raises(ValueError, match="already registered"):
        reg.counter("spare_x_total", "X.", ("b",))
    for bad_name in ("1abc", "a-b", ""):
        with pytest.raises(ValueError, match="metric name"):
            reg.counter(bad_name, "bad")
    for bad_labels in (("__x",), ("a-b",), ("a", "a")):
        with pytest.raises(ValueError):
            reg.gauge("spare_y", "Y.", bad_labels)
    with pytest.raises(ValueError, match="takes labels"):
        counter.inc(b="1")
    with pytest.raises(ValueError, match="takes labels"):
        counter.inc()
    with pytest.raises(ValueError, match="only increase"):
        counter.inc(-1, a="1")


def test_a_metric_keeps_a_bounded_number_of_series() -> None:
    """NEW-2: label values a peer can influence never grow a metric without bound; extra ones share one series."""
    registry = MetricsRegistry()
    faults = registry.counter("spare_test_faults_total", "Faults.", ("reason",))
    gauge = registry.gauge("spare_test_links", "Links.", ("link",))
    for i in range(MAX_SERIES + 100):
        faults.inc(reason=f"r{i}")
        gauge.set(1, link=f"l{i}")
    assert len(faults.samples()) == len(gauge.samples()) == MAX_SERIES + 1
    assert faults.value(reason=OVERFLOW_LABEL) == 100 and faults.value(reason="r0") == 1
    faults.inc(reason="r0")  # a known series still counts on its own
    assert faults.value(reason="r0") == 2


def test_counter_is_thread_safe() -> None:
    reg = MetricsRegistry()
    counter = reg.counter("spare_hits_total", "Hits.", ("worker",))

    def work(i: int) -> None:
        for _ in range(2000):
            counter.inc(worker=str(i % 2))

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert counter.value(worker="0") + counter.value(worker="1") == 16_000


# ---------------------------------------------------------------------------------------------- ops routes


async def get(app: FastAPI, path: str) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ops") as client:
        return await client.get(path)


def app_with(ready: Readiness | None = None, registry: MetricsRegistry | None = None) -> FastAPI:
    app = FastAPI()
    app.include_router(ops_router(ready=ready, registry=registry, ready_timeout_s=0.2))
    return app


async def test_healthz_and_metrics() -> None:
    reg = MetricsRegistry()
    reg.counter("spare_requests_total", "Requests.").inc()
    app = app_with(registry=reg)
    health = await get(app, "/healthz")
    assert health.status_code == 200 and health.json() == {"status": "ok"}
    metrics = await get(app, "/metrics")
    assert metrics.status_code == 200 and metrics.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
    assert "spare_requests_total 1\n" in metrics.text
    assert (await get(app, "/readyz")).json() == {"ready": True}


async def test_readiness_callbacks() -> None:
    state = {"chain": True, "hub": False}
    app = app_with(ready=lambda: dict(state))
    response = await get(app, "/readyz")
    assert response.status_code == 503 and response.json() == {"ready": False, "checks": state}
    state["hub"] = True
    assert (await get(app, "/readyz")).status_code == 200

    async def caught_up() -> bool:
        await asyncio.sleep(0)
        return True

    assert (await get(app_with(ready=caught_up), "/readyz")).json() == {"ready": True}
    assert (await get(app_with(ready=lambda: False), "/readyz")).status_code == 503


async def test_failing_or_hanging_readiness_is_not_ready() -> None:
    def broken() -> bool:
        raise RuntimeError("chain down")

    async def hanging() -> bool:
        await asyncio.sleep(30)
        return True

    response = await get(app_with(ready=broken), "/readyz")
    assert response.status_code == 503 and response.json() == {"ready": False, "error": "RuntimeError"}
    response = await get(app_with(ready=hanging), "/readyz")
    assert response.status_code == 503 and response.json()["error"] == "timeout"
    ok, body = await check_readiness(lambda: "yes", 1.0)  # type: ignore[arg-type,return-value]
    assert not ok and body["error"] == "bad readiness result"


async def get_as(app: FastAPI, client: tuple[str, int], authorization: str | None = None) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, client=client)
    headers = {"Authorization": authorization} if authorization is not None else {}
    async with httpx.AsyncClient(transport=transport, base_url="http://ops") as http:
        return await http.get("/metrics", headers=headers)


async def test_metrics_answer_loopback_clients_only_without_a_token() -> None:
    """NEW-2 / G.1: without a metrics token only loopback clients may read /metrics (the other ops routes stay
    open); a remote client gets 403, also with some bearer token."""
    app = app_with(registry=MetricsRegistry())
    for host in ("127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"):
        assert (await get_as(app, (host, 4000))).status_code == 200, host
    for host in ("203.0.113.9", "10.0.0.1", "2001:db8::1", "::ffff:203.0.113.9", "testclient"):
        refused = await get_as(app, (host, 4000), "Bearer anything")
        assert refused.status_code == 403 and refused.json()["error"] == "forbidden", host
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("203.0.113.9", 4000)),
                                 base_url="http://ops") as http:
        assert (await http.get("/healthz")).status_code == 200


async def test_metrics_need_the_token_from_every_client_once_one_is_set() -> None:
    reg = MetricsRegistry()
    reg.counter("spare_requests_total", "Requests.").inc()
    app = FastAPI()
    app.include_router(ops_router(registry=reg, metrics_token=SecretStr("s3cret-metrics-token")))
    for client in (("127.0.0.1", 4000), ("203.0.113.9", 4000)):
        for authorization in (None, "Bearer wrong", "Basic s3cret-metrics-token", "Bearer s3cret-metrics-tokenX"):
            refused = await get_as(app, client, authorization)
            assert refused.status_code == 401 and refused.headers["www-authenticate"] == "Bearer", authorization
        ok = await get_as(app, client, "Bearer s3cret-metrics-token")
        assert ok.status_code == 200 and "spare_requests_total 1\n" in ok.text
    empty = FastAPI()  # an empty token is no token: loopback only
    empty.include_router(ops_router(registry=reg, metrics_token=SecretStr("")))
    assert (await get_as(empty, ("127.0.0.1", 4000))).status_code == 200
    assert (await get_as(empty, ("203.0.113.9", 4000))).status_code == 403
