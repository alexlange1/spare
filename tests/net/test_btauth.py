"""btauth/1 for Spare: signing, verification, the FastAPI dependency, httpx auth and WebSocket upgrades."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import AsyncIterator, Callable

import httpx
import pytest
import uvicorn
import websockets
from bittensor import http_auth
from fastapi import Depends, FastAPI, WebSocket
from pydantic import BaseModel
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import Network, Settings
from spare.net import btauth
from spare.net.btauth import (
    BtAuth,
    Forbidden,
    InMemoryNonceStore,
    Unauthenticated,
    authenticate_websocket,
    btauth_dependency,
    fresh_nonce_ns,
    sign_headers,
    verify_headers,
    websocket_headers,
    websocket_target,
)

SETTINGS = Settings(network=Network.MOCK)
SERVER = dev_bundle("//Alice", "//Alice", SETTINGS)  # receiver (e.g. the gateway)
MINER = dev_bundle("//Bob", "//Bob", SETTINGS)  # sender (e.g. a miner host)
STRANGER = dev_bundle("//Charlie", "//Charlie", SETTINGS)
SERVER_SS58 = SERVER.hotkey_ss58
MINER_SS58 = MINER.hotkey_ss58
BODY = b'{"nonce":"ab"}'


def signed(bundle: KeyBundle = MINER, *, method: str = "POST", path: str = "/v1/relay/nonce", body: bytes = BODY,
           receiver: str = SERVER_SS58, nonce_ns: int | None = None) -> dict[str, str]:
    return sign_headers(bundle, method=method, path=path, body=body, receiver_ss58=receiver, nonce_ns=nonce_ns)


def check(headers: dict[str, str], *, method: str = "POST", path: str = "/v1/relay/nonce", body: bytes = BODY,
          allowed: Callable[[str], bool] | None = None, store: InMemoryNonceStore | None = None,
          now_ns: int | None = None) -> str:
    return verify_headers(headers, body, method=method, path=path, self_hotkey_ss58=SERVER_SS58, allowed=allowed,
                          nonce_store=store or InMemoryNonceStore(), now_ns=now_ns)


# ---------------------------------------------------------------------------------------------- sign + verify


def test_round_trip_returns_the_caller() -> None:
    headers = signed()
    assert headers[http_auth.HEADER_RECEIVER] == SERVER_SS58 and http_auth.HEADER_CRYPTO not in headers
    assert check(headers) == MINER_SS58


def test_replay_is_rejected() -> None:
    store = InMemoryNonceStore()
    headers = signed()
    assert check(headers, store=store) == MINER_SS58
    with pytest.raises(Unauthenticated) as info:
        check(headers, store=store)
    assert info.value.kind == "ReplayedRequest" and info.value.status_code == 401


def test_wrong_receiver_is_rejected() -> None:
    with pytest.raises(Unauthenticated) as info:
        check(signed(receiver=STRANGER.hotkey_ss58))
    assert info.value.kind == "WrongReceiver"
    unbound = {k: v for k, v in signed().items() if k != http_auth.HEADER_RECEIVER}
    with pytest.raises(Unauthenticated, match="receiver"):
        check(unbound)


def test_stale_and_future_nonces_are_rejected() -> None:
    now = time.time_ns()
    with pytest.raises(Unauthenticated) as info:
        check(signed(nonce_ns=now - 11 * 10**9), now_ns=now)
    assert info.value.kind == "StaleRequest"
    with pytest.raises(Unauthenticated, match="future"):
        check(signed(nonce_ns=now + 3 * 10**9), now_ns=now)
    assert check(signed(nonce_ns=now - 9 * 10**9), now_ns=now) == MINER_SS58


@pytest.mark.parametrize(
    ("change", "value"),
    [("body", b'{"nonce":"ac"}'), ("method", "PUT"), ("path", "/v1/relay/bundles"), ("path", "/v1/relay/nonce?x=1")],
)
def test_tampering_breaks_the_signature(change: str, value: object) -> None:
    kwargs: dict[str, object] = {change: value}
    with pytest.raises(Unauthenticated) as info:
        check(signed(), **kwargs)  # type: ignore[arg-type]
    assert info.value.kind == "BadSignature"


def test_query_string_is_signed_exactly() -> None:
    path = "/v1/devices?model=pixel-8a&note=a%20b"
    assert check(signed(method="GET", path=path, body=b""), method="GET", path=path, body=b"") == MINER_SS58
    for other in ("/v1/devices?model=pixel-8a&note=a b", "/v1/devices?note=a%20b&model=pixel-8a", "/v1/devices"):
        with pytest.raises(Unauthenticated):
            check(signed(method="GET", path=path, body=b""), method="GET", path=other, body=b"")


def test_scheme_header_is_never_trusted() -> None:
    headers = {**signed(), http_auth.HEADER_CRYPTO: "ed25519"}
    with pytest.raises(Unauthenticated) as info:
        check(headers)
    assert info.value.kind == "BadSignature"


def test_impersonation_and_malformed_headers() -> None:
    forged = {**signed(STRANGER), http_auth.HEADER_HOTKEY: MINER_SS58}
    with pytest.raises(Unauthenticated, match="does not verify"):
        check(forged)
    with pytest.raises(Unauthenticated) as info:
        check({})
    assert info.value.kind == "MalformedAuth"
    with pytest.raises(Unauthenticated):
        check({**signed(), http_auth.HEADER_SIGNATURE: "0xzz"})


def test_allowed_policy_gives_forbidden() -> None:
    with pytest.raises(Forbidden) as info:
        check(signed(), allowed=lambda ss58: ss58 == STRANGER.hotkey_ss58)
    assert info.value.status_code == 403 and info.value.caller_ss58 == MINER_SS58
    assert check(signed(), allowed=lambda ss58: ss58 == MINER_SS58) == MINER_SS58


def test_signing_needs_a_hotkey_a_receiver_and_a_target() -> None:
    cold_only = KeyBundle(coldkey=None, coldkeypub=MINER.coldkeypub, hotkey=None)
    with pytest.raises(ValueError, match="hotkey"):
        signed(cold_only)
    with pytest.raises(ValueError, match="receiver"):
        signed(receiver="")
    with pytest.raises(ValueError, match="request target"):
        signed(path="v1/relay")
    with pytest.raises(ValueError):
        BtAuth(MINER, "")


def test_nonces_strictly_increase_across_threads() -> None:
    seen: list[int] = []
    lock = threading.Lock()

    def burst() -> None:
        local = [fresh_nonce_ns() for _ in range(500)]
        assert local == sorted(local) and len(set(local)) == len(local)
        with lock:
            seen.extend(local)

    threads = [threading.Thread(target=burst) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(seen)) == len(seen) == 2000


def test_websocket_target_matches_what_clients_send() -> None:
    assert websocket_target("ws://gw.example:8710/v1/hub") == "/v1/hub"
    assert websocket_target("wss://gw.example") == "/"
    assert websocket_target("ws://h/v1/probe?v=1&x=a%20b") == "/v1/probe?v=1&x=a%20b"
    headers = websocket_headers(MINER, "ws://h/v1/probe?v=1", receiver_ss58=SERVER_SS58)
    assert check(headers, method="GET", path="/v1/probe?v=1", body=b"") == MINER_SS58


# ---------------------------------------------------------------------------------------------- FastAPI + httpx


class NonceRelay(BaseModel):
    nonce: str


def make_app(store: InMemoryNonceStore, *, allowed: btauth.AsyncAllowed | None = None) -> FastAPI:
    app = FastAPI()
    caller = btauth_dependency(lambda: SERVER_SS58, allowed=allowed, nonce_store=store)

    @app.post("/v1/relay/nonce")
    async def relay(req: NonceRelay, hotkey: str = Depends(caller)) -> dict[str, str]:
        return {"caller": hotkey, "nonce": req.nonce}

    @app.get("/v1/items/{item}")
    async def item(item: str, q: str = "", hotkey: str = Depends(caller)) -> dict[str, str]:
        return {"caller": hotkey, "item": item, "q": q}

    @app.websocket("/v1/hub")
    async def hub(websocket: WebSocket) -> None:
        hotkey = await authenticate_websocket(websocket, self_hotkey_ss58=SERVER_SS58, allowed=allowed,
                                              nonce_store=store)
        if hotkey is None:
            return
        await websocket.accept()
        await websocket.send_json({"caller": hotkey, "query": websocket.url.query})
        await websocket.close()

    return app


@pytest.fixture
def store() -> InMemoryNonceStore:
    return InMemoryNonceStore()


@pytest.fixture
async def client(store: InMemoryNonceStore) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=make_app(store))
    async with httpx.AsyncClient(transport=transport, base_url="http://gw", auth=BtAuth(MINER, SERVER_SS58)) as c:
        yield c


async def test_signed_post_reaches_the_route_with_its_parsed_body(client: httpx.AsyncClient) -> None:
    response = await client.post("/v1/relay/nonce", json={"nonce": "ab"})
    assert response.status_code == 200 and response.json() == {"caller": MINER_SS58, "nonce": "ab"}
    # a burst of requests never collides on a nonce
    results = await asyncio.gather(*(client.post("/v1/relay/nonce", json={"nonce": str(i)}) for i in range(20)))
    assert all(r.status_code == 200 for r in results)


async def test_signed_get_with_query_and_encoded_path(client: httpx.AsyncClient) -> None:
    response = await client.get("/v1/items/caf%C3%A9%20b", params={"q": "x y&z"})
    assert response.status_code == 200, response.text
    assert response.json() == {"caller": MINER_SS58, "item": "café b", "q": "x y&z"}


async def test_unsigned_replayed_and_tampered_requests_get_401(store: InMemoryNonceStore) -> None:
    transport = httpx.ASGITransport(app=make_app(store))
    async with httpx.AsyncClient(transport=transport, base_url="http://gw") as plain:
        unsigned = await plain.post("/v1/relay/nonce", json={"nonce": "ab"})
        assert unsigned.status_code == 401 and unsigned.headers["www-authenticate"] == "btauth/1"
        headers = signed(path="/v1/relay/nonce", body=BODY)
        sent = {**headers, "content-type": "application/json"}
        assert (await plain.post("/v1/relay/nonce", content=BODY, headers=sent)).status_code == 200
        replay = await plain.post("/v1/relay/nonce", content=BODY, headers=sent)
        assert replay.status_code == 401 and "already accepted" in replay.json()["detail"]
        query_headers = signed(method="GET", path="/v1/items/a?q=1", body=b"")
        tampered = await plain.get("/v1/items/a?q=2", headers=query_headers)
        assert tampered.status_code == 401
        wrong = signed(receiver=STRANGER.hotkey_ss58)
        assert (await plain.post("/v1/relay/nonce", content=BODY, headers=wrong)).status_code == 401


async def test_async_allowed_policy_gives_403(store: InMemoryNonceStore) -> None:
    async def validators_only(ss58: str) -> bool:
        await asyncio.sleep(0)
        return ss58 == STRANGER.hotkey_ss58

    transport = httpx.ASGITransport(app=make_app(store, allowed=validators_only))
    async with httpx.AsyncClient(transport=transport, base_url="http://gw", auth=BtAuth(MINER, SERVER_SS58)) as c:
        response = await c.post("/v1/relay/nonce", json={"nonce": "ab"})
        assert response.status_code == 403
    async with httpx.AsyncClient(transport=transport, base_url="http://gw",
                                 auth=BtAuth(STRANGER, SERVER_SS58)) as c:
        assert (await c.post("/v1/relay/nonce", json={"nonce": "ab"})).status_code == 200


def test_sync_httpx_client_signs_too() -> None:
    store = InMemoryNonceStore()

    def handler(request: httpx.Request) -> httpx.Response:
        caller = verify_headers(request.headers, request.content, method=request.method,
                                path=request.url.raw_path.decode(), self_hotkey_ss58=SERVER_SS58, nonce_store=store)
        return httpx.Response(200, json={"caller": caller})

    with httpx.Client(transport=httpx.MockTransport(handler), auth=BtAuth(MINER, SERVER_SS58)) as c:
        for _ in range(3):
            assert c.put("http://gw/v1/x?y=1", content=b"raw bytes").json() == {"caller": MINER_SS58}


# ---------------------------------------------------------------------------------------------- WebSockets


def test_websocket_upgrade_via_test_client(store: InMemoryNonceStore) -> None:
    with TestClient(make_app(store)) as tc:
        url = "ws://testserver/v1/hub?host=1"
        with tc.websocket_connect(url, headers=websocket_headers(MINER, url, receiver_ss58=SERVER_SS58)) as ws:
            assert ws.receive_json() == {"caller": MINER_SS58, "query": "host=1"}
        with pytest.raises(WebSocketDisconnect) as info, tc.websocket_connect(url):
            pass
        assert info.value.code == btauth.WS_POLICY_VIOLATION
        stale = websocket_headers(MINER, "ws://testserver/v1/hub", receiver_ss58=SERVER_SS58)  # other target
        with pytest.raises(WebSocketDisconnect), tc.websocket_connect(url, headers=stale):
            pass


def test_websocket_forbidden_caller_is_closed(store: InMemoryNonceStore) -> None:
    with TestClient(make_app(store, allowed=lambda ss58: False)) as tc:
        url = "ws://testserver/v1/hub"
        with pytest.raises(WebSocketDisconnect) as info, tc.websocket_connect(
                url, headers=websocket_headers(MINER, url, receiver_ss58=SERVER_SS58)):
            pass
        assert info.value.code == btauth.WS_POLICY_VIOLATION


async def test_real_websocket_client_against_uvicorn(store: InMemoryNonceStore) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(make_app(store), log_level="warning", lifespan="off"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(500):  # up to 5 s
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started
        url = f"ws://127.0.0.1:{port}/v1/hub?v=1&name=a%20b"
        headers = websocket_headers(MINER, url, receiver_ss58=SERVER_SS58)
        async with websockets.connect(url, additional_headers=headers) as ws:
            assert await ws.recv() == f'{{"caller":"{MINER_SS58}","query":"v=1&name=a%20b"}}'
        with pytest.raises(websockets.InvalidStatus) as info:
            async with websockets.connect(url, additional_headers=headers):  # replayed upgrade
                pass
        assert info.value.response.status_code == 403
    finally:
        server.should_exit = True
        await task
        sock.close()
