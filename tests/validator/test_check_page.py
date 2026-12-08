"""The hidden-job check page the validator serves at ``GET /c/{token}`` (lead decision E.1)."""

from __future__ import annotations

import hashlib
import hmac
import html

import httpx
from fastapi import FastAPI

from spare.protocol.devices import ScreenInfo
from spare.protocol.jobs import check_code, check_page_texts
from spare.validator.check_page import CheckPages, check_page_router

SECRET = b"s" * 32
SCREEN = ScreenInfo(width=1080, height=2400, density_dpi=420)


def _client(pages: CheckPages) -> httpx.AsyncClient:
    app = FastAPI()
    app.include_router(check_page_router(pages))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://validator.test")


async def test_an_open_page_shows_its_texts_and_a_code_only_this_validator_knows() -> None:
    pages = CheckPages(secret=SECRET)
    texts = pages.open("tok_en-123", model="Pixel <9>", android_release="16", screen=SCREEN)
    code = hmac.new(SECRET, b"tok_en-123", hashlib.sha256).hexdigest()[:8]
    assert texts == check_page_texts("tok_en-123", model="Pixel <9>", android_release="16", width=1080,
                                     height=2400, code=code)
    assert texts[-1] == f"Code: {code}" == f"Code: {check_code(SECRET, 'tok_en-123')}"
    assert CheckPages().open("tok_en-123", model="Pixel <9>", android_release="16", screen=SCREEN)[-1] != texts[-1]
    async with _client(pages) as client:
        response = await client.get("/c/tok_en-123")
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert "<9>" not in response.text  # escaped
    for text in texts:  # one element each
        assert f">{html.escape(text)}</" in response.text


async def test_only_open_pages_are_served() -> None:
    pages = CheckPages(secret=SECRET)
    pages.open("abcdefgh", model="Pixel 9", android_release="16", screen=SCREEN)
    pages.open("ijklmnop", model="Pixel 9", android_release="16", screen=SCREEN)
    pages.close("abcdefgh")
    async with _client(pages) as client:
        assert (await client.get("/c/ijklmnop")).status_code == 200
        for path in ("/c/abcdefgh", "/c/never-opened", "/c/short", "/c/bad.token"):
            assert (await client.get(path)).status_code == 404, path


async def test_loads_are_counted_per_open_page() -> None:
    pages = CheckPages(secret=SECRET)
    pages.open("abcdefgh", model="Pixel 9", android_release="16", screen=SCREEN)
    assert pages.loads("abcdefgh") == 0
    async with _client(pages) as client:
        for _ in range(2):
            assert (await client.get("/c/abcdefgh")).status_code == 200
        await client.get("/c/never-opened")
    assert pages.loads("abcdefgh") == 2 and pages.loads("never-opened") == 0


def test_open_pages_are_bounded() -> None:
    pages = CheckPages(max_pages=2)
    for token in ("token-aaa1", "token-bbb2", "token-ccc3"):
        pages.open(token, model="Pixel 9", android_release="16", screen=SCREEN)
    assert pages.load("token-aaa1") is None
    assert pages.load("token-bbb2") is not None and pages.load("token-ccc3") is not None
