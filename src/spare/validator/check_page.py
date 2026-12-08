"""The hidden-job check page (lead decision E.1): ``GET /c/{token}`` on the validator's HTTP surface.

A hidden job registers its token with the texts it expects (:meth:`CheckPages.open`) right before it opens
``<challenge_base_url>/<token>`` on the phone, then polls ``list_elements`` until every text of
:func:`spare.protocol.jobs.check_page_texts` shows. The last one, ``Code: <8 hex>``, is an HMAC of the token under a
secret that never leaves this process (:func:`spare.protocol.jobs.check_code`): a miner host that answers
``list_elements`` without loading the page cannot know it. Only open tokens are served (404 otherwise); a job
closes its page when it ends, and beyond :data:`MAX_PAGES` open pages the oldest is dropped. Loads are counted per
page, so a job can tell a page that never loaded (an unreachable ``challenge_base_url`` fails every job) from one
that loaded but did not show.
"""

from __future__ import annotations

import html
import secrets
from collections import OrderedDict
from dataclasses import dataclass

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from ..protocol.devices import ScreenInfo
from ..protocol.jobs import CHECK_PATH_PREFIX, TOKEN_RE, check_code, check_page_texts

MAX_PAGES = 256  # open check pages (one per running job)
_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex"}
_NOT_FOUND = "<!doctype html><title>Not found</title><p>This check is unknown or over.</p>"


@dataclass
class _Page:
    texts: tuple[str, ...]
    loads: int = 0


class CheckPages:
    """The check pages this validator serves while their jobs run."""

    def __init__(self, *, secret: bytes | None = None, max_pages: int = MAX_PAGES) -> None:
        self._secret = secret or secrets.token_bytes(32)
        self._max = max(1, max_pages)
        self._pages: OrderedDict[str, _Page] = OrderedDict()

    def open(self, token: str, *, model: str, android_release: str, screen: ScreenInfo) -> tuple[str, ...]:
        """Serve the page for ``token`` until :meth:`close`; returns its texts (what the job must read back)."""
        texts = check_page_texts(token, model=model, android_release=android_release, width=screen.width,
                                 height=screen.height, code=check_code(self._secret, token))
        self._pages[token] = _Page(texts)
        self._pages.move_to_end(token)
        while len(self._pages) > self._max:
            self._pages.popitem(last=False)
        return texts

    def close(self, token: str) -> None:
        self._pages.pop(token, None)

    def load(self, token: str) -> tuple[str, ...] | None:
        """The texts of the open page ``token`` for a request (counted), or None."""
        page = self._pages.get(token)
        if page is None:
            return None
        page.loads += 1
        return page.texts

    def loads(self, token: str) -> int:
        """How often the open page ``token`` was loaded."""
        page = self._pages.get(token)
        return page.loads if page is not None else 0


def page_html(texts: tuple[str, ...]) -> str:
    """The page: the first text as its heading, every other one as a paragraph (one element each on a phone)."""
    heading, *lines = (html.escape(text) for text in texts)
    body = "".join(f"<p>{line}</p>" for line in lines)
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Spare check</title></head>'
            f"<body><h1>{heading}</h1>{body}</body></html>")


def check_page_router(pages: CheckPages) -> APIRouter:
    """``GET /c/{token}``: the open check page, or 404."""
    router = APIRouter()

    @router.get(CHECK_PATH_PREFIX + "{token}", include_in_schema=False)
    async def check_page(token: str) -> HTMLResponse:
        texts = pages.load(token) if TOKEN_RE.match(token) else None
        if texts is None:
            return HTMLResponse(_NOT_FOUND, status_code=404, headers=_HEADERS)
        return HTMLResponse(page_html(texts), headers=_HEADERS)

    return router
