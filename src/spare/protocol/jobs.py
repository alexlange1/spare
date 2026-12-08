"""Validator hidden-job check page: one definition shared by validators, the simulated browser and the docs.

A hidden job opens ``<challenge_base_url>/<token>`` in the phone's browser. The validator serves that page
(``GET /c/<token>``, :mod:`spare.validator.check_page`) while the job runs. It shows exactly the texts of
:func:`check_page_texts`, one element each, and the job reads them back with ``list_elements``. The last text is a
code only the serving validator can compute (:func:`check_code`), so a miner host that answers ``list_elements``
without loading the page cannot pass.

What a passed job proves: the attested phone's ``K_id`` signed the lease's START, TICK and END receipts, and the
miner's host answered every action in time, including a page it had to fetch from the validator. It does not prove
that the attested phone rendered the page or the screenshot: the host runs the actions, so it can fetch the page
itself and answer from another device. Screenshot aspect and element texts are no evidence against a modified host.
Binding the screen to the phone needs ``K_id``-signed screen evidence from the agent, which is planned
(docs/ARCHITECTURE.md §10.2).
"""

from __future__ import annotations

import hashlib
import hmac
import re

CHECK_PATH_PREFIX = "/c/"
CHECK_PATH_RE = re.compile(r"^/c/([A-Za-z0-9_-]{1,128})/?$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
CODE_HEX = 8  # hex digits of the page's code


def check_url(base_url: str, token: str) -> str:
    """URL of the check page for ``token`` under the validator's ``challenge_base_url``."""
    if not TOKEN_RE.match(token):
        raise ValueError("bad check token")
    return f"{base_url.rstrip('/')}/{token}"


def check_code(secret: bytes, token: str) -> str:
    """The page's code for ``token``: the first :data:`CODE_HEX` hex digits of HMAC-SHA256(``secret``, ``token``).
    ``secret`` never leaves the validator that serves the page."""
    return hmac.new(secret, token.encode("ascii"), hashlib.sha256).hexdigest()[:CODE_HEX]


def check_page_texts(token: str, *, model: str, android_release: str, width: int, height: int,
                     code: str) -> tuple[str, ...]:
    """The element texts of the check page, in order; the job passes only if all of them show."""
    return (
        f"Spare check {token}",
        f"Model: {model}",
        f"Android: {android_release}",
        f"Screen: {width}x{height}",
        f"Code: {code}",
    )
