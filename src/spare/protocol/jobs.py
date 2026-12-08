"""Validator hidden-job check page: one definition shared by validators, the simulated browser and the docs.

A hidden job opens ``<challenge_base_url>/<token>`` in the phone's browser. The page (served by the validator
for real phones, rendered offline by the simulated browser) shows exactly the texts returned by
:func:`check_page_texts`, one UI element each, so the validator can confirm through ``list_elements`` that the
leased phone is the attested model with the announced screen.
"""

from __future__ import annotations

import re

CHECK_PATH_PREFIX = "/c/"
CHECK_PATH_RE = re.compile(r"^/c/([A-Za-z0-9_-]{1,128})/?$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def check_url(base_url: str, token: str) -> str:
    """URL of the check page for ``token`` under the validator's ``challenge_base_url``."""
    if not TOKEN_RE.match(token):
        raise ValueError("bad check token")
    return f"{base_url.rstrip('/')}/{token}"


def check_page_texts(token: str, *, model: str, android_release: str, width: int, height: int) -> tuple[str, ...]:
    """The element texts of the check page, in order."""
    return (
        f"Spare check {token}",
        f"Model: {model}",
        f"Android: {android_release}",
        f"Screen: {width}x{height}",
    )
