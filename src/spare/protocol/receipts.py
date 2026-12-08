"""Phone-signed session receipts (D7).

The PHONE (agent app or simulated agent) creates every receipt itself through the typed agent ops
``session_start``, ``session_tick`` and ``session_end``; the host only relays them. ``served_ms`` is
measured by the phone with a monotonic clock while the lease's throwaway user is in the foreground, so a
host cannot inflate it. ``t_ms`` is the phone's wall clock (validators allow
``clock_skew_tolerance_ms``). The phone refuses to open a second session while one is open, so one
phone can only be in one lease at a time.

Signature: ``K_id`` ECDSA-P256-SHA256 (DER) over ``b"spare/receipt/v1" + canonical(body)``.

Billing uses the highest-seq receipt with a valid signature (an END receipt is optional, e.g. when the
phone was lost): ``billed_ms = min(gateway_metered_ms, receipt.served_ms)``. A lease with only a START
receipt bills 0.

Validator checks per leaf: seq 0..n contiguous; START first, END (if any) last; t_ms non-decreasing and
within ``[leaf.start_ms - tol, leaf.end_ms + tol]``; consecutive ticks at most 1.5 x receipt_interval
apart; served_ms non-decreasing and <= t_ms - start.t_ms + tol; ``leaf.billed_ms <= last.served_ms``;
``receipts_root`` recomputes; no two leaves of one device_pub overlap in time.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import Field

from .common import B64, SS58, Hex64, LeaseId, WireModel

TAG_RECEIPT = b"spare/receipt/v1"


class ReceiptKind(str, Enum):
    START = "start"
    TICK = "tick"
    END = "end"


class ReceiptBody(WireModel):
    v: Literal[1] = 1
    kind: ReceiptKind
    lease_id: LeaseId
    device_pub: Hex64
    miner_hotkey: SS58
    seq: int = Field(ge=0, description="0 for start, then +1 per receipt")
    t_ms: int = Field(ge=0, description="phone wall clock")
    served_ms: int = Field(ge=0, description="phone-measured foreground time since start")
    gateway_nonce: Hex64


class Receipt(WireModel):
    body: ReceiptBody
    sig: B64 = Field(description="K_id ECDSA-P256-SHA256 DER signature over receipt_preimage(body)")


def receipt_preimage(body: ReceiptBody) -> bytes:
    """Bytes K_id signs for a receipt. Imported lazily to avoid a protocol -> crypto import cycle."""
    from ..crypto.canonical import dumps

    return TAG_RECEIPT + dumps(body)
