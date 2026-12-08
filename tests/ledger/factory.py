"""Builders for ledger tests: simulated phone keys, signed receipt streams and leaves."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from cryptography.hazmat.primitives.asymmetric import ec

from spare.crypto import p256
from spare.ledger.leaves import Candidate, LeaseFacts, build_lease_leaf
from spare.protocol.attest import device_pub_from_spki
from spare.protocol.common import b64e
from spare.protocol.ledger import AllocMode, LedgerLeaf, Rail
from spare.protocol.receipts import Receipt, ReceiptBody, ReceiptKind, receipt_preimage

MINER = "5GuuaQDBKqnzVpT8CkMcQuhC3U5gsKWFcrVHWeAy1cGnfi3u"  # //Spare/Miner/1
OTHER_MINER = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"  # //Bob
LEASE_ID = "ls_" + "ab" * 12
NONCE = "11" * 32
PEPPER = b"spare-test-pepper-0123456789"
INTERVAL_MS = 500
TOL_MS = 500
PERIOD_MS = 2_000
PRICE = 30_000
T0 = 1_796_688_000_000  # 2026-12-08T00:00:00Z, a period boundary for PERIOD_MS


@dataclass(frozen=True)
class Phone:
    key: ec.EllipticCurvePrivateKey
    spki: bytes
    device_pub: str


@cache
def phone(seed: bytes = b"phone-1") -> Phone:
    key = p256.derive_private_key(seed)
    spki = p256.spki_der_of(key.public_key())
    return Phone(key, spki, device_pub_from_spki(spki))


def sign(ph: Phone, body: ReceiptBody) -> Receipt:
    return Receipt(body=body, sig=b64e(p256.sign(ph.key, receipt_preimage(body))))


def body(ph: Phone, seq: int, kind: ReceiptKind, t_ms: int, served_ms: int, *, lease_id: str = LEASE_ID,
         miner: str = MINER, nonce: str = NONCE) -> ReceiptBody:
    return ReceiptBody(kind=kind, lease_id=lease_id, device_pub=ph.device_pub, miner_hotkey=miner, seq=seq,
                       t_ms=t_ms, served_ms=served_ms, gateway_nonce=nonce)


def stream(ph: Phone, ticks: int, *, start_t: int = T0 + 100, interval: int = INTERVAL_MS, end: bool = True,
           end_after: int = 200, lease_id: str = LEASE_ID) -> list[Receipt]:
    """START, ``ticks`` TICKs every ``interval`` ms, then END ``end_after`` ms after the last one."""
    out = [sign(ph, body(ph, 0, ReceiptKind.START, start_t, 0, lease_id=lease_id))]
    for i in range(1, ticks + 1):
        out.append(sign(ph, body(ph, i, ReceiptKind.TICK, start_t + i * interval, i * interval, lease_id=lease_id)))
    if end:
        t = start_t + ticks * interval + end_after
        out.append(sign(ph, body(ph, ticks + 1, ReceiptKind.END, t, t - start_t, lease_id=lease_id)))
    return out


def facts(ph: Phone, *, start_ms: int = T0, end_ms: int = T0 + 1_900, metered_ms: int | None = None,
          lease_id: str = LEASE_ID, rail: Rail = Rail.FAKE, price: int = PRICE) -> LeaseFacts:
    return LeaseFacts(
        lease_id=lease_id,
        miner_hotkey=MINER,
        device_pub=ph.device_pub,
        gateway_nonce=NONCE,
        renter_ref="acct_0123456789abcdef",
        rail=rail,
        rail_ref="tu_00000000000000aa",
        price_uusd_per_min=price,
        metered_ms=end_ms - start_ms if metered_ms is None else metered_ms,
        start_ms=start_ms,
        end_ms=end_ms,
        demand_class="pixel-8a",
        alloc=AllocMode.FILTER,
        candidates=(Candidate(ph.device_pub, T0 - 5_000), Candidate(phone(b"phone-2").device_pub, T0 - 1_000)),
        filter_model="pixel-8a",
    )


def lease_leaf(ph: Phone, receipts: list[Receipt] | None = None, **kw: object) -> LedgerLeaf:
    f = facts(ph, **kw)  # type: ignore[arg-type]
    rs = stream(ph, 3) if receipts is None else receipts
    return build_lease_leaf(f, rs, identity_spki_der=ph.spki, pepper=PEPPER, period_ms=PERIOD_MS,
                            receipt_interval_ms=INTERVAL_MS, tolerance_ms=TOL_MS).leaf
