"""Builders and Hypothesis strategies for scoring tests.

Identities are derived from small integers so tests read clearly: ``hotkey(3)`` is a valid SS58-shaped
string, ``device_pub(3)`` / ``device_id(3)`` are 64-hex values.
"""

from __future__ import annotations

import hashlib
import itertools
from dataclasses import replace
from fractions import Fraction

from hypothesis import strategies as st

from spare.config import Economics
from spare.protocol.ledger import AllocMode, AvailableEntry, DemandStat, LeafKind, LedgerLeaf, Rail
from spare.protocol.status import PeriodVerdict, ProbeOutcome, RejectReason
from spare.scoring import (
    DeviceRecord,
    DeviceSetCommit,
    HiddenJobResult,
    KidBinding,
    PeriodLedger,
    ProbeResult,
    RailBurn,
    ScoringInputs,
)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ECON = Economics()
CUR = 10  # current attestation period used throughout
RAO = 1_000_000_000
PRICE_PER_MIN = 60_000  # with this price, a leaf's amount in uusd equals its billed milliseconds
CLASSES = ("pixel-8a", "pixel-9")
HOUR_MS = 3_600_000


def _hex(tag: str, i: int) -> str:
    return hashlib.sha256(f"{tag}:{i}".encode()).hexdigest()


def hotkey(i: int) -> str:
    digits = []
    n = i
    for _ in range(8):
        n, rem = divmod(n, 58)
        digits.append(B58[rem])
    return "5" + "F" * 39 + "".join(reversed(digits))


def device_pub(i: int) -> str:
    return _hex("pub", i)


def device_id(i: int) -> str:
    return _hex("id", i)


def lease_id(i: int) -> str:
    return f"ls_{i:024x}"


def record(
    pub: int, *, uid: int, dev_id: int | None = None, cls: str = "pixel-8a",
    periods: frozenset[int] = frozenset({CUR - 1, CUR}), reasons: tuple[RejectReason, ...] = (),
) -> DeviceRecord:
    return DeviceRecord(
        device_pub=device_pub(pub), device_id=device_id(pub if dev_id is None else dev_id), miner_hotkey=hotkey(uid),
        uid=uid, demand_class=cls, verified_attest_periods=periods, reasons=reasons,
    )


def lease_leaf(
    n: int, *, period: int, uid: int, pub: int, amount: int, rail: Rail = Rail.CARD, cls: str = "pixel-8a"
) -> LedgerLeaf:
    """A lease leaf whose amount (uusd) equals its billed milliseconds."""
    return LedgerLeaf(
        kind=LeafKind.LEASE, lease_id=lease_id(n), period=period, miner_hotkey=hotkey(uid), device_pub=device_pub(pub),
        renter=_hex("renter", n), rail=rail, payment_ref=_hex("pay", n), price_uusd_per_min=PRICE_PER_MIN,
        billed_ms=amount, amount_uusd=amount, demand_class=cls, start_ms=0, end_ms=amount,
        receipts_root=_hex("receipts", n), receipt_count=1, gateway_nonce=_hex("nonce", n), alloc=AllocMode.FILTER,
        candidate_count=1, candidates_root=_hex("cand", n),
    )


def adjustment_leaf(n: int, *, period: int, uid: int, pub: int, amount: int, rail: Rail = Rail.CARD) -> LedgerLeaf:
    """A refund (``amount <= 0``) of lease ``n``."""
    return LedgerLeaf(
        kind=LeafKind.ADJUSTMENT, lease_id=lease_id(n), adj_seq=1, ref_period=max(period - 1, 0), period=period,
        miner_hotkey=hotkey(uid), device_pub=device_pub(pub), renter=_hex("renter", n), rail=rail,
        payment_ref=_hex("pay", n), price_uusd_per_min=PRICE_PER_MIN, billed_ms=0, amount_uusd=amount,
        demand_class="pixel-8a", start_ms=0, end_ms=0, receipts_root=_hex("receipts", n), receipt_count=0,
        gateway_nonce=_hex("nonce", n), alloc=AllocMode.FILTER, candidate_count=1, candidates_root=_hex("cand", n),
    )


def jobs(dev_id: int, outcomes: list[bool], start: int = 0) -> list[HiddenJobResult]:
    return [
        HiddenJobResult(lease_id=lease_id(10_000 + dev_id * 100 + start + k), device_id=device_id(dev_id), passed=ok)
        for k, ok in enumerate(outcomes)
    ]


def probes(pub: int, outcomes: list[ProbeOutcome], *, period: int = 0, start: int = 0) -> list[ProbeResult]:
    """Probes of ``device_pub(pub)`` sent in ledger period ``period``."""
    return [
        ProbeResult(nonce=_hex(f"probe{pub}", start + k), device_pub=device_pub(pub), outcome=o, period=period)
        for k, o in enumerate(outcomes)
    ]


def admitted(pub: int, ms: int = HOUR_MS, *, leases: int = 0, failures: int = 0) -> AvailableEntry:
    """``device_pub(pub)``'s entry in a period's available set."""
    return AvailableEntry(device_pub(pub), ms, leases, failures)


def burn_at(rail: Rail, uusd: int, tao_usd_uusd: int) -> RailBurn:
    """A burn whose rao amount is consistent with the price (rounded down)."""
    return RailBurn(rail=rail, rao=uusd * RAO // tao_usd_uusd, uusd=uusd)


def usd_worth(rao: Fraction, tao_usd_uusd: int) -> Fraction:
    return rao * tao_usd_uusd / RAO


# ---------------------------------------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------------------------------------

OUTCOMES = st.sampled_from(list(ProbeOutcome))
VERDICTS = st.sampled_from([PeriodVerdict.GOOD] * 3 + [PeriodVerdict.LATE_COMMIT, PeriodVerdict.MISSING_COMMIT])


@st.composite
def device_records(draw: st.DrawFn, max_devices: int = 7, n_miners: int = 4) -> tuple[DeviceRecord, ...]:
    n = draw(st.integers(0, max_devices))
    out = []
    for i in range(n):
        reasons = draw(st.sampled_from([(), (), (), (RejectReason.REVOKED,)]))
        out.append(
            record(
                i, uid=draw(st.integers(0, n_miners - 1)), dev_id=draw(st.integers(0, 4)),
                cls=draw(st.sampled_from(CLASSES)),
                periods=frozenset(draw(st.sets(st.integers(CUR - 3, CUR), max_size=4))), reasons=reasons,
            )
        )
    return tuple(out)


@st.composite
def commits_for(draw: st.DrawFn, devices: tuple[DeviceRecord, ...]) -> tuple[DeviceSetCommit, ...]:
    out = []
    for hk in sorted({d.miner_hotkey for d in devices}):
        pubs = sorted(d.device_pub for d in devices if d.miner_hotkey == hk)
        for period in range(CUR - 3, CUR + 1):
            if draw(st.booleans()):
                chosen = frozenset(p for p in pubs if draw(st.booleans()))
                out.append(DeviceSetCommit(hk, period, period * 100 + draw(st.integers(0, 99)), chosen))
    return tuple(out)


@st.composite
def demand_tables(draw: st.DrawFn) -> dict[str, tuple[DemandStat, ...]]:
    stat = st.builds(DemandStat, served_renters=st.integers(0, 6), unmet_renters=st.integers(0, 6))
    return {cls: tuple(draw(st.lists(stat, max_size=4))) for cls in CLASSES if draw(st.booleans())}


@st.composite
def scoring_inputs(draw: st.DrawFn, *, dev_network: bool | None = None) -> ScoringInputs:
    devices = draw(device_records())
    pubs = list(range(len(devices)))
    lease_counter = itertools.count(1)
    periods = []
    for period in range(3):
        leaves = []
        for _ in range(draw(st.integers(0, 4))):
            if not devices:
                break
            d_index = draw(st.sampled_from(pubs))
            d = devices[d_index]
            rail = draw(st.sampled_from(list(Rail)))
            n = next(lease_counter)
            leaves.append(lease_leaf(n, period=period, uid=d.uid, pub=d_index, amount=draw(st.integers(0, 50_000_000)),
                                     rail=rail, cls=d.demand_class))
            if draw(st.integers(0, 5)) == 0:
                leaves.append(adjustment_leaf(n, period=period, uid=d.uid, pub=d_index,
                                              amount=-draw(st.integers(0, 60_000_000)), rail=rail))
        claims = {r.value: draw(st.integers(0, 100_000_000)) for r in Rail if draw(st.booleans())}
        up_ms = draw(st.integers(0, 10_000))
        entries = []
        for i in pubs:
            leases = draw(st.integers(0, 3))
            entry = admitted(i, draw(st.integers(0, up_ms)), leases=leases, failures=draw(st.integers(0, leases)))
            if draw(st.booleans()) and (entry.admitted_ms or entry.leases):
                entries.append(entry)
        periods.append(PeriodLedger(period, draw(VERDICTS), tuple(leaves), claims, up_ms, tuple(entries)))

    dev_ids = sorted({d.device_id for d in devices})
    hidden = []
    for k, did in enumerate(dev_ids):
        for j, ok in enumerate(draw(st.lists(st.sampled_from([True, True, True, False]), max_size=5))):
            hidden.append(HiddenJobResult(lease_id(900_000 + k * 10 + j), did, ok))
    probe_list = []
    for i in pubs:
        for k, (outcome, period) in enumerate(draw(st.lists(st.tuples(OUTCOMES, st.integers(0, 3)), max_size=6))):
            probe_list.extend(probes(i, [outcome], period=period, start=k))
    price = draw(st.sampled_from([None, 1_000_000, 400_000_000]) | st.integers(1_000_000, 1_000_000_000))
    burns = [  # gamma and fake are pooled; card burns name a miner (sometimes one without devices)
        RailBurn(r, draw(st.integers(0, 10**10)), draw(st.integers(0, 200_000_000)))
        for r in (Rail.FAKE, Rail.GAMMA)
        if draw(st.integers(0, 3)) > 0
    ]
    burns += [
        RailBurn(Rail.CARD, draw(st.integers(0, 10**10)), draw(st.integers(0, 200_000_000)), miner_hotkey=hk)
        for hk in sorted({d.miner_hotkey for d in devices} | {hotkey(98)})
        if draw(st.integers(0, 2)) > 0
    ]
    bindings = ()
    if devices and draw(st.integers(0, 4)) == 0:
        bindings = (KidBinding(devices[0].device_pub, device_id(99)),)
    return ScoringInputs(
        economics=ECON,
        dev_network=draw(st.booleans()) if dev_network is None else dev_network,
        current_attest_period=CUR,
        miner_emission_rao=draw(st.integers(0, 10**12)),
        tao_usd_uusd=price,
        devices=devices,
        device_set_commits=draw(commits_for(devices)),
        kid_bindings=bindings,
        hidden_jobs=tuple(hidden),
        probes=tuple(probe_list),
        periods=tuple(periods),
        burns=tuple(burns),
        demand=draw(demand_tables()),
        owner_hotkey=draw(st.sampled_from([None, hotkey(3)])),
        gateway_fraud=draw(st.integers(0, 9)) == 0,
    )


def shuffled(inputs: ScoringInputs, draw: st.DrawFn) -> ScoringInputs:
    """The same inputs with every sequence permuted."""

    def perm(xs: tuple) -> tuple:  # type: ignore[type-arg]
        return tuple(draw(st.permutations(list(xs))))

    return replace(
        inputs,
        devices=perm(inputs.devices),
        device_set_commits=perm(inputs.device_set_commits),
        kid_bindings=perm(inputs.kid_bindings),
        hidden_jobs=perm(inputs.hidden_jobs),
        probes=perm(inputs.probes),
        periods=tuple(replace(p, leaves=perm(p.leaves), available=perm(p.available)) for p in perm(inputs.periods)),
        burns=perm(inputs.burns),
        demand={cls: perm(inputs.demand[cls]) for cls in reversed(sorted(inputs.demand))},
    )
