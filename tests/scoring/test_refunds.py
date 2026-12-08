"""Refund debts: who holds a phone now, what a refund charges per window, and refunds nobody can be charged for."""

from __future__ import annotations

from dataclasses import replace
from fractions import Fraction

from spare.scoring import DEBT_LOOKBACK_WINDOWS, charge_refunds, phone_holders

from .builders import CUR, device_id, device_pub, hotkey, record, refund


def test_the_phone_is_held_by_the_device_that_counts_then_the_newest() -> None:
    """N.1: two hotkeys show the same phone; the one whose device counts holds it, else the one verified most
    recently. A record that never verified carries no phone."""
    old = record(1, uid=1, dev_id=7, periods=frozenset({CUR - 1}))
    new = record(2, uid=2, dev_id=7, periods=frozenset({CUR}))
    assert phone_holders([old, new], eligible=frozenset({device_pub(1)})) == {device_id(7): 1}
    assert phone_holders([old, new], eligible=frozenset()) == {device_id(7): 2}
    never = replace(record(3, uid=3, dev_id=8), verified_attest_periods=frozenset())
    assert phone_holders([never], eligible=frozenset()) == {}


def test_each_refund_charges_a_seventh_to_the_holder_or_its_hotkey() -> None:
    refunds = [refund(1, period=5, uid=1, pub=1, amount=-7_000_000),  # the phone moved to uid 3
               refund(2, period=6, uid=2, pub=2, amount=-1_400_000),  # nobody holds the phone: its hotkey's uid
               refund(3, period=6, uid=4, pub=4, amount=-700_000)]  # nobody to charge at all
    charges = charge_refunds(refunds, device_ids={device_pub(1): device_id(9)}, holders={device_id(9): 3},
                             uids={hotkey(1): 1, hotkey(2): 2})
    assert DEBT_LOOKBACK_WINDOWS == 7
    assert charges.debts_uusd == {2: Fraction(200_000), 3: Fraction(1_000_000)}
    assert (charges.unrecovered, charges.unrecovered_uusd) == (1, 700_000)
