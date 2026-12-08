"""Refund debts and card burns as the runner builds them: debts follow the phone through the validator's own device
records (N.1) and are read from the card lease index over a lookback of seven windows (N.2); a burn counts the revenue
of every period it covers, carried ones from the card lease index (N.5)."""

from __future__ import annotations

from pathlib import Path

from spare.chain.keys import keypair_from_dev_uri
from spare.config import Economics, Network, Settings
from spare.ledger.period import PeriodBuilder
from spare.protocol.ledger import AvailableEntry, BuybackRef
from spare.protocol.status import PeriodVerdict, ProbeOutcome
from spare.scoring import CardBurn, HiddenJobResult, PeriodLedger, ProbeResult, Refund, ScoringInputs, score
from spare.validator.runner import Round, ScoringWindow, WeightRunner, card_burns, device_records, phone_ids
from spare.validator.store import BuybackRow, ValidatorStore, VerdictRow
from tests.scoring.builders import adjustment_leaf, lease_leaf

H = 3_600_000
F, F2, HON = "5" + "F" * 47, "5" + "E" * 47, "5" + "G" * 47
OLD, NEW, HP = "a" * 64, "b" * 64, "c" * 64
PHONE_ID, HON_ID = "1" * 64, "2" * 64


class Metagraph:
    def uid_of(self, hotkey: str) -> int | None:
        return {F: 1, F2: 2, HON: 3}.get(hotkey)


def _row(pub: str, period: int, hotkey: str, device_id: str) -> VerdictRow:
    return VerdictRow(device_pub=pub, attest_period=period, miner_hotkey=hotkey, ok=True, reasons=(),
                      shadow_reasons=(), device_id=device_id, identity_spki=b"k", model="Pixel 8a",
                      model_slug="pixel-8a", android_release="15", cert_serials=(), revoked=False)


def test_a_chargeback_follows_the_phone_after_the_old_hotkey_stopped_attesting() -> None:
    """INC-ECO-6 part 2, inverted: F earned with stolen cards, then its phone moved to F2 (same device_id). Two
    attestation periods later F is no scoring row at all, so the chargeback used to charge nobody. It now finds the
    phone through the verdict history and charges F2, whose weight falls below the honest miner's."""
    rows = [_row(OLD, 6, F, PHONE_ID), _row(OLD, 7, F, PHONE_ID),  # F attested the phone until period 7
            _row(NEW, 9, F2, PHONE_ID), _row(NEW, 10, F2, PHONE_ID),  # the same phone attests under F2 now
            _row(HP, 9, HON, HON_ID), _row(HP, 10, HON, HON_ID)]
    devices = device_records(rows, Metagraph(), 10)  # type: ignore[arg-type]
    assert {d.miner_hotkey for d in devices} == {F2, HON} and phone_ids(rows)[OLD] == PHONE_ID
    chargeback = Refund(lease_id="ls_" + "7" * 24, adj_seq=1, period=40, miner_hotkey=F, device_pub=OLD,
                        amount_uusd=-100_000_000)
    periods = tuple(PeriodLedger(p, PeriodVerdict.GOOD, (), {}, H, (AvailableEntry(NEW, H), AvailableEntry(HP, H)))
                    for p in range(40, 64))
    probes = tuple(ProbeResult(f"{i:064x}", pub, ProbeOutcome.OK, 40 + i % 24) for i, pub in enumerate([NEW, HP] * 24))
    jobs = (HiddenJobResult("ls_" + "a" * 24, PHONE_ID, True), HiddenJobResult("ls_" + "b" * 24, HON_ID, True))
    result = score(ScoringInputs(economics=Economics(), dev_network=False, current_attest_period=10,
                                 miner_emission_rao=10**12, tao_usd_uusd=400_000_000, devices=devices,
                                 hidden_jobs=jobs, probes=probes, periods=periods, refunds=(chargeback,),
                                 device_ids=phone_ids(rows), hotkey_uids={F: 1, F2: 2, HON: 3}))
    rows_by_uid = {m.uid: m for m in result.miners}
    assert 1 not in rows_by_uid and rows_by_uid[2].usage_debt_uusd * 7 == 100_000_000
    assert result.weights is not None and result.weights[2] < result.weights[3]


async def test_the_debt_lookback_reads_seven_windows_of_refunds_from_the_card_index(tmp_path: Path) -> None:
    """N.2: the refunds of the seven windows of periods ending with the card periods count, read from the card lease
    index (period files are pruned long before); older ones are repaid already, later ones count from the window whose
    card periods reach them."""
    settings = Settings(network=Network.MOCK)  # demo timing: windows of 10 periods, card periods 7 behind
    store = ValidatorStore(tmp_path / "validator.sqlite3")
    await store.open()
    try:
        lease = lease_leaf(1, period=900, uid=1, pub=1, amount=10_000_000)
        await store.index_card_period(900, [lease])
        await store.note_verified_period(900)
        for seq, period in enumerate((920, 930, 993, 995), start=1):  # before, inside, last of and after the lookback
            refund = adjustment_leaf(1, period=period, uid=1, pub=1, amount=-1_000).model_copy(
                update={"adj_seq": seq, "ref_period": 900})
            await store.index_card_period(period, [refund])
        runner = WeightRunner(store, None, None, settings=settings, signer=None,  # type: ignore[arg-type]
                              buyback_coldkey=lambda: None)
        window = ScoringWindow(first_period=991, last_period=1000, start_block=0, end_block=0, start_ms=0, end_ms=0,
                               current_attest_period=0, card_first_period=984, card_last_period=993,
                               card_start_block=0)
        refunds, ignored = await runner._refunds(window, ())  # noqa: SLF001
        assert [(r.period, r.adj_seq) for r in refunds] == [(930, 2), (993, 3)] and ignored == {}
    finally:
        await store.close()


async def test_refunds_nobody_can_be_charged_for_are_counted_in_the_status(tmp_path: Path) -> None:
    """N.1: a refund whose phone no scored device holds and whose miner hotkey holds no uid is unrecovered: the status
    document counts it and its amount."""
    settings = Settings(network=Network.MOCK)
    store = ValidatorStore(tmp_path / "validator.sqlite3")
    await store.open()
    try:
        lost = Refund(lease_id="ls_" + "7" * 24, adj_seq=1, period=5, miner_hotkey=F, device_pub=OLD,
                      amount_uusd=-2_500_000)
        inputs = ScoringInputs(economics=settings.economics, dev_network=True, current_attest_period=1,
                               miner_emission_rao=10**9, tao_usd_uusd=400_000_000, refunds=(lost,))
        window = ScoringWindow(first_period=5, last_period=9, start_block=0, end_block=0, start_ms=0, end_ms=0,
                               current_attest_period=1, card_first_period=1, card_last_period=5, card_start_block=0)

        class Signer:
            hotkey_ss58 = HON

        runner = WeightRunner(store, None, None, settings=settings, signer=Signer(),  # type: ignore[arg-type]
                              buyback_coldkey=lambda: None)
        runner.last_round = Round(window, inputs, score(inputs), 0)
        status = await runner.status()
        assert (status.unrecovered_refunds, status.unrecovered_refunds_uusd) == (1, 2_500_000)
    finally:
        await store.close()


async def test_a_burn_counts_the_carried_revenue_it_covers_from_the_card_index(tmp_path: Path) -> None:
    """N.5: a burn whose range starts before the card periods (revenue carried from an earlier run) counts that
    revenue too, read from the card lease index; the card periods' own revenue comes from their files. A burn that
    reaches back further than this validator verified does not count for it."""
    settings = Settings(network=Network.MOCK)  # demo timing: windows of 10, card periods 7 behind, burns span 16
    store = ValidatorStore(tmp_path / "validator.sqlite3")
    await store.open()
    try:
        carried = lease_leaf(1, period=980, uid=1, pub=1, amount=7_000_000)
        await store.index_card_period(980, [carried])
        await store.note_verified_period(975)
        builder = PeriodBuilder(netuid=2, period_ms=settings.timing.ledger_period_ms,
                                signer=keypair_from_dev_uri("//Spare/Gateway", settings))
        refs = [BuybackRef(block=50, extrinsic_index=1, hotkey=carried.miner_hotkey, amount_rao=10**7,
                           first_period=980, last_period=985),
                BuybackRef(block=51, extrinsic_index=1, hotkey=carried.miner_hotkey, amount_rao=10**7,
                           first_period=970, last_period=985)]  # before the first verified period
        listing = builder.build(986, [], "ab" * 32, buybacks=refs)
        await store.put_period_file(986, listing.header_hash, listing.model_dump_json(), "good", 0)
        await store.put_buybacks([BuybackRow(b, 1, "stake_burn", "coldkey", carried.miner_hotkey, 10**7)
                                  for b in (50, 51)])
        own = lease_leaf(2, period=985, uid=1, pub=1, amount=3_000_000)
        card_periods = tuple(PeriodLedger(p, PeriodVerdict.GOOD, (own,) if p == 985 else ()) for p in range(984, 994))
        runner = WeightRunner(store, None, None, settings=settings, signer=None,  # type: ignore[arg-type]
                              buyback_coldkey=lambda: "coldkey")
        window = ScoringWindow(first_period=991, last_period=1000, start_block=0, end_block=100, start_ms=0,
                               end_ms=0, current_attest_period=0, card_first_period=984, card_last_period=993,
                               card_start_block=0)
        burns = await runner._card_burns(window, card_periods, 400_000_000)  # noqa: SLF001
        assert burns == (CardBurn(carried.miner_hotkey, 10**7, 4_000_000, 980, 985, 10_000_000),)
    finally:
        await store.close()


def test_card_burns_count_each_confirmed_listing_once_within_its_span() -> None:
    """A burn counts once (its first listing), for at most ``span`` periods up to its last, only where the chain shows
    it and only if its range reaches the card periods."""
    events = {(block, 1): BuybackRow(block, 1, "stake_burn", "cold", F, rao) for block, rao in ((10, 100), (11, 200))}
    burn = BuybackRef(block=10, extrinsic_index=1, hotkey=F, amount_rao=100, first_period=1, last_period=8)
    early = BuybackRef(block=11, extrinsic_index=1, hotkey=F, amount_rao=200, first_period=2, last_period=3)
    absent = BuybackRef(block=12, extrinsic_index=1, hotkey=F, amount_rao=300, first_period=5, last_period=5)
    listed = [burn, burn.model_copy(update={"first_period": 7}), early, absent]  # the burn's first listing counts
    counted = card_burns(listed, events, first_period=4, last_period=9, span=5, known_from=0, tao_usd=2_000_000,
                         revenue=lambda hotkey, period: 10 if hotkey == F else 0)
    assert counted == (CardBurn(F, 100, 0, 4, 8, 50),)  # 100 rao at $2/TAO is 0.2 uusd, rounded down
