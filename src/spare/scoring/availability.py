"""Availability scores of verified standby phones (docs/ARCHITECTURE.md §10.7).

``V_m = Σ_devices time × q × min(dw, class_weight_max) × r × f``:

* ``time``: the phone's admitted milliseconds over the gateway's ``up_ms``, both summed over the window's GOOD
  periods (a period with ``up_ms`` 0 adds nothing). A gateway outage shrinks both alike, so it costs miners nothing,
  while a phone admitted one hour a day gets 1/24. With no up time at all the phone gets no availability.
* ``q``: OK over the known probes (OK, TIMEOUT, BAD_SIG) sent in GOOD periods in which the phone was admitted;
  0 without any. ``UNKNOWN`` probes (neither path answered) never count.
* ``f``: the new-device factor (0.5) until the phone's first passed hidden job.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from ..config import Economics
from ..protocol.status import PeriodVerdict, ProbeOutcome
from .exact import ONE, ratio, to_fraction
from .inputs import PeriodLedger, ProbeResult


@dataclass(frozen=True)
class Probes:
    """Counted probes of one device: answered correctly vs. all that count (OK, BAD_SIG, TIMEOUT)."""

    ok: int
    total: int

    @property
    def fraction(self) -> Fraction:
        return ratio(self.ok, self.total)


NO_PROBES = Probes(ok=0, total=0)


@dataclass(frozen=True)
class WindowTime:
    """What the window's GOOD periods say about time and leases, per ``device_pub``."""

    up_ms: int  # the gateway's up time, summed over the GOOD periods
    admitted_ms: Mapping[str, int]
    admitted_periods: Mapping[str, frozenset[int]]  # GOOD periods in which the device was admitted
    leases: Mapping[str, tuple[int, int]]  # (leases, failures) that ended on the device

    def time(self, device_pub: str) -> Fraction:
        """The device's admitted share of the gateway's up time."""
        return ratio(self.admitted_ms.get(device_pub, 0), self.up_ms)


def window_time(periods: Iterable[PeriodLedger]) -> WindowTime:
    """Sum the available sets of the GOOD periods (only periods with ``up_ms`` count for time)."""
    up = 0
    admitted: dict[str, int] = defaultdict(int)
    admitted_periods: dict[str, set[int]] = defaultdict(set)
    leases: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for p in periods:
        if p.verdict is not PeriodVerdict.GOOD:
            continue
        up += p.up_ms
        for entry in p.available:
            counts = leases[entry.device_pub]
            counts[0] += entry.leases
            counts[1] += entry.failures
            if entry.admitted_ms > 0:
                admitted[entry.device_pub] += entry.admitted_ms
                admitted_periods[entry.device_pub].add(p.period)
    return WindowTime(up_ms=up, admitted_ms=dict(admitted),
                      admitted_periods={pub: frozenset(ps) for pub, ps in admitted_periods.items()},
                      leases={pub: (total, failed) for pub, (total, failed) in leases.items()})


def probe_counts(probes: Iterable[ProbeResult], window: WindowTime) -> dict[str, Probes]:
    """``device_pub → Probes`` over the known probes sent while the device was admitted (in a GOOD period). Devices
    without any are absent."""
    ok: dict[str, int] = defaultdict(int)
    total: dict[str, int] = defaultdict(int)
    for probe in probes:
        admitted_in = window.admitted_periods.get(probe.device_pub, frozenset())
        if probe.outcome is ProbeOutcome.UNKNOWN or probe.period not in admitted_in:
            continue
        total[probe.device_pub] += 1
        ok[probe.device_pub] += int(probe.outcome is ProbeOutcome.OK)
    return {pub: Probes(ok[pub], total[pub]) for pub in sorted(total)}


@dataclass(frozen=True)
class AvailabilityDevice:
    """What the availability score of one eligible device depends on."""

    uid: int
    time: Fraction
    probes: Probes
    demand_weight: Fraction
    reliability: Fraction
    has_passed_job: bool


def device_availability(device: AvailabilityDevice, economics: Economics) -> Fraction:
    """``time × q × min(dw, class_weight_max) × r × f`` for one device."""
    class_weight = min(device.demand_weight, to_fraction(economics.class_weight_max))
    factor = ONE if device.has_passed_job else to_fraction(economics.new_device_availability_factor)
    return device.time * device.probes.fraction * class_weight * device.reliability * factor


def availability_scores(devices: Mapping[str, AvailabilityDevice], economics: Economics) -> dict[int, Fraction]:
    """``uid → V_m`` summed over the miner's eligible devices (keyed by ``device_pub``)."""
    scores: dict[int, Fraction] = defaultdict(Fraction)
    for pub in sorted(devices):
        dev = devices[pub]
        scores[dev.uid] += device_availability(dev, economics)
    return dict(sorted(scores.items()))
