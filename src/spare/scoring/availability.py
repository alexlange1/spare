"""Availability scores of verified standby phones (docs/ARCHITECTURE.md §10.7).

``V_m = Σ_devices uptime × min(dw, class_weight_max) × r × f``. Uptime counts only probes of devices that
were in that period's ``available_root`` and never ``UNKNOWN`` probes (neither the probe link nor the relay
answered), so a gateway outage neither helps nor hurts a miner. ``f`` is the new-device factor (0.5) until
the phone's first passed hidden job.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from ..config import Economics
from ..protocol.status import ProbeOutcome
from .exact import ONE, ratio, to_fraction
from .inputs import ProbeResult


@dataclass(frozen=True)
class Uptime:
    """Counted probes of one device: answered correctly vs. all that count (OK, BAD_SIG, TIMEOUT)."""

    ok: int
    total: int

    @property
    def fraction(self) -> Fraction:
        return ratio(self.ok, self.total)


NO_PROBES = Uptime(ok=0, total=0)


def probe_counts(probe: ProbeResult) -> bool:
    """True if the probe enters uptime: the device was offered for rent and the outcome is known."""
    return probe.in_available_set and probe.outcome is not ProbeOutcome.UNKNOWN


def uptime_by_device(probes: Iterable[ProbeResult]) -> dict[str, Uptime]:
    """``device_pub → Uptime`` over the counted probes. Devices with none are absent."""
    ok: dict[str, int] = defaultdict(int)
    total: dict[str, int] = defaultdict(int)
    for probe in probes:
        if not probe_counts(probe):
            continue
        total[probe.device_pub] += 1
        ok[probe.device_pub] += int(probe.outcome is ProbeOutcome.OK)
    return {pub: Uptime(ok[pub], total[pub]) for pub in sorted(total)}


@dataclass(frozen=True)
class AvailabilityDevice:
    """What the availability score of one eligible device depends on."""

    uid: int
    uptime: Uptime
    demand_weight: Fraction
    reliability: Fraction
    has_passed_job: bool


def device_availability(device: AvailabilityDevice, economics: Economics) -> Fraction:
    """``uptime × min(dw, class_weight_max) × r × f`` for one device."""
    class_weight = min(device.demand_weight, to_fraction(economics.class_weight_max))
    factor = ONE if device.has_passed_job else to_fraction(economics.new_device_availability_factor)
    return device.uptime.fraction * class_weight * device.reliability * factor


def availability_scores(devices: Mapping[str, AvailabilityDevice], economics: Economics) -> dict[int, Fraction]:
    """``uid → V_m`` summed over the miner's eligible devices (keyed by ``device_pub``)."""
    scores: dict[int, Fraction] = defaultdict(Fraction)
    for pub in sorted(devices):
        dev = devices[pub]
        scores[dev.uid] += device_availability(dev, economics)
    return dict(sorted(scores.items()))
