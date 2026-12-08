"""Prometheus metrics of one miner host (a registry per host, so several hosts can share a process in tests)."""

from __future__ import annotations

from ..obs import MetricsRegistry


class MinerMetrics:
    """Counters and gauges the host updates; rendered by the status server's ``/metrics``."""

    def __init__(self, registry: MetricsRegistry | None = None) -> None:
        self.registry = registry or MetricsRegistry()
        r = self.registry
        self.leases_started = r.counter("spare_miner_leases_started_total", "Leases started on a phone.")
        self.leases_failed = r.counter("spare_miner_leases_failed_total", "Lease starts that failed.")
        self.leases_ended = r.counter("spare_miner_leases_ended_total", "Leases ended, by reason.", ("reason",))
        self.receipts = r.counter("spare_miner_receipts_total", "Phone-signed receipts recorded.", ("kind",))
        self.actions = r.counter("spare_miner_actions_total", "Renter actions run.", ("action", "ok"))
        self.nonces = r.counter("spare_miner_nonces_total", "Liveness nonces answered.", ("link", "ok"))
        self.nonce_refusals = r.counter("spare_miner_nonce_refusals_total",
                                        "Probe-link requests and messages refused without asking a phone.",
                                        ("reason",))
        self.frames = r.counter("spare_miner_frames_total", "Live frames sent to the gateway.")
        self.bundles = r.counter("spare_miner_bundles_total", "Attestation bundles built.", ("ok",))
        self.commits = r.counter("spare_miner_device_set_commits_total", "sd1 device-set commitments.", ("ok",))
        self.outbox_acked = r.counter("spare_miner_outbox_acked_total", "Outbox messages acknowledged.")
        self.phones = r.gauge("spare_miner_phones", "Phones by state.", ("state",))
        self.link_up = r.gauge("spare_miner_link_up", "1 while a link is connected.", ("link",))
        self.outbox = r.gauge("spare_miner_outbox_messages", "Messages waiting for the gateway.")
        self.open_leases = r.gauge("spare_miner_open_leases", "Leases running on phones.")
        self.clock_offset = r.gauge("spare_miner_gateway_clock_offset_ms", "Estimated gateway - host clock.")
        self.attest_period = r.gauge("spare_miner_attest_period", "Current attestation period.")
