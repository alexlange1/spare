"""Spare miner host (docs/ARCHITECTURE.md §8): phones, attestation periods, leases, hub and probe links.

* ``fleet``         phones: enrollment, announcements, health, nonce answers
* ``attest``        attestation bundles and ``sd1`` device-set commitments per attestation period
* ``sessions``      leases: START/TICK/END receipts, actions with deadlines, frames, expiry, reboots
* ``store``         SQLite state (open leases, outbox, commits)
* ``hub_client``    the gateway hub link; ``probe_client`` the validator probe links; ``link`` their base
* ``public_api``    optional btauth fallback endpoint; ``status`` the local status server
* ``host``          :class:`MinerHost`, which wires everything; ``main`` the ``spare-miner`` CLI
"""

from .host import HOST_VERSION, HostOptions, MinerHost

__all__ = ["HOST_VERSION", "HostOptions", "MinerHost"]
