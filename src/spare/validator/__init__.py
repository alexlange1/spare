"""Spare validator (docs/ARCHITECTURE.md §6, §10, §14, §15).

Modules: :mod:`.store` (SQLite state), :mod:`.chainwatch` (incremental chain scan), :mod:`.probe_server`
(``WS /v1/probe``), :mod:`.bundles` (attestation admission), :mod:`.devicesets` (``sd1`` commitments),
:mod:`.probes` (liveness), :mod:`.hidden_jobs` (test rentals), :mod:`.ledger_check` (ledger verification),
:mod:`.runner` (scoring and weights), :mod:`.status_api` (HTTP surface), :mod:`.service` (assembly) and
:mod:`.main` (the ``spare-validator`` CLI).
"""
