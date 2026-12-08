"""Error types of the ledger package."""

from __future__ import annotations


class LedgerError(ValueError):
    """Base class for ledger failures."""


class LeafBuildError(LedgerError):
    """The gateway's facts cannot form a valid ledger leaf."""


class PeriodBuildError(LedgerError):
    """The inputs cannot form a valid period file."""
