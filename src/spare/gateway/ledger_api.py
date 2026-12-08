"""Public ledger reads (no auth): head, period files, the receipts and candidates behind a leaf, and the
available set behind ``available_root``. Validators recompute every root from these."""

from __future__ import annotations

import json

from fastapi import APIRouter, Path
from pydantic import TypeAdapter

from ..protocol.ledger import LeafKind, PeriodFile
from ..protocol.receipts import Receipt
from ..protocol.renter import ErrorCode
from ..protocol.status import LedgerHead
from .db import Database
from .errors import ApiError
from .ledger_writer import LedgerWriter

_RECEIPT = TypeAdapter(Receipt)


def ledger_router(writer: LedgerWriter, db: Database) -> APIRouter:
    router = APIRouter(prefix="/v1/ledger", tags=["ledger"])

    async def load(period: int) -> PeriodFile:
        pf = await writer.period_file(period)
        if pf is None:
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, f"period {period} is not closed")
        return pf

    @router.get("/head", response_model=LedgerHead)
    async def head() -> LedgerHead:
        current = await writer.head()
        if current is None:
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, "no ledger period has closed yet")
        return current

    @router.get("/periods/{period}", response_model=PeriodFile)
    async def period_file(period: int = Path(ge=0)) -> PeriodFile:
        return await load(period)

    @router.get("/periods/{period}/leaves/{index}/receipts", response_model=list[Receipt])
    async def receipts(period: int = Path(ge=0), index: int = Path(ge=0)) -> list[Receipt]:
        pf = await load(period)
        if index >= len(pf.leaves):
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, "no such leaf")
        leaf = pf.leaves[index]
        if leaf.kind is not LeafKind.LEASE or leaf.receipt_count == 0:
            return []
        async with db.read() as tx:
            raw = await tx.receipts(leaf.lease_id)
        ordered = sorted((_RECEIPT.validate_json(r) for r in raw), key=lambda r: r.body.seq)
        return ordered[:leaf.receipt_count]

    @router.get("/periods/{period}/leaves/{index}/candidates", response_model=list[str])
    async def candidates(period: int = Path(ge=0), index: int = Path(ge=0)) -> list[str]:
        pf = await load(period)
        if index >= len(pf.leaves):
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, "no such leaf")
        async with db.read() as tx:
            rec = await tx.lease(pf.leaves[index].lease_id)
        if rec is None:
            return []
        return sorted(f"{pub}|{idle}" for pub, idle in json.loads(rec.candidates_json))

    @router.get("/periods/{period}/available", response_model=list[str])
    async def available(period: int = Path(ge=0)) -> list[str]:
        pubs = await writer.available(period)
        if pubs is None:
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, f"period {period} is not closed")
        return pubs

    return router
