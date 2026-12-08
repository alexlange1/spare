"""The wired gateway: every service of one running gateway, built by :func:`spare.gateway.app.create_app`."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..attestation.status import StatusListClient
from ..chain.adapter import ChainAdapter
from ..config import Settings
from ..net.btauth import NonceStore
from ..protocol.ledger import Rail
from ..protocol.trust import TrustInfo
from .auth import Auth
from .billing import Billing
from .buyback import BuybackService
from .db import Database
from .hub import Hub
from .keys import GatewayKeys
from .leases import LeaseService
from .ledger_writer import LedgerWriter
from .neurons import NeuronCache
from .rails import CardRail, FakeRail, GammaRail, PaymentRail
from .registry import Registry
from .stats import StatsService
from .stream import StreamHub
from .util import Clock, TaskSupervisor


@dataclass
class Gateway:
    """Services of one gateway instance (shared by the REST routes, the MCP server and the background loops)."""

    settings: Settings
    chain: ChainAdapter
    db: Database
    keys: GatewayKeys
    clock: Clock
    pepper: bytes
    auth: Auth
    billing: Billing
    fake: FakeRail
    gamma: GammaRail
    card: CardRail
    registry: Registry
    neurons: NeuronCache
    hub: Hub
    streams: StreamHub
    leases: LeaseService
    ledger: LedgerWriter
    buyback: BuybackService
    stats: StatsService
    trust: TrustInfo
    supervisor: TaskSupervisor
    status_lists: StatusListClient | None
    nonce_store: NonceStore | None
    chain_ok: bool = field(default=False)

    @property
    def rails(self) -> dict[Rail, PaymentRail]:
        return {Rail.FAKE: self.fake, Rail.GAMMA: self.gamma, Rail.CARD: self.card}

    async def relay_allowed(self, hotkey: str) -> bool:
        """Validators with a permit, or hotkeys listed in ``GatewayConfig.validator_hotkeys``."""
        if hotkey in self.settings.gateway.validator_hotkeys:
            return True
        return await self.neurons.has_permit(hotkey)
