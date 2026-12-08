"""Chain administration for bootstrap scripts and tests (never used by long-running components).

Both chains implement it: :class:`spare.chain.fake.FakeChain` and
:class:`spare.chain.bittensor_admin.BittensorAdmin` (localnet only; refuses test and finney for every
sudo call). One ``scripts/bootstrap.py`` drives either.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .adapter import TxResult
from .keys import KeyBundle


@runtime_checkable
class ChainAdmin(Protocol):
    async def ensure_subnet(self, owner: KeyBundle) -> int:
        """Register a subnet owned by ``owner`` (coldkey + hotkey) if needed, start it, return netuid."""
        ...

    async def register(self, netuid: int, who: KeyBundle) -> int:
        """Burned-register ``who.hotkey`` on ``netuid`` (paid by ``who.coldkey``), return the uid."""
        ...

    async def fund(self, ss58: str, amount_rao: int) -> None:
        """Transfer TAO from the dev faucet (localnet: //Alice) to ``ss58``."""
        ...

    async def add_stake(self, netuid: int, who: KeyBundle, amount_rao: int) -> None:
        """Stake to ``who.hotkey`` from ``who.coldkey`` (gives validators a permit)."""
        ...

    async def sudo_set(self, netuid: int, name: str, value: int | bool) -> None:
        """Dev-chain hyperparameter override, e.g. ``weights_set_rate_limit``, ``commit_reveal_weights_enabled``,
        ``tempo``, ``commitments_max_space``."""
        ...

    async def mint_gamma(self, netuid: int, who: KeyBundle, amount_rao: int) -> TxResult: ...
