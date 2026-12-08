"""``bundle_from_spec``: the one way components load a :class:`~spare.config.KeySpec` (no real wallet is read)."""

from __future__ import annotations

from typing import Any

import pytest

from spare.chain.keys import KeyBundle, KeyPolicyError, bundle_from_spec, dev_bundle
from spare.config import KeySpec, Network, Settings

MOCK = Settings(network=Network.MOCK)


def test_dev_uri_drops_the_coldkey_unless_asked() -> None:
    bundle = bundle_from_spec(KeySpec(dev_uri="//Spare/Miner/1"), MOCK)
    reference = dev_bundle("//Spare/Miner/1", "//Spare/Miner/1", MOCK)
    assert bundle.coldkey is None and bundle.hotkey is not None
    assert bundle.hotkey_ss58 == reference.hotkey_ss58 == bundle.coldkey_ss58  # one keypair serves as both
    full = bundle_from_spec(KeySpec(dev_uri="//Spare/Miner/1"), MOCK, need_coldkey=True)
    assert full.coldkey is not None and full.coldkey.ss58_address == reference.coldkey_ss58


@pytest.mark.parametrize("network", [Network.TEST, Network.FINNEY])
def test_dev_uri_refused_off_dev_networks(network: Network) -> None:
    settings = Settings.model_construct(network=network)  # settings validation bypassed: the key layer still refuses
    with pytest.raises(KeyPolicyError, match="dev key URIs"):
        bundle_from_spec(KeySpec(dev_uri="//Alice"), settings)


def test_forbidden_coldkey_refused() -> None:
    cold = dev_bundle("//Spare/Miner/2", None, MOCK).coldkey_ss58
    settings = Settings(network=Network.MOCK, forbidden_coldkeys=f"{cold}, 5Dummy")
    with pytest.raises(KeyPolicyError, match="forbidden"):
        bundle_from_spec(KeySpec(dev_uri="//Spare/Miner/2"), settings)


class _Key:
    def __init__(self, ss58: str) -> None:
        self.ss58_address = ss58


class _Wallet:
    """Stands in for ``bittensor.Wallet``: records how it was opened and whether the coldkey was unlocked."""

    opened: list[dict[str, Any]] = []
    unlocked = 0

    def __init__(self, **kwargs: Any) -> None:
        _Wallet.opened.append(kwargs)

    @property
    def coldkeypub(self) -> _Key:
        return _Key("5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty")

    @property
    def coldkey(self) -> _Key:
        _Wallet.unlocked += 1
        return _Key("5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty")

    @property
    def hotkey(self) -> _Key:
        return _Key("5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y")


def test_wallet_spec_opens_the_named_wallet_and_keeps_the_coldkey_locked(monkeypatch: pytest.MonkeyPatch) -> None:
    import bittensor

    monkeypatch.setattr(bittensor, "Wallet", _Wallet)
    _Wallet.opened, _Wallet.unlocked = [], 0
    locked = bundle_from_spec(KeySpec(wallet="spare-miner"), MOCK)
    assert isinstance(locked, KeyBundle) and locked.coldkey is None and _Wallet.unlocked == 0
    assert locked.hotkey_ss58 == "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"
    assert _Wallet.opened[-1] == {"name": "spare-miner", "hotkey": "default"}
    unlocked = bundle_from_spec(KeySpec(wallet="owner", hotkey="hk", path="/tmp/wallets"), MOCK,  # noqa: S108
                                need_coldkey=True)
    assert unlocked.coldkey is not None and _Wallet.unlocked == 1
    assert _Wallet.opened[-1] == {"name": "owner", "hotkey": "hk", "path": "/tmp/wallets"}  # noqa: S108
    forbidden = Settings(network=Network.MOCK, forbidden_coldkeys=locked.coldkey_ss58)
    with pytest.raises(KeyPolicyError, match="forbidden"):
        bundle_from_spec(KeySpec(wallet="spare-miner"), forbidden)
