"""Key loading with safety rails (docs/ARCHITECTURE.md §12).

A :class:`KeyBundle` holds an optional coldkey keypair, the coldkey SS58 and an optional hotkey keypair.
It satisfies the duck-typed ``bt.KeyedWallet`` shape (``coldkey``, ``coldkeypub``, ``hotkey``).

Dev URIs such as ``//Alice`` or ``//Spare/Miner/1`` are accepted only on dev networks (mock, local).
Any coldkey in ``Settings.forbidden_coldkey_set()`` is refused, compared as public-key bytes (an entry in any SS58
format matches) against the public coldkey and, when it is loaded, the coldkey that signs; an entry that is not an
SS58 address is an error, never a silently disabled guard. A wallet whose coldkey file and ``coldkeypub.txt`` name
different keys is refused. Nothing here ever prints a mnemonic. Components load their keys from a
:class:`~spare.config.KeySpec` with :func:`bundle_from_spec`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..config import KeySpec, Settings


class KeyPolicyError(RuntimeError):
    """Raised when a key would violate a safety rule."""


@dataclass(frozen=True)
class KeyBundle:
    coldkey: Any | None  # bittensor Keypair with private key, or None if only the hotkey signs
    coldkeypub: Any  # bittensor Keypair (public only) or an object with .ss58_address
    hotkey: Any | None  # bittensor Keypair with private key

    @property
    def coldkey_ss58(self) -> str:
        return str(self.coldkeypub.ss58_address)

    @property
    def hotkey_ss58(self) -> str:
        if self.hotkey is None:
            raise KeyPolicyError("this key bundle has no hotkey")
        return str(self.hotkey.ss58_address)


def _keypair_cls() -> Any:
    from bittensor.keyfiles import Keypair  # imported lazily: tests that never sign stay fast

    return Keypair


def keypair_from_dev_uri(uri: str, settings: Settings) -> Any:
    """In-memory sr25519 keypair from a dev URI. Refused outside dev networks."""
    if not settings.is_dev_network:
        raise KeyPolicyError(f"dev key URIs are only allowed on mock/local networks, not {settings.network.value}")
    if not uri.startswith("//"):
        raise KeyPolicyError("dev URIs must start with //")
    return _keypair_cls().create_from_uri(uri)


def dev_bundle(coldkey_uri: str, hotkey_uri: str | None, settings: Settings) -> KeyBundle:
    """Key bundle from dev URIs (mock and local networks only)."""
    cold = keypair_from_dev_uri(coldkey_uri, settings)
    hot = keypair_from_dev_uri(hotkey_uri, settings) if hotkey_uri else None
    bundle = KeyBundle(coldkey=cold, coldkeypub=cold.public_only(), hotkey=hot)
    check_not_forbidden(bundle, settings)
    return bundle


def wallet_bundle(name: str, hotkey: str, path: str | None, settings: Settings, *, need_coldkey: bool) -> KeyBundle:
    """Key bundle from an on-disk bittensor wallet. The coldkey is unlocked only if ``need_coldkey``.

    Raises:
        KeyPolicyError: the unlocked coldkey is not the key ``coldkeypub.txt`` names, or a coldkey is forbidden.
    """
    import bittensor as bt

    kwargs: dict[str, Any] = {"name": name, "hotkey": hotkey}
    if path:
        kwargs["path"] = path
    wallet = bt.Wallet(**kwargs)
    cold_pub = wallet.coldkeypub
    coldkey = wallet.coldkey if need_coldkey else None
    if coldkey is not None and _public_key(coldkey.ss58_address) != _public_key(cold_pub.ss58_address):
        raise KeyPolicyError("the wallet's coldkey and its coldkeypub.txt name different keys")
    bundle = KeyBundle(coldkey=coldkey, coldkeypub=cold_pub, hotkey=wallet.hotkey)
    check_not_forbidden(bundle, settings)
    return bundle


def bundle_from_spec(spec: KeySpec, settings: Settings, *, need_coldkey: bool = False) -> KeyBundle:
    """The key bundle a :class:`~spare.config.KeySpec` names.

    * ``dev_uri`` (mock and local networks only): one dev keypair serves as hotkey and coldkey (:func:`dev_bundle`);
    * ``wallet``: an on-disk bittensor wallet with hotkey ``spec.hotkey`` (default ``"default"``) under
      ``spec.path`` (:func:`wallet_bundle`).

    The coldkey's private key is kept only with ``need_coldkey`` (a wallet's coldkey is then unlocked); otherwise
    the bundle carries just the public coldkey. Every bundle is checked against the forbidden coldkeys.

    Raises:
        KeyPolicyError: a dev URI off dev networks, or a forbidden coldkey.
    """
    if spec.dev_uri is not None:
        full = dev_bundle(spec.dev_uri, spec.dev_uri, settings)
        bundle = full if need_coldkey else KeyBundle(coldkey=None, coldkeypub=full.coldkeypub, hotkey=full.hotkey)
    elif spec.wallet is not None:
        bundle = wallet_bundle(spec.wallet, spec.hotkey or "default", spec.path, settings, need_coldkey=need_coldkey)
    else:  # KeySpec's validator guarantees exactly one source
        raise KeyPolicyError("the key spec names neither a dev URI nor a wallet")
    check_not_forbidden(bundle, settings)
    return bundle


def check_not_forbidden(bundle: KeyBundle, settings: Settings) -> None:
    """Refuse a bundle whose public coldkey or, when loaded, signing coldkey is on the forbidden list.

    Raises:
        KeyPolicyError: a forbidden coldkey, or a forbidden-list entry that is not an SS58 address.
    """
    entries = settings.forbidden_coldkey_set()
    if not entries:
        return
    forbidden: set[bytes] = set()
    for entry in entries:
        try:
            forbidden.add(_public_key(entry))
        except ValueError:
            raise KeyPolicyError("the forbidden coldkey list holds an entry that is not an SS58 address") from None
    keys = {_public_key(bundle.coldkey_ss58)}
    if bundle.coldkey is not None:
        keys.add(_public_key(bundle.coldkey.ss58_address))
    if keys & forbidden:
        raise KeyPolicyError("this coldkey is on the forbidden list and must never be used by Spare")


def _public_key(ss58: str) -> bytes:
    """The 32 public-key bytes of an SS58 address in any format. Raises ValueError for a malformed one."""
    try:
        return bytes(_keypair_cls()(ss58_address=ss58).public_key)
    except Exception as exc:  # the native keypair raises ValueError (and TypeError for non-strings)
        raise ValueError("not an SS58 address") from exc
