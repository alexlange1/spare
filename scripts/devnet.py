"""The dev network every script and the integration tests share: roles, dev key URIs, phones, ports, timing.

Everything here is public test material. Dev URIs such as ``//Spare/Miner/1`` are well-known test keys that
:mod:`spare.chain.keys` accepts on mock and local networks only; nothing in this module reads a wallet.

The fleet is the demo scenario of docs/dev/running-locally.md:

* miner 1: three honest phones;
* miner 2: two honest phones and a clone (same serial and model as miner 1's first phone);
* miner 3: one phone attested by an untrusted root and one phone whose sessions fail 30 % of the time
  (seeded, so its first three sessions fail).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import Network, Profile, Settings, SimPhoneSpec
from spare.phones.sim import derive_serial

FAUCET_URI = "//Alice"
GATEWAY_KEY_URI = "//Spare/GatewayKey"
BUYBACK_URI = "//Spare/Buyback"
TAO_USD_UUSD = 400_000_000  # $400 per TAO, fed to the chain's TAO/USD oracle
UNRELIABLE_SEED = 24  # with session_fail_rate 0.3 the first three session draws of phone index 1 fail
TRUST_REVISION = 1


@dataclass(frozen=True)
class Role:
    """One on-chain identity: a hotkey URI and the coldkey URI that owns and pays for it."""

    name: str
    hotkey_uri: str
    coldkey_uri: str

    def bundle(self, settings: Settings) -> KeyBundle:
        """The dev key bundle (mock/local networks only)."""
        return dev_bundle(self.coldkey_uri, self.hotkey_uri, settings)


OWNER = Role("owner", "//Spare/Owner", "//Spare/OwnerCold")
VALIDATORS = tuple(Role(f"validator-{i}", f"//Spare/Validator/{i}", f"//Spare/ValidatorCold/{i}") for i in (1, 2))
MINERS = tuple(Role(f"miner-{i}", f"//Spare/Miner/{i}", f"//Spare/MinerCold/{i}") for i in (1, 2, 3))


def fleet() -> dict[str, tuple[SimPhoneSpec, ...]]:
    """Simulated phones per miner role name (deterministic: every random choice derives from the seeds)."""
    m1 = (SimPhoneSpec(index=0, seed=1, model="Pixel 8a"),
          SimPhoneSpec(index=1, seed=1, model="Pixel 9"),
          SimPhoneSpec(index=2, seed=1, model="Pixel 8a"))
    clone = SimPhoneSpec(index=2, seed=2, model=m1[0].model, serial=derive_serial(m1[0]))
    m2 = (SimPhoneSpec(index=0, seed=2, model="Pixel 9"), SimPhoneSpec(index=1, seed=2, model="Pixel 8a"), clone)
    m3 = (SimPhoneSpec(index=0, seed=3, model="Pixel 8a", root="untrusted"),
          SimPhoneSpec(index=1, seed=UNRELIABLE_SEED, model="Pixel 9", session_fail_rate=0.3))
    return {"miner-1": m1, "miner-2": m2, "miner-3": m3}


@dataclass(frozen=True)
class ProfilePlan:
    """Chain and timing choices for one profile."""

    profile: Profile
    timing_overrides: Mapping[str, float] = field(default_factory=dict)
    tempo: int = 20
    fake_block_time_s: float = 0.25
    tao_usd_uusd: int = TAO_USD_UUSD  # oracle price; the demo uses a low one so small revenue reaches a buyback

    def settings_kwargs(self) -> dict[str, object]:
        return {"profile": self.profile, "timing_overrides": dict(self.timing_overrides),
                "fake_block_time_s": self.fake_block_time_s}


# On top of the test profile: 20 s attestation periods (200 blocks of 0.1 s) instead of 4 s, so bundles do not churn
# while separate processes start, probes with a timeout a busy laptop meets, and the gateway's liveness nonces at half
# the probe interval as in every profile (at the test profile's 0.5 s they would take the host's whole nonce budget
# for the gateway).
TEST_TIMING: dict[str, float] = {"attest_period_blocks": 200, "probe_interval_s": 2.0, "probe_timeout_s": 1.5,
                                 "liveness_interval_s": 1.0}

# The website's dev server (``npm run dev`` in web/): its console opens the gateway's live-stream WebSocket.
WEB_ORIGINS: tuple[str, ...] = ("http://localhost:3400", "http://127.0.0.1:3400")

PLANS: dict[Profile, ProfilePlan] = {
    Profile.TEST: ProfilePlan(Profile.TEST, TEST_TIMING, tempo=10, fake_block_time_s=0.1),
    # $2 per TAO: the chain's 0.002 TAO minimum stake is $0.004, so a few seconds of rentals per buyback interval
    # already burn on chain in a short demo.
    Profile.DEMO: ProfilePlan(Profile.DEMO, {}, tempo=20, fake_block_time_s=0.25, tao_usd_uusd=2_000_000),
}


@dataclass(frozen=True)
class Ports:
    """Localhost ports of the multi-process stack."""

    fakechain: int = 8790
    gateway: int = 8710
    validators: tuple[int, ...] = (8721, 8722)  # validator i (1-based) listens on validators[i - 1]
    miner_status: tuple[int, ...] = (8731, 8732, 8733)  # miner i serves /readyz on miner_status[i - 1]

    def validator(self, i: int) -> int:
        return self.validators[i - 1]

    def miner(self, i: int) -> int:
        return self.miner_status[i - 1]


@dataclass(frozen=True)
class Identities:
    """Public facts every process agrees on (SS58 only, no key material)."""

    network: Network
    chain_endpoint: str
    netuid: int
    owner_hotkey: str
    owner_coldkey: str
    gateway_key: str
    buyback_coldkey: str
    validators: dict[str, str]  # role name -> hotkey
    miners: dict[str, str]  # role name -> hotkey
    uids: dict[str, int]  # role name -> uid

    def to_json(self) -> str:
        data = {**self.__dict__, "network": self.network.value}
        return json.dumps(data, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> Identities:
        data = json.loads(text)
        data["network"] = Network(data["network"])
        return cls(**data)


# ---------------------------------------------------------------------------------------------- env files


def _json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def common_env(ids: Identities, plan: ProfilePlan, *, data_dir: Path, gateway_url: str,
               sim_root_spki_sha256: str) -> dict[str, str]:
    """Settings shared by every process (``SPARE_*`` environment variables), including the attestation trust: the
    shared simulation CA's root (pinned by the gateway's admission and the validators) and no status list."""
    env = {
        "SPARE_NETWORK": ids.network.value,
        "SPARE_CHAIN_ENDPOINT": ids.chain_endpoint,
        "SPARE_NETUID": str(ids.netuid),
        "SPARE_PROFILE": plan.profile.value,
        "SPARE_DATA_DIR": str(data_dir),
        "SPARE_OWNER_HOTKEY": ids.owner_hotkey,
        "SPARE_GATEWAY_KEY": ids.gateway_key,
        "SPARE_BUYBACK_COLDKEY": ids.buyback_coldkey,
        "SPARE_GATEWAY_URL": gateway_url,
        "SPARE_FAKE_BLOCK_TIME_S": str(plan.fake_block_time_s),
        "SPARE_TRUST_ANCHORS": "sim",
        "SPARE_STATUS_LIST": "none",
        "SPARE_SIM_ROOT_SPKI_SHA256": sim_root_spki_sha256,
    }
    if plan.timing_overrides:
        env["SPARE_TIMING_OVERRIDES"] = _json(dict(plan.timing_overrides))
    return env


def gateway_env(ids: Identities, plan: ProfilePlan, *, data_dir: Path, ports: Ports, sim_root_spki_sha256: str,
                trust_file: Path, rails: tuple[str, ...] = ("fake", "gamma")) -> dict[str, str]:
    """The gateway: its dev keys, the owner-signed trust file and the website's origins for the live stream."""
    url = f"http://127.0.0.1:{ports.gateway}"
    return {
        **common_env(ids, plan, data_dir=data_dir, gateway_url=url, sim_root_spki_sha256=sim_root_spki_sha256),
        "SPARE_INSTANCE": "gw",
        "SPARE_GATEWAY__LISTEN": f"127.0.0.1:{ports.gateway}",
        "SPARE_GATEWAY__PUBLIC_URL": url,
        "SPARE_GATEWAY__OWNER__DEV_URI": OWNER.hotkey_uri,
        "SPARE_GATEWAY__SIGNING_KEY__DEV_URI": GATEWAY_KEY_URI,
        "SPARE_GATEWAY__BUYBACK__DEV_URI": BUYBACK_URI,
        "SPARE_GATEWAY__RAILS": _json(list(rails)),
        "SPARE_GATEWAY__TRUST_FILE": str(trust_file),
        "SPARE_GATEWAY__ALLOWED_ORIGINS": _json(list(WEB_ORIGINS)),
    }


def validator_env(ids: Identities, plan: ProfilePlan, role: Role, index: int, *, data_dir: Path, ports: Ports,
                  sim_root_spki_sha256: str) -> dict[str, str]:
    port = ports.validator(index)
    return {
        **common_env(ids, plan, data_dir=data_dir, gateway_url=f"http://127.0.0.1:{ports.gateway}",
                     sim_root_spki_sha256=sim_root_spki_sha256),
        "SPARE_INSTANCE": f"v{index}",
        "SPARE_VALIDATOR__KEY__DEV_URI": role.hotkey_uri,
        "SPARE_VALIDATOR__LISTEN": f"127.0.0.1:{port}",
        "SPARE_VALIDATOR__PUBLIC_URL": f"http://127.0.0.1:{port}",
    }


def validator_links(ids: Identities, ports: Ports) -> dict[str, str]:
    """Static probe links for the miners: validator hotkey -> its probe base URL. A localnet refuses loopback axons
    (``InvalidIpAddress``), so metagraph discovery finds no validator there."""
    return {ids.validators[role.name]: f"ws://127.0.0.1:{ports.validator(i)}" for i, role in enumerate(VALIDATORS, 1)}


def miner_env(ids: Identities, plan: ProfilePlan, role: Role, index: int, phones: tuple[SimPhoneSpec, ...], *,
              data_dir: Path, ports: Ports, sim_root_spki_sha256: str) -> dict[str, str]:
    return {
        **common_env(ids, plan, data_dir=data_dir, gateway_url=f"http://127.0.0.1:{ports.gateway}",
                     sim_root_spki_sha256=sim_root_spki_sha256),
        "SPARE_INSTANCE": f"m{index}",
        "SPARE_MINER__KEY__DEV_URI": role.hotkey_uri,
        "SPARE_MINER__COUNTRY": ("DE", "US", "BR")[(index - 1) % 3],
        "SPARE_MINER__STATUS_LISTEN": f"127.0.0.1:{ports.miner(index)}",
        "SPARE_MINER__SIM_PHONES": _json([spec.model_dump(mode="json") for spec in phones]),
        "SPARE_MINER__VALIDATORS": _json(validator_links(ids, ports)),
    }


def write_env_file(path: Path, env: Mapping[str, str]) -> None:
    """Write ``KEY='value'`` lines (single-quoted, so JSON values survive ``set -a; source``)."""
    lines = ["# generated by scripts/bootstrap.py: dev settings only, no private key material"]
    for key in sorted(env):
        value = env[key]
        if "'" in value or "\n" in value:
            raise ValueError(f"{key} cannot be written to an env file")
        lines.append(f"{key}='{value}'")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_env_file(path: Path) -> dict[str, str]:
    """Inverse of :func:`write_env_file` (also accepts unquoted and double-quoted values)."""
    from dotenv import dotenv_values

    return {k: v for k, v in dotenv_values(path).items() if v is not None}
