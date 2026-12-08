"""Bootstrap a dev chain for the Spare demo and write one ``.env`` file per process into a run directory.

Works on the ``spare-fakechain`` server (``--network mock``, ``http://127.0.0.1:8790``) and on a subtensor
localnet (``--network local``, ``ws://127.0.0.1:9944``; :class:`~spare.chain.bittensor_admin.BittensorAdmin`
refuses anything that is not a local dev chain). Steps, all idempotent:

1. fund every dev coldkey from the faucet (``//Alice``);
2. create the subnet owned by ``//Spare/OwnerCold`` with owner hotkey ``//Spare/Owner`` (uid 0);
3. set the demo hyperparameters (weights rate limit 0, commit-reveal off, more commitment space, serving rate
   limit 0, the profile's tempo), feed the TAO/USD oracle, enable gamma and publish the gateway service URL;
4. register two validators with stake (and wait for their permits) and three miners;
5. write ``<run>/identities.json`` (public SS58 facts), ``<run>/trust.json`` (the owner coldkey's signed trust
   message), ``<run>/simca`` (the shared simulation CA, also copied into each miner's state) and
   ``<run>/env/<process>.env`` (``SPARE_TRUST_ANCHORS``, ``SPARE_STATUS_LIST`` and ``SPARE_SIM_ROOT_SPKI_SHA256``
   for every process; ``SPARE_GATEWAY__TRUST_FILE`` and ``SPARE_GATEWAY__ALLOWED_ORIGINS`` for the gateway;
   ``SPARE_MINER__VALIDATORS`` for the miners).

Usage::

    .venv/bin/python -m scripts.bootstrap --network mock --profile test --run-dir .spare-data/run
    .venv/bin/python -m scripts.bootstrap --network local --profile demo --run-dir .spare-data/run

Only dev URIs (public test keys) are used. Nothing private is printed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import shutil
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make ``scripts`` importable
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.devnet import (  # noqa: E402
    BUYBACK_URI,
    GATEWAY_KEY_URI,
    MINERS,
    OWNER,
    PLANS,
    TRUST_REVISION,
    VALIDATORS,
    Identities,
    Ports,
    ProfilePlan,
    fleet,
    gateway_env,
    miner_env,
    validator_env,
    write_env_file,
)
from spare.attestation.simca import SimCA  # noqa: E402
from spare.chain import AdminError, ChainAdapter, ChainAdmin, ChainError, admin_for, chain_from_settings  # noqa: E402
from spare.chain.keys import dev_bundle, keypair_from_dev_uri  # noqa: E402
from spare.config import (  # noqa: E402
    Network,
    NetworkMismatch,
    Profile,
    Settings,
    check_chain_matches_network,
    load_settings,
)
from spare.crypto import sr25519  # noqa: E402
from spare.protocol.common import RAO_PER_TAO  # noqa: E402
from spare.protocol.trust import trust_message  # noqa: E402

log = logging.getLogger("spare.bootstrap")

OWNER_FUNDS_RAO = 20_000 * RAO_PER_TAO  # localnet subnet lock cost is a few thousand TAO
ROLE_FUNDS_RAO = 2_000 * RAO_PER_TAO
BUYBACK_FUNDS_RAO = 5_000 * RAO_PER_TAO
VALIDATOR_STAKE_RAO = 1_000 * RAO_PER_TAO
COMMITMENT_SPACE = 20_000
SIMCA_DIR = "simca"
ENV_DIR = "env"
DATA_DIR = "data"
IDENTITIES_FILE = "identities.json"
TRUST_FILE = "trust.json"


@dataclass(frozen=True)
class ChainPlan:
    """What the bootstrap creates on chain."""

    plan: ProfilePlan
    service_url: str | None = None  # gateway public URL published with set_service (gamma rail); None: skip
    validator_stake_rao: int = VALIDATOR_STAKE_RAO
    permit_timeout_s: float = 120.0


def dev_settings(network: Network, endpoint: str, plan: ProfilePlan, **extra: object) -> Settings:
    """Settings for the bootstrap itself (dev URIs are only accepted on mock/local)."""
    if network not in (Network.MOCK, Network.LOCAL):
        raise SystemExit("bootstrap only runs on mock or local networks")
    return load_settings(network=network, chain_endpoint=endpoint, **plan.settings_kwargs(), **extra)


async def bootstrap_chain(chain: ChainAdapter, admin: ChainAdmin, settings: Settings, chain_plan: ChainPlan
                          ) -> Identities:
    """Create (or find) the subnet and every registration. Idempotent; returns the public identities."""
    owner = OWNER.bundle(settings)
    buyback = dev_bundle(BUYBACK_URI, None, settings)
    validators = [role.bundle(settings) for role in VALIDATORS]
    miners = [role.bundle(settings) for role in MINERS]
    await admin.fund(owner.coldkey_ss58, OWNER_FUNDS_RAO)
    await admin.fund(buyback.coldkey_ss58, BUYBACK_FUNDS_RAO)
    for who in (*validators, *miners):
        await admin.fund(who.coldkey_ss58, ROLE_FUNDS_RAO)
    netuid = await admin.ensure_subnet(owner)
    log.info("subnet %d owned by %s", netuid, owner.coldkey_ss58)
    await _hyperparameters(admin, netuid, chain_plan)
    if chain_plan.service_url:
        await _publish_service(chain, netuid, chain_plan.service_url, owner)
    uids = {OWNER.name: 0}
    for role, who in zip(VALIDATORS, validators, strict=True):
        uids[role.name] = await admin.register(netuid, who)
    for role, who in zip(MINERS, miners, strict=True):
        uids[role.name] = await admin.register(netuid, who)
    for who in validators:
        neuron = (await chain.metagraph(netuid)).by_hotkey(who.hotkey_ss58)
        if neuron is None or neuron.stake_rao < chain_plan.validator_stake_rao // 2:
            await admin.add_stake(netuid, who, chain_plan.validator_stake_rao)
    await wait_for_permits(chain, netuid, [v.hotkey_ss58 for v in validators], chain_plan.permit_timeout_s)
    log.info("registered %d validators and %d miners", len(validators), len(miners))
    return Identities(
        network=settings.network, chain_endpoint=settings.chain_endpoint or "", netuid=netuid,
        owner_hotkey=owner.hotkey_ss58, owner_coldkey=owner.coldkey_ss58,
        gateway_key=keypair_from_dev_uri(GATEWAY_KEY_URI, settings).ss58_address,
        buyback_coldkey=buyback.coldkey_ss58,
        validators={r.name: v.hotkey_ss58 for r, v in zip(VALIDATORS, validators, strict=True)},
        miners={r.name: m.hotkey_ss58 for r, m in zip(MINERS, miners, strict=True)}, uids=uids)


async def _hyperparameters(admin: ChainAdmin, netuid: int, chain_plan: ChainPlan) -> None:
    try:
        await admin.sudo_set(netuid, "admin_freeze_window", 0)
    except AdminError as exc:  # older runtimes have no freeze window; the admin waits it out instead
        log.warning("admin_freeze_window not set: %s", exc.name or exc)
    for name, value in (
        ("weights_set_rate_limit", 0),
        ("commit_reveal_weights_enabled", False),
        ("commitments_max_space", COMMITMENT_SPACE),
        ("serving_rate_limit", 0),
        ("tempo", chain_plan.plan.tempo),
        ("tao_usd_uusd", chain_plan.plan.tao_usd_uusd),
        ("gamma_enabled", True),
    ):
        await admin.sudo_set(netuid, name, value)


async def _publish_service(chain: ChainAdapter, netuid: int, url: str, owner: object) -> None:
    """Publish the gateway URL as the owner's gamma service (gamma spends need it); failures only warn."""
    try:
        result = await chain.set_service(netuid, url, owner)  # type: ignore[arg-type]
    except ChainError as exc:
        log.warning("set_service failed: %s", type(exc).__name__)
        return
    if not result.success:
        log.warning("set_service refused: %s", result.message)


async def wait_for_permits(chain: ChainAdapter, netuid: int, hotkeys: Sequence[str], timeout_s: float) -> None:
    """Wait until every hotkey holds a validator permit (permits are recomputed each epoch)."""
    deadline = time.monotonic() + timeout_s
    while True:
        graph = await chain.metagraph(netuid)
        missing = [h for h in hotkeys if (n := graph.by_hotkey(h)) is None or not n.validator_permit]
        if not missing:
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"{len(missing)} validator(s) got no permit within {timeout_s:.0f} s")
        await asyncio.sleep(min(1.0, max(0.05, await chain.block_time_s())))


def signed_trust(settings: Settings, ids: Identities) -> dict[str, str]:
    """The owner coldkey's signed trust statement naming the gateway key and the buyback coldkey."""
    message = trust_message(ids.gateway_key, ids.buyback_coldkey, TRUST_REVISION)
    owner_cold = keypair_from_dev_uri(OWNER.coldkey_uri, settings)
    if owner_cold.ss58_address != ids.owner_coldkey:
        raise RuntimeError("the owner coldkey URI does not match the subnet owner")
    return {"message": message, "signature": sr25519.sign(owner_cold, message.encode("utf-8")),
            "owner_coldkey": ids.owner_coldkey}


def miner_state_dir(data_dir: Path, index: int) -> Path:
    """Where ``spare-miner`` keeps its state for miner ``index`` (``Settings.state_dir('miner')``)."""
    return data_dir / f"miner-m{index}"


def write_run_dir(run_dir: Path, settings: Settings, ids: Identities, plan: ProfilePlan, ports: Ports, *,
                  rails: tuple[str, ...] = ("fake", "gamma"), ca: SimCA | None = None) -> dict[str, Path]:
    """Write identities, the trust statement, the shared sim CA and one env file per process.

    The env files carry everything a process needs (no CLI flags): the sim root pin and trust anchors for all, the
    trust file and the website's origins for the gateway, the validators' probe links for the miners.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    data_dir = (run_dir / DATA_DIR).resolve()
    env_dir = run_dir / ENV_DIR
    env_dir.mkdir(exist_ok=True)
    (run_dir / IDENTITIES_FILE).write_text(ids.to_json() + "\n", encoding="utf-8")
    trust_file = (run_dir / TRUST_FILE).resolve()
    trust_file.write_text(json.dumps(signed_trust(settings, ids), indent=2) + "\n", encoding="utf-8")
    ca = ca or SimCA.load_or_create(run_dir / SIMCA_DIR)
    if not (run_dir / SIMCA_DIR).exists():
        ca.save(run_dir / SIMCA_DIR)
    pin = ca.root_spki_sha256
    files: dict[str, Path] = {}
    files["gateway"] = env_dir / "gateway.env"
    write_env_file(files["gateway"], gateway_env(ids, plan, data_dir=data_dir, ports=ports, sim_root_spki_sha256=pin,
                                                 trust_file=trust_file, rails=rails))
    for i, role in enumerate(VALIDATORS, start=1):
        files[role.name] = env_dir / f"{role.name}.env"
        write_env_file(files[role.name], validator_env(ids, plan, role, i, data_dir=data_dir, ports=ports,
                                                       sim_root_spki_sha256=pin))
    phones = fleet()
    for i, role in enumerate(MINERS, start=1):
        files[role.name] = env_dir / f"{role.name}.env"
        write_env_file(files[role.name], miner_env(ids, plan, role, i, phones[role.name], data_dir=data_dir,
                                                   ports=ports, sim_root_spki_sha256=pin))
        target = miner_state_dir(data_dir, i) / "phones" / SIMCA_DIR
        if not target.exists():
            shutil.copytree(run_dir / SIMCA_DIR, target)
    return files


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="bootstrap", description="Bootstrap the Spare dev chain and run dir.")
    parser.add_argument("--network", choices=["mock", "local"], default="mock")
    parser.add_argument("--endpoint", help="chain endpoint (default: fakechain URL or ws://127.0.0.1:9944)")
    parser.add_argument("--profile", choices=[p.value for p in PLANS], default=Profile.DEMO.value,
                        help="timing plan of the dev network (scripts/devnet.py PLANS)")
    parser.add_argument("--run-dir", type=Path, default=Path(".spare-data/run"))
    parser.add_argument("--no-gamma", action="store_true", help="leave the gamma rail off the gateway")
    return parser.parse_args(argv)


def default_endpoint(network: Network, ports: Ports) -> str:
    return f"http://127.0.0.1:{ports.fakechain}" if network is Network.MOCK else "ws://127.0.0.1:9944"


async def run(args: argparse.Namespace, ports: Ports | None = None) -> Identities:
    """Bootstrap the chain named by ``args`` and write the run directory."""
    ports = ports or Ports()
    network = Network(args.network)
    plan = PLANS[Profile(args.profile)]
    endpoint = args.endpoint or default_endpoint(network, ports)
    settings = dev_settings(network, endpoint, plan)
    chain = chain_from_settings(settings)
    await chain.connect()
    try:
        check_chain_matches_network(network, await chain.genesis_hash())  # dev keys never reach a public chain
        admin = admin_for(chain, settings)
        rails = ("fake",) if args.no_gamma else ("fake", "gamma")
        service = None if args.no_gamma else f"http://127.0.0.1:{ports.gateway}"
        ids = await bootstrap_chain(chain, admin, settings, ChainPlan(plan, service_url=service))
    finally:
        await chain.close()
    files = write_run_dir(args.run_dir, settings, ids, plan, ports, rails=rails)
    log.info("wrote %d env files under %s", len(files), args.run_dir / ENV_DIR)
    return ids


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args = parse_args(argv)
    try:
        ids = asyncio.run(run(args))
    except (ChainError, TimeoutError, NetworkMismatch) as exc:
        log.error("bootstrap failed: %s: %s", type(exc).__name__, exc)
        return 1
    print(f"netuid {ids.netuid} on {ids.network.value} ({ids.chain_endpoint}); run dir {args.run_dir}")
    for name, uid in sorted(ids.uids.items(), key=lambda item: item[1]):
        print(f"  uid {uid:>2}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

__all__ = ["ChainPlan", "bootstrap_chain", "dev_settings", "signed_trust", "wait_for_permits",
           "write_run_dir"]
