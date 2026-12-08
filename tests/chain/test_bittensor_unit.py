"""Offline tests of the bittensor adapter and admin: outcome translation, prices and the localnet guard."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from bittensor._transport.errors import StateDiscardedError
from bittensor.result import ChainError as SdkChainError
from bittensor.result import ErrorCode, ExtrinsicResult, RpcConnectionError
from bittensor.settings import default_archive_endpoints

from spare.chain import SUDO_PARAMETERS, ChainAdapter, ChainUnavailable, StateUnavailable, TxResult, admin_for
from spare.chain.bittensor_adapter import (
    BittensorChain,
    accepted_tao_usd_price,
    tx_result,
)
from spare.chain.bittensor_admin import BittensorAdmin, LocalnetOnly, _sudo_calls, is_local_endpoint
from spare.config import FINNEY_GENESIS, load_settings

from .helpers import bundle

LOCAL_GENESIS = "c916ead137347a6ee33da9fdb69973a1c17f24d2f57f98daed7457aa76ad1f83"


class _Substrate:
    def __init__(self, genesis: str) -> None:
        self.genesis = genesis

    async def block_hash(self, block: int | None = None) -> str:
        return "0x" + self.genesis.upper()


def _client(
    endpoint: str, genesis: str = LOCAL_GENESIS, sudo: str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
) -> Any:
    async def query(item: Any, params: Any = None, *, block: int | None = None) -> Any:
        return sudo

    return SimpleNamespace(endpoint=endpoint, _substrate=_Substrate(genesis), query=query)


def _chain(endpoint: str = "ws://127.0.0.1:9944", **kwargs: Any) -> BittensorChain:
    return BittensorChain("local", endpoint, client=_client(endpoint, **kwargs))


def test_bittensor_chain_is_a_chain_adapter() -> None:
    assert isinstance(_chain(), ChainAdapter)


def test_successful_results_carry_block_and_index() -> None:
    result = ExtrinsicResult(success=True, message="Success", extrinsic_id="3044-0002", data={"x": object()})
    tx = tx_result(result)
    assert (tx.success, tx.block, tx.extrinsic_index, tx.message) == (True, 3044, 2, "Success")
    assert isinstance(tx.data["x"], str)


def test_dispatch_errors_become_their_pallet_name() -> None:
    error = SdkChainError("Space Limit Exceeded for the current interval", "SpaceLimitExceeded")
    tx = tx_result(ExtrinsicResult(success=False, message=error.message, extrinsic_id="10-0001", error=error))
    assert tx == TxResult(False, 10, 1, "SpaceLimitExceeded")


def test_preflight_codes_map_to_chain_names() -> None:
    error = SdkChainError("weights were last set 1 block ago", code=ErrorCode.RATE_LIMITED)
    tx = tx_result(
        ExtrinsicResult(success=False, message="x", error=error), {ErrorCode.RATE_LIMITED: "SettingWeightsTooFast"}
    )
    assert tx.message == "SettingWeightsTooFast"


def test_unknown_submission_outcome_is_chain_unavailable() -> None:
    result = ExtrinsicResult(success=False, message="dropped", data={"submission_outcome_unknown": True})
    with pytest.raises(ChainUnavailable):
        tx_result(result)


async def test_submit_translates_sdk_exceptions() -> None:
    chain = _chain()

    async def refused() -> ExtrinsicResult:
        raise SdkChainError("not registered", code=ErrorCode.NOT_REGISTERED)

    async def offline() -> ExtrinsicResult:
        raise RpcConnectionError("connection refused")

    async def socket_dropped() -> ExtrinsicResult:
        try:
            raise OSError("broken pipe")
        except OSError as exc:
            raise SdkChainError(str(exc)) from exc

    tx = await chain.submit(refused, {ErrorCode.NOT_REGISTERED: "HotKeyNotRegisteredInSubNet"})
    assert (tx.success, tx.message) == (False, "HotKeyNotRegisteredInSubNet")
    with pytest.raises(ChainUnavailable):
        await chain.submit(offline)
    with pytest.raises(ChainUnavailable):
        await chain.submit(socket_dropped)


async def test_submit_resubmits_definite_pool_rejections(monkeypatch: pytest.MonkeyPatch) -> None:
    chain = _chain()
    attempts: list[int] = []

    async def no_wait() -> float:
        return 0.0

    monkeypatch.setattr(chain, "block_time_s", no_wait)

    async def flaky() -> ExtrinsicResult:
        attempts.append(1)
        if len(attempts) < 3:
            error = SdkChainError("ancient", "AncientBirthBlock")
            return ExtrinsicResult(success=False, message="ancient", error=error)
        return ExtrinsicResult(success=True, message="Success", extrinsic_id="5-0002")

    assert (await chain.submit(flaky)).success
    assert len(attempts) == 3

    async def stale() -> ExtrinsicResult:
        attempts.append(1)
        return ExtrinsicResult(success=False, message="stale", error=SdkChainError("stale", "Stale"))

    attempts.clear()
    assert (await chain.submit(stale)).message == "Stale"
    assert len(attempts) == 1  # a stale nonce may mean it was already included: never resubmit


async def test_reads_map_pruned_state_and_transport_failures() -> None:
    chain = _chain()

    async def pruned() -> int:
        try:
            raise StateDiscardedError("0xabc")
        except StateDiscardedError as exc:
            raise SdkChainError(str(exc)) from exc

    async def offline() -> int:
        raise RpcConnectionError("down")

    with pytest.raises(StateUnavailable):
        await chain._read(pruned)
    with pytest.raises(ChainUnavailable):
        await chain._read(offline)


async def test_gamma_spends_and_account_nonce_decode_their_reads() -> None:
    seen: list[Any] = []

    async def query_map(item: Any, params: Any = None, *, block: int | None = None) -> list[tuple[Any, Any]]:
        seen.append((item, params, block))
        return [(("5Renter1",), 2_000), ("5Renter2", 0), ("5Renter3", 7)]

    async def query(item: Any, params: Any = None, *, block: int | None = None) -> Any:
        seen.append((item, params, block))
        return {"nonce": 41, "data": {"free": 5}}

    chain = BittensorChain("local", "ws://127.0.0.1:9944",
                           client=SimpleNamespace(endpoint="ws://127.0.0.1:9944", query_map=query_map, query=query))
    assert await chain.gamma_spends(2, "5Service", 900) == {"5Renter1": 2_000, "5Renter3": 7}
    assert await chain.account_nonce("5Buyback") == 41
    assert seen[0][1:] == ([2, "5Service"], 900) and seen[0][0][1] == "GammaSpent"
    assert seen[1][1:] == (["5Buyback"], None) and seen[1][0][1] == "Account"


async def test_genesis_hash_is_normalised() -> None:
    assert await _chain().genesis_hash() == LOCAL_GENESIS


def test_accepted_tao_usd_price_rises_toward_the_feed() -> None:
    state = {"accepted": 400 * 10**9, "feed": 500 * 10**9, "fed_at": 100}
    assert accepted_tao_usd_price(state, 100) == 400 * 10**9
    step = -(-400 * 10**9 * 66_000 // 10**9)
    assert accepted_tao_usd_price(state, 110) == 400 * 10**9 + 10 * step
    assert accepted_tao_usd_price(state, 10**6) == 500 * 10**9
    falling = {"accepted": 300 * 10**9, "feed": 300 * 10**9, "fed_at": 5}
    assert accepted_tao_usd_price(falling, 50) == 300 * 10**9


@pytest.mark.parametrize(
    ("endpoint", "local"),
    [
        ("ws://127.0.0.1:9944", True),
        ("ws://localhost:9944", True),
        ("ws://[::1]:9944", True),
        ("ws://chain.localhost:9944", True),
        ("wss://entrypoint-finney.opentensor.ai:443", False),
        ("wss://test.finney.opentensor.ai:443", False),
        ("ws://10.0.0.5:9944", False),
    ],
)
def test_local_endpoint_detection(endpoint: str, local: bool) -> None:
    assert is_local_endpoint(endpoint) is local


def test_every_sudo_parameter_has_root_calls() -> None:
    for name in SUDO_PARAMETERS - {"tao_usd_uusd"}:
        calls = _sudo_calls(2, name, 1)
        assert calls and all(len(call) == 3 for call in calls)
    assert [c[1] for c in _sudo_calls(2, "gamma_enabled", True)] == [
        "sudo_set_gamma_enabled",
        "sudo_set_subnet_gamma_enabled",
    ]
    assert [c[1] for c in _sudo_calls(2, "gamma_enabled", False)] == ["sudo_set_subnet_gamma_enabled"]


async def test_admin_refuses_public_networks() -> None:
    settings = load_settings(network="test", gateway={"rails": ["card"]})
    admin = BittensorAdmin(_chain(), settings)
    with pytest.raises(LocalnetOnly):
        await admin.fund("5Someone", 1)


async def test_admin_refuses_remote_endpoints() -> None:
    admin = BittensorAdmin(_chain("wss://test.finney.opentensor.ai:443"), load_settings(network="local"))
    with pytest.raises(LocalnetOnly):
        await admin.ensure_subnet(bundle("owner"))


async def test_admin_refuses_public_genesis_even_on_localhost() -> None:
    admin = BittensorAdmin(_chain(genesis=FINNEY_GENESIS), load_settings(network="local"))
    with pytest.raises(LocalnetOnly):
        await admin.sudo_set(2, "tempo", 10)


async def test_admin_refuses_when_the_faucet_is_not_sudo() -> None:
    admin = BittensorAdmin(_chain(sudo="5SomeoneElse"), load_settings(network="local"))
    with pytest.raises(LocalnetOnly):
        await admin.mint_gamma(2, bundle("renter"), 1)


async def test_admin_validates_arguments_before_touching_the_chain() -> None:
    admin = BittensorAdmin(_chain(), load_settings(network="local"))
    with pytest.raises(ValueError):
        await admin.sudo_set(2, "no_such_parameter", 1)
    with pytest.raises(ValueError):
        await admin.fund("5Someone", 0)


def test_admin_for_picks_the_implementation() -> None:
    settings = load_settings(network="local")
    assert isinstance(admin_for(_chain(), settings), BittensorAdmin)
    with pytest.raises(TypeError):
        admin_for(object(), settings)  # type: ignore[arg-type]


def test_chain_from_settings_picks_the_implementation() -> None:
    from spare.chain import chain_from_settings
    from spare.chain.fake import FakeChain
    from spare.chain.remote_fake import RemoteFakeChain

    memory = chain_from_settings(load_settings(network="mock", chain_endpoint="memory://factory-test"))
    assert isinstance(memory, FakeChain)
    assert chain_from_settings(load_settings(network="mock", chain_endpoint="memory://factory-test")) is memory
    remote = chain_from_settings(load_settings(network="mock", chain_endpoint="http://127.0.0.1:8790"))
    assert isinstance(remote, RemoteFakeChain)
    local = chain_from_settings(load_settings(network="local", chain_endpoint="ws://127.0.0.1:9944"))
    assert isinstance(local, BittensorChain) and local.network == "local" and local.endpoint == "ws://127.0.0.1:9944"
    finney = chain_from_settings(load_settings(network="finney", gateway={"rails": ["card"]}))
    assert isinstance(finney, BittensorChain) and finney.network == "finney"
    with pytest.raises(ValueError):
        chain_from_settings(load_settings(network="mock", chain_endpoint="ws://127.0.0.1:9944"))
    with pytest.raises(ValueError):
        BittensorChain.from_settings(load_settings(network="mock"))
    with pytest.raises(ValueError, match="explicit chain_endpoint"):  # BT_CHAIN_ENDPOINT may name a public node
        BittensorChain.from_settings(load_settings(network="local"))


def test_reads_of_pruned_state_go_to_the_configured_archives() -> None:
    """ROB-5: ``chain_archive_endpoints`` reaches the SDK client, whose reads retry discarded state there; without
    it the network's own pool is used (Finney's public archives; none for test and local)."""
    archive = "ws://archive.spare.test:9944"
    local = BittensorChain.from_settings(load_settings(network="local", chain_endpoint="ws://127.0.0.1:9944",
                                                       chain_archive_endpoints=[archive]))
    assert local.client._substrate.archive_endpoints == [archive]
    plain = BittensorChain.from_settings(load_settings(network="local", chain_endpoint="ws://127.0.0.1:9944"))
    assert plain.client._substrate.archive_endpoints == []
    finney = BittensorChain.from_settings(load_settings(network="finney", gateway={"rails": ["card"]}))
    assert finney.client._substrate.archive_endpoints == default_archive_endpoints("finney") != []
    own = BittensorChain.from_settings(load_settings(network="finney", gateway={"rails": ["card"]},
                                                     chain_archive_endpoints=[archive]))
    assert own.client._substrate.archive_endpoints == [archive]


@pytest.mark.parametrize(("network", "genesis", "shielded"), [
    ("local", LOCAL_GENESIS, False),  # a localnet: the shield's era is too short for fast blocks
    ("local", FINNEY_GENESIS, True),  # a "local" endpoint that is really a Finney node: never unshielded
    ("finney", FINNEY_GENESIS, True),
])
async def test_mev_shielding_is_decided_by_the_chain_on_connect(network: str, genesis: str, shielded: bool) -> None:
    calls: list[dict[str, Any]] = []

    async def execute(intent: Any, signer: Any, **kwargs: Any) -> ExtrinsicResult:
        calls.append(kwargs)
        return ExtrinsicResult(success=True, message="Success", extrinsic_id="5-0001")

    async def connect() -> None:
        return None

    client = _client("ws://127.0.0.1:9944", genesis=genesis)
    client.connect, client.execute = connect, execute
    chain = BittensorChain(network, "ws://127.0.0.1:9944", client=client)
    assert chain._shield is None  # not decided by the label
    assert chain.stake_burn_nonces == 2  # shielded until decided
    await chain.connect()
    await chain.stake_burn(2, 1_000_000, bundle("owner"), hotkey_ss58=bundle("owner").coldkey_ss58)
    assert calls[-1]["shielded"] is shielded
    assert chain.stake_burn_nonces == (2 if shielded else 1)  # NEW-2: the carrier and the burn, or the burn alone


async def test_a_stake_burn_is_refused_only_with_a_reason() -> None:
    """ROB2-3: a stake burn spends, so an SDK error that names nothing (the SDK lost track of a shielded burn after
    its carrier was included) is an unknown outcome, never a refusal; a named refusal stays a failed result, and other
    transactions keep the plain mapping."""
    chain = _chain()
    errors = [SdkChainError("could not determine whether the shielded inner transaction expired"),
              SdkChainError("insufficient stake", "NotEnoughBalanceToStake")]

    async def execute(intent: Any, signer: Any, **kwargs: Any) -> ExtrinsicResult:
        raise errors.pop(0)

    chain.client.execute = execute
    owner = bundle("owner")
    with pytest.raises(ChainUnavailable):
        await chain.stake_burn(2, 1_000_000, owner, hotkey_ss58=owner.coldkey_ss58)
    refused = await chain.stake_burn(2, 1_000_000, owner, hotkey_ss58=owner.coldkey_ss58)
    assert (refused.success, refused.block, refused.message) == (False, None, "NotEnoughBalanceToStake")

    async def unnamed() -> ExtrinsicResult:
        raise SdkChainError("could not determine whether the shielded inner transaction expired")

    assert (await chain.submit(unnamed)).success is False
