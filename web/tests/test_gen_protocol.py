"""Tests for web/scripts/gen_protocol.py, the generator of the website's API reference."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest
from pydantic import BaseModel, Field

from spare.protocol import leases, renter, status

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "gen_protocol.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_protocol", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_protocol"] = module
    spec.loader.exec_module(module)
    return module


gen = _load()


def test_committed_file_is_current() -> None:
    assert gen.main(["--check"]) == 0


def test_every_model_field_is_described() -> None:
    doc = gen.build()
    for model in gen.MODELS:
        names = [f["name"] for f in doc["models"][model.__name__]["fields"]]
        assert names == list(model.model_fields), model.__name__


def test_actions_follow_the_action_type_order_and_timeouts() -> None:
    doc = gen.build()
    assert [a["action"] for a in doc["actions"]] == [t.value for t in leases.ActionType]
    by_name = {a["action"]: a for a in doc["actions"]}
    assert by_name["install_apk"]["timeout_ms"] == leases.ACTION_TIMEOUT_MS[leases.ActionType.INSTALL_APK]
    assert "timeout_ms" not in by_name["tap"]
    assert [f["name"] for f in by_name["tap"]["fields"]] == ["x", "y", "ref"]


def test_error_status_and_constants() -> None:
    doc = gen.build()
    assert doc["error_status"] == {k.value: v for k, v in renter.ERROR_STATUS.items()}
    assert doc["constants"]["DEFAULT_PRICE_UUSD_PER_MIN"] == 30_000


def test_types_and_constraints_are_readable() -> None:
    fields = {f["name"]: f for f in gen.describe_model(leases.LeaseCreate)["fields"]}
    assert fields["max_minutes"]["type"] == "integer"
    assert fields["max_minutes"]["constraints"] == {"minimum": 1, "maximum": 240}
    assert fields["max_minutes"]["default"] == 10
    assert fields["model"]["type"] == "string | null"
    assert fields["model"]["required"] is False
    stats = {f["name"]: f for f in gen.describe_model(status.NetworkStats)["fields"]}
    assert stats["countries"]["type"] == "object<string, integer>"
    assert stats["minutes_by_day"]["type"] == "DayMinutes[]"
    assert stats["ledger_head"]["type"] == "LedgerHead | null"
    result = {f["name"]: f for f in gen.describe_model(leases.ActionResult)["fields"]}
    assert result["tapped"]["type"] == "[integer, integer] | null"


def test_unknown_schema_shapes_fail_loudly() -> None:
    with pytest.raises(gen.GenerationError):
        gen._type_of({"type": "mystery"}, {})


def test_descriptions_are_kept() -> None:
    class Sample(BaseModel):
        a: int = Field(description="the a")

    assert gen.describe_model(Sample)["fields"][0]["description"] == "the a"


def test_check_fails_on_a_stale_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stale = tmp_path / "protocol.json"
    stale.write_text(json.dumps({"old": True}), encoding="utf-8")
    monkeypatch.setattr(gen, "OUTPUT", stale)
    assert gen.main(["--check"]) == 1
    assert gen.main([]) == 0
    assert gen.main(["--check"]) == 0
