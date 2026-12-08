"""JSON-Schema snapshot of every wire model in ``spare.protocol`` (and the discriminated unions).

Any change to a wire model shows up here as a diff. After an intentional protocol change, regenerate the
snapshot with ``SPARE_UPDATE_SCHEMA_SNAPSHOT=1 pytest tests/protocol/test_schema_snapshot.py`` and review it.
"""

from __future__ import annotations

import importlib
import json
import os
import pkgutil
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

import spare.protocol
from spare.protocol.common import WireModel

SNAPSHOT = Path(__file__).with_name("schema_snapshot.json")
UNIONS = {
    "spare.protocol.leases.Action": "spare.protocol.leases:Action",
    "spare.protocol.hub.HostMessage": "spare.protocol.hub:HostMessage",
    "spare.protocol.hub.GatewayMessage": "spare.protocol.hub:GatewayMessage",
    "spare.protocol.hub.ValidatorMessage": "spare.protocol.hub:ValidatorMessage",
}


def _import_protocol_modules() -> None:
    for info in pkgutil.iter_modules(spare.protocol.__path__, prefix="spare.protocol."):
        importlib.import_module(info.name)


def _wire_models() -> dict[str, type[WireModel]]:
    _import_protocol_modules()
    found: dict[str, type[WireModel]] = {}
    pending = list(WireModel.__subclasses__())
    while pending:
        cls = pending.pop()
        pending.extend(cls.__subclasses__())
        if cls.__module__.startswith("spare.protocol."):
            found[f"{cls.__module__}.{cls.__qualname__}"] = cls
    return found


def current_schemas() -> dict[str, Any]:
    schemas: dict[str, Any] = {name: cls.model_json_schema() for name, cls in sorted(_wire_models().items())}
    for name, ref in UNIONS.items():
        module, attr = ref.split(":")
        schemas[name] = TypeAdapter(getattr(importlib.import_module(module), attr)).json_schema()
    return schemas


def _render(schemas: dict[str, Any]) -> str:
    return json.dumps(schemas, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


if os.environ.get("SPARE_UPDATE_SCHEMA_SNAPSHOT") == "1":
    SNAPSHOT.write_text(_render(current_schemas()), encoding="utf-8")


def test_every_wire_model_is_found() -> None:
    models = _wire_models()
    for expected in ("LedgerLeaf", "PeriodFile", "Receipt", "AttestationBundle", "Hello", "LeaseClosed",
                     "AgentRequest", "NetworkStats", "TapAction"):
        assert any(name.endswith("." + expected) for name in models), expected
    assert len(models) >= 70


def test_schema_snapshot_is_current() -> None:
    stored = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    current = json.loads(_render(current_schemas()))
    changed = sorted(k for k in stored.keys() | current.keys() if stored.get(k) != current.get(k))
    assert not changed, (
        f"wire models changed: {changed}. If intended, bump the protocol version tag and regenerate with "
        "SPARE_UPDATE_SCHEMA_SNAPSHOT=1"
    )
