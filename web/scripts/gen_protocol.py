"""Write ``web/src/generated/protocol.json`` from the Python wire contracts in ``spare.protocol``.

The website's docs tables and the TypeScript field checks read this file, so the published API reference
always uses the real names. Run it from the repository root's virtualenv after a protocol change::

    npm run gen:protocol            # inside web/
    .venv/bin/python web/scripts/gen_protocol.py --check   # fails if the committed file is stale
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, TypeAdapter

from spare.protocol import common, leases, renter, status, trust
from spare.protocol.devices import Offer, ScreenInfo
from spare.protocol.ledger import Rail

logger = logging.getLogger(__name__)

OUTPUT = Path(__file__).resolve().parent.parent / "src" / "generated" / "protocol.json"

MODELS: tuple[type[BaseModel], ...] = (
    renter.AccountCreated,
    renter.Balance,
    renter.TopupCreate,
    renter.Topup,
    renter.ViewTicket,
    renter.LeaseClosed,
    renter.ErrorBody,
    renter.GammaChallenge,
    renter.GammaLinkRequest,
    renter.GammaLink,
    renter.DeviceList,
    renter.LeaseResult,
    trust.TrustInfo,
    leases.LeaseCreate,
    leases.LeaseExtend,
    leases.Lease,
    leases.ActionResult,
    leases.ScreenshotMeta,
    leases.UiElement,
    leases.AppInfo,
    Offer,
    ScreenInfo,
    status.NetworkStats,
    status.LedgerHead,
    status.DayMinutes,
    status.ValidatorStatus,
    status.MinerScore,
    status.DeviceVerdict,
    status.FactoryBatch,
)

ENUMS: tuple[type[Enum], ...] = (
    leases.ActionType,
    leases.ActionError,
    leases.Button,
    leases.SwipeDirection,
    leases.LeaseStatus,
    leases.EndReason,
    renter.ErrorCode,
    renter.TopupStatus,
    status.PeriodVerdict,
    Rail,
)


class GenerationError(RuntimeError):
    """The contracts contain a schema shape this generator does not know how to describe."""


def _type_of(schema: dict[str, Any], defs: dict[str, Any]) -> str:
    """Describe one JSON-schema node as a short, human-readable type string."""
    if "$ref" in schema:
        return schema["$ref"].rsplit("/", 1)[-1]
    if "const" in schema:
        return json.dumps(schema["const"])
    if "enum" in schema:
        return " | ".join(json.dumps(v) for v in schema["enum"])
    if "anyOf" in schema:
        return " | ".join(_type_of(part, defs) for part in schema["anyOf"])
    kind = schema.get("type")
    if kind == "array":
        if "prefixItems" in schema:
            return "[" + ", ".join(_type_of(p, defs) for p in schema["prefixItems"]) + "]"
        return _type_of(schema.get("items", {}), defs) + "[]"
    if kind == "object":
        extra = schema.get("additionalProperties")
        value = _type_of(extra, defs) if isinstance(extra, dict) else "any"
        return f"object<string, {value}>"
    if kind in {"string", "integer", "boolean", "number", "null"}:
        return str(kind)
    if not schema:
        return "any"
    raise GenerationError(f"unsupported schema node: {schema}")


_CONSTRAINT_KEYS = ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength", "pattern")


def _constraints(schema: dict[str, Any]) -> dict[str, Any]:
    """Collect numeric and string limits, looking inside ``anyOf`` for optional fields."""
    found = {k: schema[k] for k in _CONSTRAINT_KEYS if k in schema}
    for part in schema.get("anyOf", []):
        found.update({k: part[k] for k in _CONSTRAINT_KEYS if k in part})
    return found


def _fields(schema: dict[str, Any], defs: dict[str, Any]) -> list[dict[str, Any]]:
    required = set(schema.get("required", []))
    out = []
    for name, prop in schema.get("properties", {}).items():
        entry: dict[str, Any] = {"name": name, "type": _type_of(prop, defs), "required": name in required}
        if "default" in prop:
            entry["default"] = prop["default"]
        if "description" in prop:
            entry["description"] = prop["description"]
        limits = _constraints(prop)
        if limits:
            entry["constraints"] = limits
        out.append(entry)
    return out


def describe_model(model: type[BaseModel]) -> dict[str, Any]:
    """Field list of one wire model (validation mode, as a client sends or receives it)."""
    schema = model.model_json_schema()
    return {"doc": (model.__doc__ or "").strip(), "fields": _fields(schema, schema.get("$defs", {}))}


def describe_actions() -> list[dict[str, Any]]:
    """One entry per member of the ``Action`` union, keyed by its ``action`` discriminator."""
    schema = TypeAdapter(leases.Action).json_schema()
    defs = schema.get("$defs", {})
    out = []
    for ref in schema["discriminator"]["mapping"].values():
        sub = defs[ref.rsplit("/", 1)[-1]]
        fields = [f for f in _fields(sub, defs) if f["name"] != "action"]
        out.append({"action": sub["properties"]["action"]["const"], "model": sub["title"], "fields": fields})
    timeouts = {k.value: v for k, v in leases.ACTION_TIMEOUT_MS.items()}
    for entry in out:
        if entry["action"] in timeouts:
            entry["timeout_ms"] = timeouts[entry["action"]]
    order = [member.value for member in leases.ActionType]
    return sorted(out, key=lambda entry: order.index(entry["action"]))


def build() -> dict[str, Any]:
    """The whole document, with stable key order so the file diffs cleanly."""
    return {
        "generated_from": "spare.protocol (scripts/gen_protocol.py)",
        "protocol_version": common.PROTOCOL_VERSION,
        "constants": {
            "UUSD_PER_USD": common.UUSD_PER_USD,
            "DEFAULT_PRICE_UUSD_PER_MIN": common.DEFAULT_PRICE_UUSD_PER_MIN,
            "MAX_LEASE_MINUTES": leases.MAX_LEASE_MINUTES,
            "HEX64_PATTERN": common.HEX64_PATTERN,
            "LEASE_ID_PATTERN": common.LEASE_ID_PATTERN,
        },
        "enums": {e.__name__: [m.value for m in e] for e in ENUMS},
        "error_status": {code.value: http for code, http in renter.ERROR_STATUS.items()},
        "models": {m.__name__: describe_model(m) for m in MODELS},
        "actions": describe_actions(),
    }


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the committed file differs")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    text = render()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            logger.error("%s is stale: run npm run gen:protocol", OUTPUT)
            return 1
        logger.info("%s is up to date", OUTPUT)
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(text, encoding="utf-8")
    logger.info("wrote %s", OUTPUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
