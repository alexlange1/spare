import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { API_KEY, LEASE_ID, WIRE_SCHEMAS, leaseFromLookup } from "../src/lib/protocol.ts";

type Doc = {
  constants: Record<string, string | number>;
  models: Record<string, { fields: { name: string; required: boolean }[] }>;
  actions: { action: string }[];
  enums: Record<string, string[]>;
};

const doc = JSON.parse(readFileSync(new URL("../src/generated/protocol.json", import.meta.url), "utf8")) as Doc;

describe("web schemas match the Python contracts", () => {
  for (const [name, schema] of Object.entries(WIRE_SCHEMAS)) {
    it(`${name} has exactly the contract's fields`, () => {
      const model = doc.models[name];
      assert.ok(model, `${name} missing from protocol.json: add it to scripts/gen_protocol.py`);
      const contract = model.fields.map((f) => f.name).sort();
      const web = Object.keys(schema.shape).sort();
      assert.deepEqual(web, contract);
    });
  }

  it("uses the contract's id patterns", () => {
    assert.equal(LEASE_ID.source, doc.constants.LEASE_ID_PATTERN);
    assert.ok(API_KEY.test(`spk_${"0".repeat(40)}`));
    assert.ok(!API_KEY.test(`spk_${"0".repeat(39)}`));
  });

  it("lists every device action of the contract", () => {
    assert.deepEqual(
      doc.actions.map((a) => a.action),
      doc.enums.ActionType,
    );
  });
});

describe("lease lookups", () => {
  const lease = {
    lease_id: "ls_0123456789abcdef01234567",
    status: "ended",
    device_pub: "b".repeat(64),
    model: "Pixel 8a",
    country: "DE",
    screen: { width: 1080, height: 2400, density_dpi: 420 },
    price_uusd_per_min: 30_000,
    reserved_uusd: 300_000,
    gateway_nonce: "c".repeat(64),
    created_ms: 1,
  };

  it("tells a running lease from a closed one", () => {
    assert.deepEqual(leaseFromLookup({ ...lease, status: "active" })?.closed, false);
    assert.deepEqual(leaseFromLookup({ lease, leaf: null, receipts: [] })?.closed, true);
    assert.equal(leaseFromLookup({ error: "lease_not_found", message: "x" }), null);
  });
});
