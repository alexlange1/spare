import assert from "node:assert/strict";
import { describe, it } from "node:test";

import fc from "fast-check";

import { keyFromSecret, seal, SealError, unseal } from "../src/lib/console/seal.ts";

const SECRET = "a-test-secret-that-is-long-enough-0123456789";

describe("session sealing", () => {
  it("round-trips API keys and uses a fresh IV each time", async () => {
    const key = await keyFromSecret(SECRET);
    const apiKey = `spk_${"ab".repeat(20)}`;
    const a = await seal(key, apiKey);
    const b = await seal(key, apiKey);
    assert.notEqual(a, b);
    assert.ok(a.startsWith("v1."));
    assert.ok(!a.includes(apiKey));
    assert.equal(await unseal(key, a), apiKey);
  });

  it("round-trips any string", async () => {
    const key = await keyFromSecret(SECRET);
    await fc.assert(fc.asyncProperty(fc.string({ maxLength: 200 }), async (text) => (await unseal(key, await seal(key, text))) === text), {
      numRuns: 50,
    });
  });

  it("rejects a wrong key, tampering and junk", async () => {
    const key = await keyFromSecret(SECRET);
    const other = await keyFromSecret(`${SECRET}-other`);
    const token = await seal(key, "spk_x");
    await assert.rejects(unseal(other, token), SealError);
    const body = token.slice(3);
    const flipped = `v1.${body.slice(0, 20)}${body[20] === "A" ? "B" : "A"}${body.slice(21)}`;
    await assert.rejects(unseal(key, flipped), SealError);
    for (const junk of ["", "v1.", "v2.abc", "v1.***", "v1.YWJj", `${token}.x`]) {
      await assert.rejects(unseal(key, junk), SealError, junk);
    }
  });
});
