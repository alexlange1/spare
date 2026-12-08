import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { joinUrl, normalizeBaseUrl, toWebSocketUrl } from "../src/lib/urls.ts";

describe("base URLs", () => {
  it("accepts http(s) and strips trailing slashes", () => {
    assert.equal(normalizeBaseUrl("http://127.0.0.1:8710/"), "http://127.0.0.1:8710");
    assert.equal(normalizeBaseUrl(" https://gw.example/api// "), "https://gw.example/api");
  });

  it("rejects anything else", () => {
    for (const bad of [undefined, null, "", "  ", "gw.example", "ftp://gw.example", "https://gw.example/?a=1", "https://u:p@gw.example"]) {
      assert.equal(normalizeBaseUrl(bad), null, String(bad));
    }
  });

  it("joins paths and builds WebSocket URLs", () => {
    assert.equal(joinUrl("https://gw.example", "/v1/balance"), "https://gw.example/v1/balance");
    assert.equal(joinUrl("https://gw.example", "v1/balance"), "https://gw.example/v1/balance");
    assert.equal(toWebSocketUrl("https://gw.example", "/v1/leases/x/stream"), "wss://gw.example/v1/leases/x/stream");
    assert.equal(toWebSocketUrl("http://127.0.0.1:8710", "/v1/s"), "ws://127.0.0.1:8710/v1/s");
  });
});
