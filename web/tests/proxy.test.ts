import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { deviceQuery, isSameOrigin, matchRoute } from "../src/lib/console/proxy.ts";

const LEASE = "ls_0123456789abcdef01234567";
const none = new URLSearchParams();

describe("console proxy allowlist", () => {
  it("maps every console call to its gateway route", () => {
    const cases: [string, string[], string, string][] = [
      ["GET", ["balance"], "/v1/balance", "json"],
      ["GET", ["devices"], "/v1/devices", "json"],
      ["POST", ["leases"], "/v1/leases", "json"],
      ["GET", ["leases", LEASE], `/v1/leases/${LEASE}`, "json"],
      ["DELETE", ["leases", LEASE], `/v1/leases/${LEASE}`, "json"],
      ["POST", ["leases", LEASE, "extend"], `/v1/leases/${LEASE}/extend`, "json"],
      ["POST", ["leases", LEASE, "actions"], `/v1/leases/${LEASE}/actions`, "json"],
      ["GET", ["leases", LEASE, "screenshot"], `/v1/leases/${LEASE}/screenshot`, "jpeg"],
      ["POST", ["leases", LEASE, "view-ticket"], `/v1/leases/${LEASE}/view-ticket`, "view-ticket"],
    ];
    for (const [method, segments, path, kind] of cases) {
      const route = matchRoute(method, segments, none);
      assert.ok(route, `${method} ${segments.join("/")}`);
      assert.equal(route.upstreamPath, path);
      assert.equal(route.kind, kind);
    }
  });

  it("refuses everything else", () => {
    const refused: [string, string[]][] = [
      ["POST", ["accounts"]],
      ["POST", ["topups"]],
      ["GET", ["network", "stats"]],
      ["GET", ["ledger", "head"]],
      ["DELETE", ["balance"]],
      ["GET", ["leases"]],
      ["PUT", ["leases", LEASE]],
      ["GET", ["leases", "ls_short"]],
      ["GET", ["leases", "../accounts"]],
      ["GET", ["leases", LEASE, "stream"]],
      ["GET", ["leases", LEASE, "actions"]],
      ["POST", ["leases", LEASE, "actions", "x"]],
      ["GET", []],
    ];
    for (const [method, segments] of refused) {
      assert.equal(matchRoute(method, segments, none), null, `${method} ${segments.join("/")}`);
    }
  });

  it("passes only validated device filters", () => {
    assert.equal(deviceQuery(new URLSearchParams("model=pixel-8a&country=DE&android_min=14")), "?model=pixel-8a&country=DE&android_min=14");
    assert.equal(deviceQuery(new URLSearchParams("")), "");
    for (const bad of ["model=Pixel 8a", "country=de", "android_min=11", "android_min=101", "limit=5", "model=a&model=b%2F"]) {
      assert.equal(deviceQuery(new URLSearchParams(bad)), null, bad);
    }
    assert.equal(matchRoute("GET", ["devices"], new URLSearchParams("country=xx")), null);
    assert.equal(matchRoute("GET", ["balance"], new URLSearchParams("a=1")), null);
    assert.equal(matchRoute("GET", ["leases", LEASE], new URLSearchParams("a=1")), null);
  });

  it("checks the origin of state-changing calls", () => {
    assert.equal(isSameOrigin("https://spare.example", "spare.example"), true);
    assert.equal(isSameOrigin("http://localhost:3400", "localhost:3400"), true);
    assert.equal(isSameOrigin("https://evil.example", "spare.example"), false);
    assert.equal(isSameOrigin(null, "spare.example"), false);
    assert.equal(isSameOrigin("not a url", "spare.example"), false);
  });
});
