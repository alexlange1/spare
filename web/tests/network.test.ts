import assert from "node:assert/strict";
import { describe, it } from "node:test";

import fc from "fast-check";

import {
  carryForward,
  dropStale,
  hiddenJobPassRate,
  isHealthy,
  isLive,
  LIVE_MAX_AGE_MS,
  parseNetworkStats,
  parseValidatorStatus,
  rankCounts,
  rankMiners,
  recentPeriods,
  sortedDays,
  STALE_AFTER_MS,
  verdictTone,
  verifiedPhones,
  type MinerRow,
  type NetworkSnapshot,
} from "../src/lib/network.ts";

const HASH = "a".repeat(64);
const HOTKEY = "5F3sa2TJAWMqDhXG6jhV4N8ko9SxwGy8TpaNS1repo5EYjQX";

export const STATS = {
  generated_ms: 1_765_000_000_000,
  netuid: 2,
  phones_online: 3,
  phones_leased: 1,
  miners_online: 2,
  countries: { DE: 2, US: 1 },
  models: { "pixel-8a": 2, "pixel-7a": 1 },
  leases_24h: 4,
  minutes_24h: 37,
  minutes_by_day: [
    { day: "2026-12-08", minutes: 37 },
    { day: "2026-12-07", minutes: 12 },
  ],
  price_uusd_per_min: 30_000,
  ledger_head: { period: 491_000, header_hash: HASH, committed: true, committed_block: 4_812_113 },
};

function miner(uid: number, over: Partial<MinerRow> = {}) {
  return {
    uid,
    hotkey: HOTKEY,
    verified_devices: 2,
    duplicate_devices: 0,
    rejected_devices: 0,
    devices: [{ device_pub: HASH, ok: true, reasons: [], shadow_reasons: [] }],
    reliability: 0.95,
    tests_passed: 9,
    tests_total: 10,
    probes_ok: 10,
    probes_total: 10,
    uptime: 1,
    gated: false,
    usage_uusd: 30_000,
    usage_alloc_rao: 1,
    availability_frac: 0.5,
    weight: 0.5,
    ...over,
  };
}

export const STATUS = {
  generated_ms: 1_765_000_000_000,
  version: "0.1.0",
  profile: "demo",
  validator_hotkey: HOTKEY,
  netuid: 2,
  block: 100,
  chain_cursor: 99,
  last_weights_block: 96,
  gateway_reachable: true,
  gateway_fraud: false,
  periods: { "3": "good", "1": "good", "2": "late_commit" },
  buybacks_rao: 0,
  emission_rao: 0,
  u_eff: 0,
  miners: [miner(1), miner(2, { weight: 0.5, verified_devices: 3, reliability: 0.8, tests_passed: 1, tests_total: 5 })],
};

describe("parsing upstream documents", () => {
  it("accepts a NetworkStats body and fills defaults", () => {
    const ok = parseNetworkStats(STATS);
    assert.equal(ok.state, "ok");
    const minimal = parseNetworkStats({ ...STATS, countries: undefined, models: undefined, minutes_by_day: undefined, ledger_head: undefined });
    assert.equal(minimal.state, "ok");
    if (minimal.state === "ok") assert.deepEqual(minimal.data.countries, {});
  });

  it("rejects bodies that would show wrong numbers", () => {
    for (const bad of [null, "x", { ...STATS, phones_online: -1 }, { ...STATS, phones_online: 1.5 }, { ...STATS, minutes_by_day: [{ day: "8 Dec", minutes: 1 }] }]) {
      const result = parseNetworkStats(bad);
      assert.equal(result.state, "invalid");
    }
  });

  it("drops per-device verdicts from validator status", () => {
    const result = parseValidatorStatus(STATUS);
    assert.equal(result.state, "ok");
    if (result.state !== "ok") return;
    assert.equal(result.data.miners.length, 2);
    for (const m of result.data.miners) assert.equal("devices" in m, false);
    assert.equal(parseValidatorStatus({ ...STATUS, u_eff: 2 }).state, "invalid");
    assert.equal(parseValidatorStatus({ ...STATUS, periods: { "1": "fine" } }).state, "invalid");
  });
});

describe("derived numbers", () => {
  it("ranks counts with shares that sum to one", () => {
    assert.deepEqual(
      rankCounts({ b: 1, a: 1, c: 2 }).map((r) => r.key),
      ["c", "a", "b"],
    );
    assert.deepEqual(rankCounts({}), []);
    fc.assert(
      fc.property(fc.dictionary(fc.string({ minLength: 1, maxLength: 4 }), fc.integer({ min: 0, max: 1e6 })), (counts) => {
        const ranked = rankCounts(counts);
        assert.equal(ranked.length, Object.keys(counts).length);
        const total = ranked.reduce((s, r) => s + r.count, 0);
        const shares = ranked.reduce((s, r) => s + r.share, 0);
        if (total > 0) assert.ok(Math.abs(shares - 1) < 1e-9);
        else assert.equal(shares, 0);
        for (let i = 1; i < ranked.length; i++) assert.ok(ranked[i - 1].count >= ranked[i].count);
      }),
    );
  });

  it("sums hidden jobs and verified phones", () => {
    const parsed = parseValidatorStatus(STATUS);
    assert.equal(parsed.state, "ok");
    if (parsed.state !== "ok") return;
    assert.deepEqual(hiddenJobPassRate(parsed.data.miners), { passed: 10, total: 15, ratio: 10 / 15 });
    assert.deepEqual(hiddenJobPassRate([]), { passed: 0, total: 0, ratio: null });
    assert.equal(verifiedPhones(parsed.data.miners), 5);
    assert.deepEqual(rankMiners(parsed.data.miners).map((m) => m.uid), [2, 1]);
  });

  it("orders periods and days", () => {
    assert.deepEqual(recentPeriods({ "10": "good", "2": "forked", "x": "good", "11": "good" }, 2), [
      { period: 10, verdict: "good" },
      { period: 11, verdict: "good" },
    ]);
    assert.deepEqual(sortedDays(STATS.minutes_by_day).map((d) => d.day), ["2026-12-07", "2026-12-08"]);
  });

  it("shows an unknown period as not judged, never as the gateway's fault", () => {
    assert.equal(verdictTone("good"), "good");
    assert.equal(verdictTone("unknown"), "neutral");
    for (const verdict of ["missing_commit", "late_commit", "unchained", "bad_header", "file_unavailable"]) {
      assert.equal(verdictTone(verdict), "bad");
    }
  });

  it("uses the 90 % reliability gate", () => {
    assert.equal(isHealthy(0.9), true);
    assert.equal(isHealthy(0.8999), false);
  });
});

describe("live view", () => {
  const ok = parseNetworkStats(STATS);
  const down: NetworkSnapshot = { fetched_ms: 2, gateway: { state: "unreachable", detail: "TimeoutError" }, validator: { state: "not_configured" } };
  const up: NetworkSnapshot = { fetched_ms: 1, gateway: ok, validator: { state: "not_configured" } };

  it("keeps the last good gateway data through an outage, marked stale", () => {
    const first = carryForward(null, up);
    assert.equal(first.gatewayStale, false);
    const second = carryForward(first, down);
    assert.equal(second.gatewayStale, true);
    assert.equal(second.snapshot.gateway, ok);
    assert.equal(second.snapshot.fetched_ms, 2);
    const third = carryForward(second, up);
    assert.equal(third.gatewayStale, false);
  });

  it("never invents data when nothing good was seen", () => {
    const view = carryForward(null, down);
    assert.equal(view.gatewayStale, false);
    assert.equal(view.snapshot.gateway.state, "unreachable");
    assert.equal(view.snapshot.validator.state, "not_configured");
  });

  it("treats an answer the server cache kept past its time as no answer", () => {
    const at = ok.state === "ok" ? ok.data.generated_ms : 0;
    assert.equal(dropStale(ok, at + STALE_AFTER_MS), ok);
    assert.deepEqual(dropStale(ok, at + STALE_AFTER_MS + 1), { state: "unreachable", detail: "stale" });
    assert.deepEqual(dropStale(down.gateway, at + 10 * STALE_AFTER_MS), down.gateway);
    // The page then keeps the numbers it already showed, marked stale, and a fresh page shows none.
    const kept = carryForward(carryForward(null, up), { ...up, gateway: dropStale(ok, at + STALE_AFTER_MS + 1) });
    assert.equal(kept.gatewayStale, true);
  });

  it("calls a snapshot live only while it is fresh", () => {
    const asOf = 1_000_000;
    assert.equal(isLive(asOf, asOf), true);
    assert.equal(isLive(asOf, asOf + LIVE_MAX_AGE_MS), true);
    assert.equal(isLive(asOf, asOf + LIVE_MAX_AGE_MS + 1), false);
    // A cached page served after a quiet spell: six hours old is never "live".
    assert.equal(isLive(asOf, asOf + 6 * 3_600_000), false);
    // A server clock slightly ahead of the browser's is still live.
    assert.equal(isLive(asOf, asOf - 5_000), true);
  });
});
