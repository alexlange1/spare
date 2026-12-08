import assert from "node:assert/strict";
import { describe, it } from "node:test";

import fc from "fast-check";

import {
  costUusd,
  countryName,
  formatAgo,
  formatClock,
  formatGatePercent,
  formatInt,
  formatPercent,
  formatPricePerMinute,
  formatTao,
  formatUsd,
  modelName,
  shortId,
} from "../src/lib/format.ts";

describe("money", () => {
  it("formats micro-USD as dollars", () => {
    assert.equal(formatUsd(1_234_567), "$1.23");
    assert.equal(formatUsd(0), "$0.00");
    assert.equal(formatUsd(30_000), "$0.03");
    assert.equal(formatUsd(5_000), "$0.005");
    assert.equal(formatUsd(-2_500_000), "-$2.50");
  });

  it("formats per-minute prices in cents below a dollar", () => {
    assert.equal(formatPricePerMinute(30_000), "3¢");
    assert.equal(formatPricePerMinute(25_000), "2.5¢");
    assert.equal(formatPricePerMinute(1_500_000), "$1.50");
  });

  it("bills like the gateway: floor(billed_ms × price / 60000)", () => {
    assert.equal(costUusd(60_000, 30_000), 30_000);
    assert.equal(costUusd(59_999, 30_000), 29_999);
    assert.equal(costUusd(1, 30_000), 0);
    assert.equal(costUusd(-5, 30_000), 0);
    assert.equal(costUusd(24 * 3600 * 1000, 30_000), 43_200_000);
  });

  it("billing is monotonic, exact on whole minutes and never above the exact value", () => {
    const ms = fc.integer({ min: 0, max: 24 * 3600 * 1000 });
    const price = fc.integer({ min: 1, max: 10_000_000 });
    fc.assert(
      fc.property(ms, ms, price, (a, b, p) => {
        const [lo, hi] = a <= b ? [a, b] : [b, a];
        assert.ok(costUusd(lo, p) <= costUusd(hi, p));
        assert.ok(costUusd(a, p) * 60_000 <= a * p);
        assert.ok((costUusd(a, p) + 1) * 60_000 > a * p);
      }),
    );
    fc.assert(fc.property(fc.integer({ min: 0, max: 1440 }), price, (m, p) => costUusd(m * 60_000, p) === m * p));
  });

  it("formats TAO from rao", () => {
    assert.equal(formatTao(1_500_000_000), "1.5 TAO");
    assert.equal(formatTao(0), "0 TAO");
  });
});

describe("time", () => {
  it("formats clocks", () => {
    assert.equal(formatClock(0), "0:00");
    assert.equal(formatClock(61_000), "1:01");
    assert.equal(formatClock(3_661_000), "1:01:01");
    assert.equal(formatClock(-10), "0:00");
  });

  it("formats relative times", () => {
    assert.equal(formatAgo(1_000, 2_000), "just now");
    assert.equal(formatAgo(0, 12_000), "12 s ago");
    assert.equal(formatAgo(0, 4 * 60_000), "4 min ago");
    assert.equal(formatAgo(0, 3 * 3_600_000), "3 h ago");
    assert.equal(formatAgo(0, 72 * 3_600_000), "3 d ago");
    assert.equal(formatAgo(5_000, 0), "just now");
  });
});

describe("labels", () => {
  it("formats integers and percentages", () => {
    assert.equal(formatInt(1284), "1,284");
    assert.equal(formatPercent(0.97), "97%");
    assert.equal(formatPercent(0.055), "5.5%");
    assert.equal(formatPercent(0), "0%");
    assert.equal(formatPercent(1), "100%");
  });

  it("shortens ids only when that saves space", () => {
    assert.equal(shortId("5F3sa2TJAWMqDhXG6jhV4N8ko9SxwGy8TpaNS1repo5EYjQX"), "5F3sa2…YjQX");
    assert.equal(shortId("abc"), "abc");
  });

  it("turns model slugs into names and leaves names alone", () => {
    assert.equal(modelName("pixel-8a"), "Pixel 8a");
    assert.equal(modelName("galaxy-s24-ultra"), "Galaxy S24 Ultra");
    assert.equal(modelName("Pixel 8a"), "Pixel 8a");
  });

  it("names countries and falls back to the code", () => {
    assert.equal(countryName("DE"), "Germany");
    assert.equal(countryName("QM"), "QM");
  });
});

describe("gate percentages", () => {
  it("never rounds a failing value up to the gate", () => {
    assert.equal(formatGatePercent(0.895), "89%");
    assert.equal(formatGatePercent(0.9), "90%");
    assert.equal(formatGatePercent(0.97), "97%");
    assert.equal(formatGatePercent(0.29), "29%");
    assert.equal(formatGatePercent(1), "100%");
    fc.assert(
      fc.property(fc.double({ min: 0, max: 1, noNaN: true }), (r) => {
        const shown = Number(formatGatePercent(r).slice(0, -1));
        assert.ok(shown <= r * 100 + 1e-6);
        assert.ok(shown > r * 100 - 1 - 1e-6);
      }),
    );
  });
});
