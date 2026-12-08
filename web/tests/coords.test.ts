import assert from "node:assert/strict";
import { describe, it } from "node:test";

import fc from "fast-check";

import { classifyGesture, toScreenPoint } from "../src/lib/console/coords.ts";

const screen = { width: 1080, height: 2400 };
const rect = { left: 100, top: 50, width: 270, height: 600 };

describe("screen coordinates", () => {
  it("maps the frame's corners and centre to screen pixels", () => {
    assert.deepEqual(toScreenPoint(100, 50, rect, screen), { x: 0, y: 0 });
    assert.deepEqual(toScreenPoint(235, 350, rect, screen), { x: 540, y: 1200 });
    assert.deepEqual(toScreenPoint(370, 650, rect, screen), { x: 1079, y: 2399 });
  });

  it("ignores points outside the frame and empty frames", () => {
    assert.equal(toScreenPoint(99, 60, rect, screen), null);
    assert.equal(toScreenPoint(200, 651, rect, screen), null);
    assert.equal(toScreenPoint(0, 0, { left: 0, top: 0, width: 0, height: 10 }, screen), null);
  });

  it("always lands on the screen and keeps order", () => {
    fc.assert(
      fc.property(
        fc.double({ min: 0, max: 1, noNaN: true }),
        fc.double({ min: 0, max: 1, noNaN: true }),
        fc.integer({ min: 1, max: 4000 }),
        fc.integer({ min: 1, max: 4000 }),
        (fx, fy, w, h) => {
          const p = toScreenPoint(rect.left + fx * rect.width, rect.top + fy * rect.height, rect, { width: w, height: h });
          assert.ok(p);
          assert.ok(p.x >= 0 && p.x < w && p.y >= 0 && p.y < h);
          assert.ok(Math.abs(p.x - fx * w) <= 1 && Math.abs(p.y - fy * h) <= 1);
        },
      ),
    );
  });

  it("tells taps from swipes", () => {
    assert.equal(classifyGesture({ x: 500, y: 500 }, { x: 510, y: 505 }, screen), "tap");
    assert.equal(classifyGesture({ x: 500, y: 1800 }, { x: 500, y: 600 }, screen), "swipe");
  });
});
