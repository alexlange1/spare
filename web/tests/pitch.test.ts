import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  CLEAN_RULES,
  FAQ,
  HOW_IT_WORKS,
  KEY_NUMBERS,
  LIUM_LINE,
  MILESTONES,
  MINER_FACTS,
  PRICING,
  SCALE_LINE,
  SITE,
  WHY_2027,
} from "../src/lib/site.ts";

// Every figure on the site must be a figure of the CP1 proposal (docs/PROPOSAL.md, the submitted text).
const html = readFileSync(new URL("../../docs/PROPOSAL.md", import.meta.url), "utf8");
const proposal = html
  .replace(/<style[\s\S]*?<\/style>/g, " ")
  .replace(/<[^>]+>/g, " ")
  .replace(/&amp;/g, "&")
  .replace(/&#39;|&rsquo;/g, "'")
  .replace(/&nbsp;/g, " ")
  .replace(/\s+/g, " ");

const FIGURE = /\$?\d[\d,.]*(?:¢|%|M)?/g;

/** Figures that are protocol facts rather than pitch numbers (Android version, reliability formula). */
const PROTOCOL_FIGURES = new Set(["12", "9", "10", "90%"]);

function figures(text: string): string[] {
  return (text.match(FIGURE) ?? []).map((f) => f.replace(/[.,]$/, ""));
}

function proposalHas(figure: string): boolean {
  if (figure === "3¢") return proposal.includes("3¢") || proposal.includes("3 cents");
  if (figure.endsWith("¢")) return proposal.includes(`${figure.slice(0, -1)} cents`);
  return proposal.includes(figure);
}

describe("site copy matches the proposal", () => {
  it("reads the proposal", () => {
    assert.ok(proposal.includes("Building the World's Largest Phone Rental Market"));
  });

  const texts: [string, string][] = [
    ["title", SITE.title],
    ["description", SITE.description],
    ...KEY_NUMBERS.map((k): [string, string] => [`key ${k.value}`, `${k.value} ${k.label}`]),
    ...WHY_2027.map((w): [string, string] => [w.title, w.body]),
    ...HOW_IT_WORKS.map((h): [string, string] => [h.title, h.body]),
    ...MINER_FACTS.map((m): [string, string] => [m.label, `${m.label} ${m.value}`]),
    ...PRICING.map((p): [string, string] => [p.offer, `${p.perMinute} ${p.perHour}`]),
    ...CLEAN_RULES.map((c): [string, string] => [c.title, c.body]),
    ...FAQ.map((f): [string, string] => [f.q, f.a]),
    ["lium", LIUM_LINE],
    ["scale", SCALE_LINE],
    ["milestones", MILESTONES],
  ];

  for (const [name, text] of texts) {
    it(`figures in "${name}"`, () => {
      for (const figure of figures(text)) {
        if (PROTOCOL_FIGURES.has(figure)) continue;
        assert.ok(proposalHas(figure), `${figure} is not in the proposal`);
      }
    });
  }

  it("states the headline numbers exactly", () => {
    assert.deepEqual(
      KEY_NUMBERS.map((k) => k.value),
      ["3¢", "85%", "$1.6M", "0"],
    );
    for (const k of KEY_NUMBERS) assert.ok(proposal.includes(k.label), k.label);
  });

  it("matches the price table", () => {
    for (const row of ["$1.80 an hour", "$12 an hour", "$10.20 an hour", "$60 to $200 a month"]) {
      assert.ok(proposal.includes(row), row);
    }
  });
});
