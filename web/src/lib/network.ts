// The merged live view the website shows: gateway supply and usage (NetworkStats) plus one validator's
// verdicts (ValidatorStatus). Pure functions only; fetching lives in network-server.ts.

import {
  NetworkStatsSchema,
  ValidatorStatusSchema,
  type MinerScore,
  type NetworkStats,
  type ValidatorStatus,
} from "./protocol.ts";

/** How one upstream answered. Pages never show numbers unless the state is "ok". */
export type SourceState<T> =
  | { state: "ok"; data: T }
  | { state: "not_configured" }
  | { state: "unreachable"; detail: string }
  | { state: "invalid"; detail: string };

/** A miner row without the per-device verdict list (device_pubs stay on the validator's own API). */
export type MinerRow = Omit<MinerScore, "devices">;
export type ValidatorSummary = Omit<ValidatorStatus, "miners"> & { miners: MinerRow[] };

export type NetworkSnapshot = {
  fetched_ms: number;
  gateway: SourceState<NetworkStats>;
  validator: SourceState<ValidatorSummary>;
};

function issueText(error: { issues: { path: PropertyKey[]; message: string }[] }): string {
  const first = error.issues[0];
  return first ? `${first.path.map(String).join(".") || "body"}: ${first.message}` : "invalid body";
}

/** Validate a ``GET /v1/network/stats`` body. */
export function parseNetworkStats(body: unknown): SourceState<NetworkStats> {
  const parsed = NetworkStatsSchema.safeParse(body);
  return parsed.success ? { state: "ok", data: parsed.data } : { state: "invalid", detail: issueText(parsed.error) };
}

/** Validate a ``GET /v1/status`` body and drop the per-device lists. */
export function parseValidatorStatus(body: unknown): SourceState<ValidatorSummary> {
  const parsed = ValidatorStatusSchema.safeParse(body);
  if (!parsed.success) return { state: "invalid", detail: issueText(parsed.error) };
  const miners = parsed.data.miners.map(({ devices, ...row }) => row);
  return { state: "ok", data: { ...parsed.data, miners } };
}

export type RankedCount = { key: string; count: number; share: number };

/** Sort a count map descending (ties by key) with each entry's share of the total. */
export function rankCounts(counts: Record<string, number>): RankedCount[] {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return Object.entries(counts)
    .map(([key, count]) => ({ key, count, share: total > 0 ? count / total : 0 }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

/** Network-wide hidden-job pass rate from a validator's miner rows; null before any job ran. */
export function hiddenJobPassRate(miners: readonly MinerRow[]): { passed: number; total: number; ratio: number | null } {
  let passed = 0;
  let total = 0;
  for (const m of miners) {
    passed += m.tests_passed;
    total += m.tests_total;
  }
  return { passed, total, ratio: total > 0 ? passed / total : null };
}

/** Verified phones across all miners as this validator counts them. */
export function verifiedPhones(miners: readonly MinerRow[]): number {
  return miners.reduce((sum, m) => sum + m.verified_devices, 0);
}

/** Ledger period verdicts, oldest first, limited to the newest ``limit``. */
export function recentPeriods(
  periods: Record<string, string>,
  limit: number,
): { period: number; verdict: string }[] {
  return Object.entries(periods)
    .map(([period, verdict]) => ({ period: Number(period), verdict }))
    .filter((p) => Number.isInteger(p.period))
    .sort((a, b) => a.period - b.period)
    .slice(-limit);
}

/** How a period verdict is shown: good, excluded without blame (`unknown`: the validator could not read the
 *  chain blocks its commitment may be in yet), or not good. */
export function verdictTone(verdict: string): "good" | "neutral" | "bad" {
  if (verdict === "good") return "good";
  return verdict === "unknown" ? "neutral" : "bad";
}

/** Minutes per day as the gateway sent them, oldest first. Missing days are not filled in. */
export function sortedDays(days: readonly { day: string; minutes: number }[]): { day: string; minutes: number }[] {
  return [...days].sort((a, b) => a.day.localeCompare(b.day));
}

/** Miners ordered for the public table: weight, then verified phones, then uid. */
export function rankMiners(miners: readonly MinerRow[]): MinerRow[] {
  return [...miners].sort(
    (a, b) => b.weight - a.weight || b.verified_devices - a.verified_devices || a.uid - b.uid,
  );
}

/** Reliability at or above the usage gate counts as healthy (ARCHITECTURE §10, gate 0.9). */
export const RELIABILITY_GATE = 0.9;

export function isHealthy(reliability: number): boolean {
  return reliability >= RELIABILITY_GATE;
}

/** Data at most this old counts as live: one poll interval plus the 10 s cache and its 60 s
 *  stale-while-revalidate allowance, with room for a slow poll. */
export const LIVE_MAX_AGE_MS = 90_000;

/** Whether a snapshot generated at ``asOfMs`` may be called live at ``nowMs``. A cached page served after a
 *  quiet spell can be hours old; it must say so instead of showing the live dot. */
export function isLive(asOfMs: number, nowMs: number): boolean {
  return nowMs - asOfMs <= LIVE_MAX_AGE_MS;
}

/** An upstream answer older than this is not an answer any more: when a refresh fails, the server's data cache
 *  keeps serving its last good copy, and a network that stopped hours ago must not read as running. */
export const STALE_AFTER_MS = 300_000;

/** Turn an "ok" answer that was generated too long ago into "unreachable" (detail "stale"). */
export function dropStale<T extends { generated_ms: number }>(source: SourceState<T>, nowMs: number): SourceState<T> {
  if (source.state === "ok" && nowMs - source.data.generated_ms > STALE_AFTER_MS) {
    return { state: "unreachable", detail: "stale" };
  }
  return source;
}

/** What the dashboard shows after a poll: a source that stopped answering keeps its last good data,
 *  marked stale, so a short outage never blanks the page or invents a value. */
export type LiveView = { snapshot: NetworkSnapshot; gatewayStale: boolean; validatorStale: boolean };

function keepGood<T>(prev: SourceState<T> | undefined, next: SourceState<T>): [SourceState<T>, boolean] {
  if (next.state === "ok" || prev?.state !== "ok") return [next, false];
  return [prev, true];
}

export function carryForward(prev: LiveView | null, next: NetworkSnapshot): LiveView {
  const [gateway, gatewayStale] = keepGood(prev?.snapshot.gateway, next.gateway);
  const [validator, validatorStale] = keepGood(prev?.snapshot.validator, next.validator);
  return { snapshot: { fetched_ms: next.fetched_ms, gateway, validator }, gatewayStale, validatorStale };
}
