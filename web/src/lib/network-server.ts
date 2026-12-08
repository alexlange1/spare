import "server-only";

import { gatewayUrl, validatorUrl } from "./env.ts";
import {
  dropStale,
  parseNetworkStats,
  parseValidatorStatus,
  type NetworkSnapshot,
  type SourceState,
} from "./network.ts";
import { joinUrl } from "./urls.ts";

/** Seconds between upstream fetches; every visitor in between is served from Next's data cache. */
export const NETWORK_REVALIDATE_S = 10;
const UPSTREAM_TIMEOUT_MS = 3_500;

async function fetchSource<T>(
  base: string | null,
  path: string,
  parse: (body: unknown) => SourceState<T>,
): Promise<SourceState<T>> {
  if (!base) return { state: "not_configured" };
  const url = joinUrl(base, path);
  try {
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      next: { revalidate: NETWORK_REVALIDATE_S },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    if (!res.ok) return { state: "unreachable", detail: `HTTP ${res.status}` };
    const result = parse(await res.json());
    if (result.state === "invalid") console.warn(`spare-web: ${path} returned an unexpected body (${result.detail})`);
    return result;
  } catch (error) {
    const detail = error instanceof Error ? error.name : "fetch failed";
    return { state: "unreachable", detail };
  }
}

/** Gateway stats and validator status, fetched in parallel, each with its own failure state. */
export async function getNetworkSnapshot(): Promise<NetworkSnapshot> {
  const [gateway, validator] = await Promise.all([
    fetchSource(gatewayUrl(), "/v1/network/stats", parseNetworkStats),
    fetchSource(validatorUrl(), "/v1/status", parseValidatorStatus),
  ]);
  const now = Date.now();
  return { fetched_ms: now, gateway: dropStale(gateway, now), validator: dropStale(validator, now) };
}
