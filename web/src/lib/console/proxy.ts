// The renter console talks to the gateway only through an explicit allowlist. Anything not listed here is
// refused before the API key is ever attached.

import { LEASE_ID } from "../protocol.ts";

export type ProxyMethod = "GET" | "POST" | "DELETE";

/** How the console route handles the upstream answer. */
export type ProxyKind = "json" | "jpeg" | "view-ticket";

export type ProxyRoute = { method: ProxyMethod; upstreamPath: string; kind: ProxyKind; hasBody: boolean };

const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const COUNTRY = /^[A-Z]{2}$/;

/** Rebuild the ``GET /v1/devices`` filters from validated values only (model, country, android_min). */
export function deviceQuery(params: URLSearchParams): string | null {
  const out = new URLSearchParams();
  for (const [key, value] of params) {
    if (key === "model" && SLUG.test(value) && value.length <= 64) out.set(key, value);
    else if (key === "country" && COUNTRY.test(value)) out.set(key, value);
    else if (key === "android_min" && /^\d{2,3}$/.test(value) && Number(value) >= 12 && Number(value) <= 100)
      out.set(key, value);
    else return null;
  }
  const text = out.toString();
  return text ? `?${text}` : "";
}

/** Map ``<method> /console/api/gateway/<segments>`` to a gateway route, or null if it is not allowed. */
export function matchRoute(method: string, segments: readonly string[], params: URLSearchParams): ProxyRoute | null {
  const [head, id, tail, ...rest] = segments;
  if (rest.length > 0) return null;
  const hasQuery = [...params.keys()].length > 0;

  if (head === "balance" && id === undefined) {
    return method === "GET" && !hasQuery ? { method, upstreamPath: "/v1/balance", kind: "json", hasBody: false } : null;
  }
  if (head === "devices" && id === undefined) {
    if (method !== "GET") return null;
    const query = deviceQuery(params);
    return query === null ? null : { method, upstreamPath: `/v1/devices${query}`, kind: "json", hasBody: false };
  }
  if (head !== "leases" || hasQuery) return null;
  if (id === undefined) {
    return method === "POST" ? { method, upstreamPath: "/v1/leases", kind: "json", hasBody: true } : null;
  }
  if (!LEASE_ID.test(id)) return null;
  const base = `/v1/leases/${id}`;
  if (tail === undefined) {
    if (method === "GET" || method === "DELETE") return { method, upstreamPath: base, kind: "json", hasBody: false };
    return null;
  }
  switch (`${method} ${tail}`) {
    case "POST extend":
      return { method: "POST", upstreamPath: `${base}/extend`, kind: "json", hasBody: true };
    case "POST actions":
      return { method: "POST", upstreamPath: `${base}/actions`, kind: "json", hasBody: true };
    case "GET screenshot":
      return { method: "GET", upstreamPath: `${base}/screenshot`, kind: "jpeg", hasBody: false };
    case "POST view-ticket":
      return { method: "POST", upstreamPath: `${base}/view-ticket`, kind: "view-ticket", hasBody: false };
    default:
      return null;
  }
}

/** True when a state-changing request comes from this site (CSRF check on top of SameSite=Strict). */
export function isSameOrigin(origin: string | null, host: string | null): boolean {
  if (!origin || !host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}
