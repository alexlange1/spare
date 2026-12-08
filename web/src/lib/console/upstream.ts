import "server-only";

import { gatewayUrl } from "../env.ts";
import { joinUrl } from "../urls.ts";

/** Actions wait up to 15 s on the phone (list_elements, Timing.action_timeout_s); leave room for the hop. */
const UPSTREAM_TIMEOUT_MS = 30_000;

export class GatewayNotConfigured extends Error {
  constructor() {
    super("SPARE_GATEWAY_URL is not set");
    this.name = "GatewayNotConfigured";
  }
}

export class GatewayUnreachable extends Error {
  constructor(cause: unknown) {
    super("the gateway did not answer", { cause });
    this.name = "GatewayUnreachable";
  }
}

/** Call the gateway as the renter. Throws GatewayNotConfigured or GatewayUnreachable; HTTP errors come back
 *  as ordinary responses (the gateway's ErrorBody). */
export async function callGateway(
  path: string,
  init: { method: "GET" | "POST" | "DELETE"; apiKey: string; body?: string },
): Promise<Response> {
  const base = gatewayUrl();
  if (!base) throw new GatewayNotConfigured();
  const headers: Record<string, string> = { authorization: `Bearer ${init.apiKey}`, accept: "application/json, image/jpeg" };
  if (init.body !== undefined) headers["content-type"] = "application/json";
  try {
    return await fetch(joinUrl(base, path), {
      method: init.method,
      headers,
      body: init.body,
      cache: "no-store",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (error) {
    throw new GatewayUnreachable(error);
  }
}

/** A JSON error in the gateway's own ErrorBody shape, so the console handles one error format. */
export function errorJson(status: number, error: string, message: string): Response {
  return Response.json({ error, message }, { status, headers: { "Cache-Control": "no-store" } });
}

/** Map a thrown upstream failure to a calm error response. */
export function upstreamFailure(error: unknown): Response {
  if (error instanceof GatewayNotConfigured) return errorJson(503, "gateway_not_configured", "No gateway is configured for this site yet.");
  if (error instanceof GatewayUnreachable) return errorJson(502, "gateway_unreachable", "The gateway did not answer. Try again in a moment.");
  throw error;
}
