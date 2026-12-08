import { type NextRequest } from "next/server";

import { isSameOrigin } from "@/lib/console/proxy";
import { clearApiKey, ConsoleNotConfigured, consoleConfigured, writeApiKey } from "@/lib/console/session";
import { callGateway, errorJson, upstreamFailure } from "@/lib/console/upstream";
import { API_KEY, BalanceSchema } from "@/lib/protocol";

export const dynamic = "force-dynamic";

function sameOrigin(request: NextRequest): boolean {
  return isSameOrigin(request.headers.get("origin"), request.headers.get("host"));
}

/** ``POST /console/api/session`` with ``{"api_key": "spk_…"}``: check the key against the gateway
 *  (``GET /v1/balance``) and keep it in the sealed session cookie. Returns the balance. */
export async function POST(request: NextRequest): Promise<Response> {
  if (!sameOrigin(request)) return errorJson(403, "forbidden", "Cross-site requests are not allowed.");
  if (!consoleConfigured()) return errorJson(503, "console_not_configured", "The console is not configured on this server.");
  let apiKey: unknown;
  try {
    apiKey = ((await request.json()) as { api_key?: unknown }).api_key;
  } catch {
    return errorJson(422, "invalid_request", "Send JSON with an api_key field.");
  }
  if (typeof apiKey !== "string" || !API_KEY.test(apiKey.trim())) {
    return errorJson(422, "invalid_request", "An API key starts with spk_ followed by 40 hex characters.");
  }
  const key = apiKey.trim();
  let upstream: Response;
  try {
    upstream = await callGateway("/v1/balance", { method: "GET", apiKey: key });
  } catch (error) {
    return upstreamFailure(error);
  }
  if (upstream.status === 401 || upstream.status === 403) {
    return errorJson(401, "unauthorized", "The gateway did not accept this key.");
  }
  if (!upstream.ok) return errorJson(502, "gateway_error", `The gateway answered ${upstream.status}.`);
  const balance = BalanceSchema.safeParse(await upstream.json().catch(() => null));
  if (!balance.success) return errorJson(502, "gateway_error", "The gateway sent an unexpected balance.");
  try {
    await writeApiKey(key, request.nextUrl.protocol === "https:");
  } catch (error) {
    if (error instanceof ConsoleNotConfigured) {
      return errorJson(503, "console_not_configured", "The console is not configured on this server.");
    }
    throw error;
  }
  return Response.json({ balance: balance.data }, { headers: { "Cache-Control": "no-store" } });
}

/** ``DELETE /console/api/session``: forget the key. */
export async function DELETE(request: NextRequest): Promise<Response> {
  if (!sameOrigin(request)) return errorJson(403, "forbidden", "Cross-site requests are not allowed.");
  await clearApiKey();
  return new Response(null, { status: 204 });
}
