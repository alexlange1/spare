import { type NextRequest } from "next/server";

import { isSameOrigin, matchRoute, type ProxyRoute } from "@/lib/console/proxy";
import { clearApiKey, readApiKey } from "@/lib/console/session";
import { callGateway, errorJson, upstreamFailure } from "@/lib/console/upstream";
import { gatewayPublicUrl } from "@/lib/env";
import { ViewTicketSchema } from "@/lib/protocol";
import { toWebSocketUrl } from "@/lib/urls";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 16 * 1024;

type Context = { params: Promise<{ path: string[] }> };

async function readJsonBody(request: NextRequest): Promise<string | Response> {
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) return errorJson(413, "invalid_request", "Request body too large.");
  if (text === "") return "{}";
  try {
    JSON.parse(text);
  } catch {
    return errorJson(422, "invalid_request", "The body must be JSON.");
  }
  return text;
}

async function relay(route: ProxyRoute, upstream: Response, leaseId: string | undefined): Promise<Response> {
  const noStore = { "Cache-Control": "no-store" };
  if (route.kind === "jpeg" && upstream.ok) {
    return new Response(upstream.body, { status: 200, headers: { ...noStore, "Content-Type": "image/jpeg" } });
  }
  const body: unknown = await upstream.json().catch(() => null);
  if (body === null) return errorJson(502, "gateway_error", `The gateway answered ${upstream.status} without JSON.`);
  if (route.kind === "view-ticket" && upstream.ok) {
    const ticket = ViewTicketSchema.safeParse(body);
    const base = gatewayPublicUrl();
    if (!ticket.success || !base || !leaseId) return errorJson(502, "gateway_error", "The gateway sent an unexpected ticket.");
    // The ticket is short-lived and scoped to one lease's screen, so the browser may hold it; the API key stays here.
    return Response.json(
      { ...ticket.data, stream_url: toWebSocketUrl(base, `/v1/leases/${leaseId}/stream`) },
      { headers: noStore },
    );
  }
  return Response.json(body, { status: upstream.status, headers: noStore });
}

async function handle(request: NextRequest, context: Context): Promise<Response> {
  const { path } = await context.params;
  const route = matchRoute(request.method, path, request.nextUrl.searchParams);
  if (!route) return errorJson(404, "not_found", "This console route does not exist.");
  if (request.method !== "GET" && !isSameOrigin(request.headers.get("origin"), request.headers.get("host"))) {
    return errorJson(403, "forbidden", "Cross-site requests are not allowed.");
  }
  const apiKey = await readApiKey();
  if (!apiKey) return errorJson(401, "unauthorized", "Paste your API key to use the console.");

  let body: string | undefined;
  if (route.hasBody) {
    const read = await readJsonBody(request);
    if (read instanceof Response) return read;
    body = read;
  }

  let upstream: Response;
  try {
    upstream = await callGateway(route.upstreamPath, { method: route.method, apiKey, body });
  } catch (error) {
    return upstreamFailure(error);
  }
  if (upstream.status === 401) {
    await clearApiKey();
    return errorJson(401, "unauthorized", "The gateway no longer accepts this key.");
  }
  return relay(route, upstream, path[0] === "leases" ? path[1] : undefined);
}

export const GET = handle;
export const POST = handle;
export const DELETE = handle;
