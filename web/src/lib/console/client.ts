// Browser-side calls from the renter console to this site's own console routes. The API key never
// appears here: the server attaches it from the sealed session cookie.

import { z } from "zod";

import {
  ActionResultSchema,
  BalanceSchema,
  LeaseSchema,
  OfferSchema,
  leaseFromLookup,
  type ActionResult,
  type Balance,
  type Lease,
  type Offer,
} from "../protocol.ts";

export type ApiError = { status: number; error: string; message: string };
export type ApiResult<T> = { ok: true; data: T } | ({ ok: false } & ApiError);

const GATEWAY = "/console/api/gateway";

const TicketSchema = z.object({ ticket: z.string(), expires_ms: z.number(), stream_url: z.string() });
export type StreamTicket = z.infer<typeof TicketSchema>;

async function request<T>(
  path: string,
  init: { method?: "GET" | "POST" | "DELETE"; body?: unknown },
  parse: (body: unknown) => T | null,
): Promise<ApiResult<T>> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: init.method ?? "GET",
      headers: init.body === undefined ? undefined : { "content-type": "application/json" },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
      cache: "no-store",
    });
  } catch {
    return { ok: false, status: 0, error: "offline", message: "This page could not reach the server." };
  }
  if (res.status === 204) {
    const data = parse(null);
    return data === null ? { ok: false, status: 204, error: "empty", message: "Empty answer." } : { ok: true, data };
  }
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const err = body as Partial<ApiError> | null;
    return {
      ok: false,
      status: res.status,
      error: typeof err?.error === "string" ? err.error : "error",
      message: typeof err?.message === "string" ? err.message : `Request failed (${res.status}).`,
    };
  }
  const data = parse(body);
  return data === null
    ? { ok: false, status: res.status, error: "unexpected", message: "The gateway sent an unexpected answer." }
    : { ok: true, data };
}

function schemaParser<T>(schema: z.ZodType<T>): (body: unknown) => T | null {
  return (body) => {
    const parsed = schema.safeParse(body);
    return parsed.success ? parsed.data : null;
  };
}

export const consoleApi = {
  signIn: (apiKey: string) =>
    request("/console/api/session", { method: "POST", body: { api_key: apiKey } }, (b) =>
      schemaParser(z.object({ balance: BalanceSchema }))(b)?.balance ?? null,
    ),
  signOut: () => request("/console/api/session", { method: "DELETE" }, () => true),
  balance: (): Promise<ApiResult<Balance>> => request(`${GATEWAY}/balance`, {}, schemaParser(BalanceSchema)),
  devices: (): Promise<ApiResult<Offer[]>> => request(`${GATEWAY}/devices`, {}, schemaParser(z.array(OfferSchema))),
  rent: (devicePub: string, maxMinutes: number): Promise<ApiResult<Lease>> =>
    request(
      `${GATEWAY}/leases`,
      { method: "POST", body: { device_pub: devicePub, max_minutes: maxMinutes } },
      schemaParser(LeaseSchema),
    ),
  lease: (leaseId: string): Promise<ApiResult<{ lease: Lease; closed: boolean }>> =>
    request(`${GATEWAY}/leases/${leaseId}`, {}, leaseFromLookup),
  extend: (leaseId: string, minutes: number): Promise<ApiResult<Lease>> =>
    request(`${GATEWAY}/leases/${leaseId}/extend`, { method: "POST", body: { minutes } }, schemaParser(LeaseSchema)),
  release: (leaseId: string): Promise<ApiResult<{ lease: Lease; closed: boolean }>> =>
    request(`${GATEWAY}/leases/${leaseId}`, { method: "DELETE" }, leaseFromLookup),
  act: (leaseId: string, action: Record<string, unknown>): Promise<ApiResult<ActionResult>> =>
    request(`${GATEWAY}/leases/${leaseId}/actions`, { method: "POST", body: action }, schemaParser(ActionResultSchema)),
  viewTicket: (leaseId: string): Promise<ApiResult<StreamTicket>> =>
    request(`${GATEWAY}/leases/${leaseId}/view-ticket`, { method: "POST" }, schemaParser(TicketSchema)),
  /** One screenshot as an object URL (the caller revokes it). Used when the stream is unavailable. */
  async screenshot(leaseId: string): Promise<string | null> {
    try {
      const res = await fetch(`${GATEWAY}/leases/${leaseId}/screenshot`, { cache: "no-store" });
      if (!res.ok || !res.headers.get("content-type")?.startsWith("image/jpeg")) return null;
      return URL.createObjectURL(await res.blob());
    } catch {
      return null;
    }
  },
};
