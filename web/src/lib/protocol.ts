// Runtime schemas for the Spare wire models the website reads (src/spare/protocol in the Python package).
// Field names are checked against src/generated/protocol.json by tests/protocol.test.ts, so a contract
// change that renames a field fails the web tests instead of silently blanking a page.

import { z } from "zod";

const int = () => z.number().int();
const nonNegInt = () => z.number().int().min(0);
const ratio = () => z.number().min(0).max(1);
const hex64 = () => z.string().regex(/^[0-9a-f]{64}$/);

export const LEASE_ID = /^ls_[0-9a-f]{24}$/;
export const API_KEY = /^spk_[0-9a-f]{40}$/;

// ---- status.py ----

export const PeriodVerdictSchema = z.enum([
  "good",
  "missing_commit",
  "late_commit",
  "hash_mismatch",
  "forked",
  "unchained",
  "bad_sig",
  "bad_leaf",
  "bad_header",
  "file_unavailable",
  "unknown",
]);

export const LedgerHeadSchema = z.object({
  period: int(),
  header_hash: hex64(),
  committed: z.boolean(),
  committed_block: int().nullable().optional(),
});

export const DayMinutesSchema = z.object({
  day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  minutes: nonNegInt(),
});

export const NetworkStatsSchema = z.object({
  generated_ms: int(),
  netuid: int(),
  phones_online: nonNegInt(),
  phones_leased: nonNegInt(),
  miners_online: nonNegInt(),
  countries: z.record(z.string(), nonNegInt()).default({}),
  models: z.record(z.string(), nonNegInt()).default({}),
  leases_24h: nonNegInt(),
  minutes_24h: nonNegInt(),
  minutes_by_day: z.array(DayMinutesSchema).default([]),
  price_uusd_per_min: int(),
  ledger_head: LedgerHeadSchema.nullable().optional(),
});
export type NetworkStats = z.infer<typeof NetworkStatsSchema>;

export const DeviceVerdictSchema = z.object({
  device_pub: hex64(),
  ok: z.boolean(),
  reasons: z.array(z.string()).default([]),
  shadow_reasons: z.array(z.string()).default([]),
});

export const MinerScoreSchema = z.object({
  uid: int(),
  hotkey: z.string(),
  verified_devices: nonNegInt(),
  duplicate_devices: nonNegInt(),
  rejected_devices: nonNegInt(),
  devices: z.array(DeviceVerdictSchema).default([]),
  reliability: ratio(),
  tests_passed: nonNegInt(),
  tests_total: nonNegInt(),
  probes_ok: nonNegInt(),
  probes_total: nonNegInt(),
  uptime: ratio(),
  gated: z.boolean(),
  usage_uusd: int(),
  usage_alloc_rao: nonNegInt(),
  availability_frac: ratio(),
  weight: ratio(),
  burn_scales: z.record(z.string(), ratio()).default({}),
  usage_debt_uusd: nonNegInt().default(0),
});
export type MinerScore = z.infer<typeof MinerScoreSchema>;

export const FactoryBatchSchema = z.object({
  batch: hex64(),
  device_ids: nonNegInt(),
  hotkeys: nonNegInt(),
  flagged: z.boolean(),
});

export const ValidatorStatusSchema = z.object({
  generated_ms: int(),
  version: z.string(),
  profile: z.string(),
  validator_hotkey: z.string(),
  netuid: int(),
  block: int(),
  chain_cursor: int(),
  last_weights_block: int().nullable().optional(),
  last_scored_period: int().nullable().optional(),
  window_start_period: int().nullable().optional(),
  window_end_period: int().nullable().optional(),
  gateway_reachable: z.boolean(),
  gateway_fraud: z.boolean(),
  periods: z.record(z.string(), PeriodVerdictSchema).default({}),
  buybacks_rao: nonNegInt(),
  emission_rao: nonNegInt(),
  u_eff: ratio(),
  miners: z.array(MinerScoreSchema).default([]),
  factory_batches: z.array(FactoryBatchSchema).default([]),
  ignored_adjustments: z.record(z.string(), nonNegInt()).default({}),
  unrecovered_refunds: nonNegInt().default(0),
  unrecovered_refunds_uusd: nonNegInt().default(0),
});
export type ValidatorStatus = z.infer<typeof ValidatorStatusSchema>;

// ---- devices.py / leases.py / renter.py (renter console) ----

export const ScreenInfoSchema = z.object({
  width: z.number().int().positive(),
  height: z.number().int().positive(),
  density_dpi: z.number().int().positive(),
});
export type ScreenInfo = z.infer<typeof ScreenInfoSchema>;

export const OfferSchema = z.object({
  device_pub: hex64(),
  manufacturer: z.string(),
  model: z.string(),
  model_slug: z.string(),
  android_release: z.string(),
  country: z.string(),
  screen: ScreenInfoSchema,
  price_uusd_per_min: z.number().int().positive(),
  status: z.enum(["available", "leased", "offline", "maintenance"]),
  idle_since_ms: int().nullable().optional(),
});
export type Offer = z.infer<typeof OfferSchema>;

export const LeaseStatusSchema = z.enum(["provisioning", "active", "ended", "failed"]);

export const LeaseSchema = z.object({
  lease_id: z.string().regex(LEASE_ID),
  status: LeaseStatusSchema,
  device_pub: hex64(),
  model: z.string(),
  country: z.string(),
  screen: ScreenInfoSchema,
  price_uusd_per_min: int(),
  reserved_uusd: int(),
  gateway_nonce: hex64(),
  created_ms: int(),
  started_ms: int().nullable().optional(),
  expires_ms: int().nullable().optional(),
  ended_ms: int().nullable().optional(),
  billed_ms: int().nullable().optional(),
  cost_uusd: int().nullable().optional(),
  end_reason: z.string().nullable().optional(),
});
export type Lease = z.infer<typeof LeaseSchema>;

/** ``LeaseClosed``: the receipts and leaf are kept opaque here; the console only shows the lease. */
export const LeaseClosedSchema = z.object({
  lease: LeaseSchema,
  leaf: z.unknown().nullable().optional(),
  receipts: z.array(z.unknown()).default([]),
});
export type LeaseClosed = z.infer<typeof LeaseClosedSchema>;

/** ``GET /v1/leases/{id}`` returns a ``Lease`` while it runs and a ``LeaseClosed`` once it ended. */
export function leaseFromLookup(body: unknown): { lease: Lease; closed: boolean } | null {
  const closed = LeaseClosedSchema.safeParse(body);
  if (closed.success) return { lease: closed.data.lease, closed: true };
  const open = LeaseSchema.safeParse(body);
  return open.success ? { lease: open.data, closed: false } : null;
}

export const BalanceSchema = z.object({
  balance_uusd: int(),
  reserved_uusd: nonNegInt(),
  available_uusd: int(),
  daily_spend_cap_uusd: nonNegInt(),
});
export type Balance = z.infer<typeof BalanceSchema>;

export const ViewTicketSchema = z.object({
  ticket: hex64(),
  expires_ms: int(),
});
export type ViewTicket = z.infer<typeof ViewTicketSchema>;

export const ScreenshotMetaSchema = z.object({
  width: z.number().int().positive(),
  height: z.number().int().positive(),
  screen_width: z.number().int().positive(),
  screen_height: z.number().int().positive(),
});

export const ActionResultSchema = z.object({
  ok: z.boolean(),
  action: z.string(),
  latency_ms: nonNegInt(),
  error_code: z.string().nullable().optional(),
  error: z.string().nullable().optional(),
  screenshot: ScreenshotMetaSchema.nullable().optional(),
  image_jpeg_b64: z.string().nullable().optional(),
  elements: z.array(z.unknown()).nullable().optional(),
  apps: z.array(z.unknown()).nullable().optional(),
  tapped: z.tuple([int(), int()]).nullable().optional(),
  text: z.string().nullable().optional(),
});
export type ActionResult = z.infer<typeof ActionResultSchema>;

export const ErrorBodySchema = z.object({
  error: z.string(),
  message: z.string(),
});
export type ErrorBody = z.infer<typeof ErrorBodySchema>;

/** Every schema above keyed by its Python model name, for the contract drift test. */
export const WIRE_SCHEMAS = {
  NetworkStats: NetworkStatsSchema,
  LedgerHead: LedgerHeadSchema,
  DayMinutes: DayMinutesSchema,
  ValidatorStatus: ValidatorStatusSchema,
  MinerScore: MinerScoreSchema,
  DeviceVerdict: DeviceVerdictSchema,
  FactoryBatch: FactoryBatchSchema,
  ScreenInfo: ScreenInfoSchema,
  Offer: OfferSchema,
  Lease: LeaseSchema,
  LeaseClosed: LeaseClosedSchema,
  Balance: BalanceSchema,
  ViewTicket: ViewTicketSchema,
  ScreenshotMeta: ScreenshotMetaSchema,
  ActionResult: ActionResultSchema,
  ErrorBody: ErrorBodySchema,
} as const;
