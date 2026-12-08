// Typed access to src/generated/protocol.json, the API reference generated from the Python contracts.

import protocol from "../generated/protocol.json";

export type FieldDoc = {
  name: string;
  type: string;
  required: boolean;
  default?: unknown;
  description?: string;
  constraints?: Record<string, string | number>;
};
export type ModelDoc = { doc: string; fields: FieldDoc[] };
export type ActionDoc = { action: string; model: string; fields: FieldDoc[]; timeout_ms?: number };

type ProtocolDoc = {
  protocol_version: number;
  constants: Record<string, number | string>;
  enums: Record<string, string[]>;
  error_status: Record<string, number>;
  models: Record<string, ModelDoc>;
  actions: ActionDoc[];
};

export const PROTOCOL = protocol as unknown as ProtocolDoc;

export const ACTION_NAMES: readonly string[] = PROTOCOL.actions.map((a) => a.action);

export function modelDoc(name: string): ModelDoc {
  const doc = PROTOCOL.models[name];
  if (!doc) throw new Error(`unknown wire model ${name}: run npm run gen:protocol`);
  return doc;
}

export function enumValues(name: string): string[] {
  const values = PROTOCOL.enums[name];
  if (!values) throw new Error(`unknown enum ${name}: run npm run gen:protocol`);
  return values;
}

/** A field's limits in words: "1 to 240", "pattern ^ls_…$", "≤ 2000 chars". */
export function describeConstraints(c: Record<string, string | number> | undefined): string {
  if (!c) return "";
  const parts: string[] = [];
  const min = c.minimum ?? c.exclusiveMinimum;
  const max = c.maximum ?? c.exclusiveMaximum;
  if (min !== undefined && max !== undefined) parts.push(`${c.exclusiveMinimum !== undefined ? ">" : ""}${min} to ${max}`);
  else if (min !== undefined) parts.push(c.exclusiveMinimum !== undefined ? `> ${min}` : `≥ ${min}`);
  else if (max !== undefined) parts.push(`≤ ${max}`);
  if (c.minLength !== undefined && c.maxLength !== undefined) parts.push(`${c.minLength}–${c.maxLength} chars`);
  else if (c.maxLength !== undefined) parts.push(`≤ ${c.maxLength} chars`);
  if (c.pattern !== undefined) parts.push(String(c.pattern));
  return parts.join(", ");
}
