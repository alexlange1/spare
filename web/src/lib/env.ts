import "server-only";

import { normalizeBaseUrl } from "./urls.ts";

// Server-side configuration. Nothing here is ever sent to the browser except the public gateway URL,
// which the console needs for the live-screen WebSocket.

/** ``SPARE_GATEWAY_URL``: how this server reaches the gateway (REST). */
export function gatewayUrl(): string | null {
  return normalizeBaseUrl(process.env.SPARE_GATEWAY_URL);
}

/** ``SPARE_GATEWAY_PUBLIC_URL``: how a browser reaches the gateway (stream WebSocket). Defaults to
 *  ``SPARE_GATEWAY_URL`` for local setups where both are the same address. */
export function gatewayPublicUrl(): string | null {
  return normalizeBaseUrl(process.env.SPARE_GATEWAY_PUBLIC_URL) ?? gatewayUrl();
}

/** ``SPARE_VALIDATOR_URL``: one validator's read-only status API. */
export function validatorUrl(): string | null {
  return normalizeBaseUrl(process.env.SPARE_VALIDATOR_URL);
}

/** ``SPARE_CONSOLE_SECRET``: seals the console session cookie. At least 32 characters. */
export function consoleSecret(): string | null {
  const value = process.env.SPARE_CONSOLE_SECRET?.trim();
  return value && value.length >= 32 ? value : null;
}

export function isProduction(): boolean {
  return process.env.NODE_ENV === "production";
}
