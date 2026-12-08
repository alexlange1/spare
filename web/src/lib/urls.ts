// Base-URL handling for the gateway and validator endpoints configured by environment variables.

/** Accept an absolute http(s) URL without query or fragment and return it without a trailing slash. */
export function normalizeBaseUrl(raw: string | undefined | null): string | null {
  const value = raw?.trim();
  if (!value) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.search || url.hash || url.username || url.password) return null;
  return url.toString().replace(/\/+$/, "");
}

/** Join a normalized base URL and an absolute API path ("/v1/..."). */
export function joinUrl(base: string, path: string): string {
  return `${base}${path.startsWith("/") ? path : `/${path}`}`;
}

/** The WebSocket form of an http(s) base URL plus path: https -> wss, http -> ws. */
export function toWebSocketUrl(base: string, path: string): string {
  const url = new URL(joinUrl(base, path));
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}
