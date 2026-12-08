// Display formatting. Money on the wire is integer micro-USD (uusd); these helpers only ever format it.

export const UUSD_PER_USD = 1_000_000;

const integer = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

/** 12345 -> "12,345". */
export function formatInt(value: number): string {
  return integer.format(value);
}

/** Micro-USD to dollars with cents: 1_234_567 -> "$1.23". Sub-cent amounts keep three decimals. */
export function formatUsd(uusd: number): string {
  const usd = uusd / UUSD_PER_USD;
  const digits = uusd !== 0 && Math.abs(uusd) < 10_000 ? 3 : 2;
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(usd);
}

/** A per-minute price: 30_000 -> "3¢", 25_000 -> "2.5¢", 1_500_000 -> "$1.50". */
export function formatPricePerMinute(uusd: number): string {
  if (uusd >= UUSD_PER_USD) return formatUsd(uusd);
  const cents = uusd / 10_000;
  return `${Number.isInteger(cents) ? cents : cents.toFixed(1)}¢`;
}

/** Exact billing rule of the gateway (ARCHITECTURE §7): floor(billed_ms × price / 60 000). */
export function costUusd(billedMs: number, priceUusdPerMin: number): number {
  if (billedMs <= 0) return 0;
  return Math.floor((billedMs * priceUusdPerMin) / 60_000);
}

/** Milliseconds as m:ss or h:mm:ss. Negative values clamp to zero. */
export function formatClock(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
}

/** "just now", "12 s ago", "4 min ago", "3 h ago", "2 d ago". */
export function formatAgo(thenMs: number, nowMs: number): string {
  const s = Math.max(0, Math.round((nowMs - thenMs) / 1000));
  if (s < 3) return "just now";
  if (s < 60) return `${s} s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

/** UTC wall time "14:02 UTC". */
export function formatUtcTime(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")} UTC`;
}

/** A 0..1 ratio as a whole percentage, "97%". One decimal below 10 %. */
export function formatPercent(ratio: number): string {
  const pct = ratio * 100;
  return `${pct > 0 && pct < 10 ? pct.toFixed(1) : Math.round(pct)}%`;
}

/** A ratio checked against a gate, rounded down so a value below the gate never reads as passing it:
 *  0.895 -> "89%". */
export function formatGatePercent(ratio: number): string {
  return `${Math.floor(Math.round(ratio * 1e6) / 1e4)}%`;
}

/** SS58 or hex shortened for tables: "5F3sa2…9aKx". */
export function shortId(id: string, head = 6, tail = 4): string {
  return id.length <= head + tail + 1 ? id : `${id.slice(0, head)}…${id.slice(-tail)}`;
}

/** rao (1e-9 TAO) as TAO with up to 4 decimals: 1_500_000_000 -> "1.5 TAO". */
export function formatTao(rao: number): string {
  const tao = rao / 1_000_000_000;
  return `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 4 }).format(tao)} TAO`;
}

let regionNames: Intl.DisplayNames | null = null;

/** ISO 3166-1 alpha-2 code to an English country name, falling back to the code. */
export function countryName(code: string): string {
  try {
    regionNames ??= new Intl.DisplayNames(["en"], { type: "region", fallback: "code" });
    return regionNames.of(code) ?? code;
  } catch {
    return code;
  }
}

const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/** A model slug as a readable name: "pixel-8a" -> "Pixel 8a", "galaxy-s24-ultra" -> "Galaxy S24 Ultra".
 *  Anything that is not a slug is shown as given. */
export function modelName(slug: string): string {
  if (!SLUG.test(slug)) return slug;
  return slug
    .split("-")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}
