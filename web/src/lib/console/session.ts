import "server-only";

import { cookies } from "next/headers";

import { consoleSecret, isProduction } from "../env.ts";
import { API_KEY } from "../protocol.ts";
import { keyFromSecret, SealError, seal, unseal } from "./seal.ts";

// The renter's API key lives only in a sealed, httpOnly cookie scoped to /console. The browser never sees
// the key again after pasting it; route handlers open the cookie and call the gateway on its behalf.

export const SESSION_COOKIE = "spare_console";
export const SESSION_PATH = "/console";
const SESSION_MAX_AGE_S = 12 * 3600;

export class ConsoleNotConfigured extends Error {
  constructor() {
    super("SPARE_CONSOLE_SECRET is not set (at least 32 characters)");
    this.name = "ConsoleNotConfigured";
  }
}

type GlobalWithDevKey = typeof globalThis & { __spareConsoleDevKey?: Promise<CryptoKey> };

/** The sealing key. Production requires SPARE_CONSOLE_SECRET; development falls back to a random key per
 *  server process (sessions end when the dev server restarts). */
function sealingKey(): Promise<CryptoKey> {
  const secret = consoleSecret();
  if (secret) return keyFromSecret(secret);
  if (isProduction()) throw new ConsoleNotConfigured();
  const g = globalThis as GlobalWithDevKey;
  g.__spareConsoleDevKey ??= keyFromSecret(crypto.randomUUID() + crypto.randomUUID());
  return g.__spareConsoleDevKey;
}

/** True when this server can hold console sessions. */
export function consoleConfigured(): boolean {
  return consoleSecret() !== null || !isProduction();
}

/** The API key of the current console session, or null when there is none (or it no longer opens). */
export async function readApiKey(): Promise<string | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token || !consoleConfigured()) return null;
  try {
    const key = await unseal(await sealingKey(), token);
    return API_KEY.test(key) ? key : null;
  } catch (error) {
    if (error instanceof SealError) return null;
    throw error;
  }
}

/** Start a session for a key the gateway has just accepted. */
export async function writeApiKey(apiKey: string, secureRequest: boolean): Promise<void> {
  const value = await seal(await sealingKey(), apiKey);
  (await cookies()).set(SESSION_COOKIE, value, {
    httpOnly: true,
    secure: secureRequest || isProduction(),
    sameSite: "strict",
    path: SESSION_PATH,
    maxAge: SESSION_MAX_AGE_S,
  });
}

/** End the session. */
export async function clearApiKey(): Promise<void> {
  (await cookies()).set(SESSION_COOKIE, "", { httpOnly: true, sameSite: "strict", path: SESSION_PATH, maxAge: 0 });
}
