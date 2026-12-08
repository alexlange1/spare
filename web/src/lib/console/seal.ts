// AES-256-GCM sealing for the console session cookie. The browser holds only the sealed value; the API key
// is opened on the server for each gateway call. Works with any WebCrypto (Node 22, edge, browsers).

const VERSION = "v1";
const AAD = new TextEncoder().encode("spare-console-session-v1");
const IV_BYTES = 12;

export class SealError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SealError";
  }
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new SealError("not base64url");
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** Derive the AES key from a server secret (SHA-256 of its UTF-8 bytes). */
export async function keyFromSecret(secret: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/** Seal a short string: ``v1.<base64url(iv ‖ ciphertext ‖ tag)>``. */
export async function seal(key: CryptoKey, plaintext: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: AAD },
    key,
    new TextEncoder().encode(plaintext),
  );
  const out = new Uint8Array(IV_BYTES + sealed.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(sealed), IV_BYTES);
  return `${VERSION}.${toBase64Url(out)}`;
}

/** Open a value made by {@link seal}. Throws {@link SealError} on any tampering or wrong key. */
export async function unseal(key: CryptoKey, token: string): Promise<string> {
  const [version, body, ...rest] = token.split(".");
  if (version !== VERSION || body === undefined || rest.length > 0) throw new SealError("unknown format");
  const bytes = fromBase64Url(body);
  if (bytes.length < IV_BYTES + 16) throw new SealError("too short");
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes.slice(0, IV_BYTES), additionalData: AAD },
      key,
      bytes.slice(IV_BYTES),
    );
    return new TextDecoder().decode(plain);
  } catch {
    throw new SealError("authentication failed");
  }
}
