/**
 * Browser-Compatible Custom HMAC-SHA256 TOTP Generator (Web Crypto API)
 *
 * Mirrors `src/core/totp.ts` byte-for-byte for use inside the client-side
 * Demo Mode Simulator without importing Node's `node:crypto` module.
 */

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export const CLIENT_TOTP_STEP_SECONDS = 60;
export const CLIENT_TOTP_CODE_LENGTH = 8;

function getSubtle(): SubtleCrypto {
  if (typeof window !== "undefined" && window.crypto?.subtle) {
    return window.crypto.subtle;
  }
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error("Web Crypto API is unavailable.");
}

function decodeBase32(input: string): Uint8Array {
  const normalized = input.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < normalized.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(normalized[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character at position ${i}.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(bytes);
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

export function getClientTotpRemainingSeconds(
  stepSeconds: number = CLIENT_TOTP_STEP_SECONDS,
  timestampMs: number = Date.now()
): number {
  const unixSeconds = Math.floor(timestampMs / 1000);
  const elapsed = ((unixSeconds % stepSeconds) + stepSeconds) % stepSeconds;
  return stepSeconds - elapsed;
}

export async function generateClientTotpCode(
  base32Secret: string,
  length: number = CLIENT_TOTP_CODE_LENGTH,
  stepSeconds: number = CLIENT_TOTP_STEP_SECONDS,
  timestampMs: number = Date.now()
): Promise<string> {
  const secretBytes = decodeBase32(base32Secret);
  const unixSeconds = Math.floor(timestampMs / 1000);
  const counter = BigInt(Math.floor(unixSeconds / stepSeconds));

  const counterBuf = new ArrayBuffer(8);
  const counterView = new DataView(counterBuf);
  counterView.setBigUint64(0, counter, false);

  const subtle = getSubtle();
  const key = await subtle.importKey(
    "raw",
    toArrayBuffer(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await subtle.sign("HMAC", key, counterBuf);
  const hmac = new Uint8Array(signature);

  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = 10 ** length;
  return (binary % mod).toString(10).padStart(length, "0");
}
