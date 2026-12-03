import { getSessionSecret, isDemoMode } from "./env";

export const SESSION_COOKIE_NAME = "aegis_session";
export const SESSION_TTL_SECONDS = 600; // 10 minutes

export interface SessionPayload {
  sub: "vault-owner";
  jti: string;
  iat: number;
  exp: number;
  mode: "demo" | "prod";
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getSubtle(): SubtleCrypto {
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error("Web Crypto API is unavailable.");
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(
    Math.ceil(input.length / 4) * 4,
    "="
  );
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

async function importHmacKey(usage: KeyUsage): Promise<CryptoKey> {
  const secretBytes = textEncoder.encode(getSessionSecret());
  return getSubtle().importKey(
    "raw",
    toArrayBuffer(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage]
  );
}

/**
 * Signs a short-lived (10-minute) HS256 JWT session token using Web Crypto API
 * so it is compatible with both Edge Middleware and Node.js Route Handlers.
 */
export async function createSessionToken(
  nowMs: number = Date.now()
): Promise<string> {
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + SESSION_TTL_SECONDS;
  const payload: SessionPayload = {
    sub: "vault-owner",
    jti: globalThis.crypto.randomUUID(),
    iat,
    exp,
    mode: isDemoMode() ? "demo" : "prod",
  };

  const headerSegment = toBase64Url(
    textEncoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" }))
  );
  const payloadSegment = toBase64Url(
    textEncoder.encode(JSON.stringify(payload))
  );
  const signingInput = `${headerSegment}.${payloadSegment}`;

  const key = await importHmacKey("sign");
  const signature = await getSubtle().sign(
    "HMAC",
    key,
    toArrayBuffer(textEncoder.encode(signingInput))
  );

  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

/**
 * Verifies an HS256 JWT session token in constant time via Web Crypto API.
 * Returns the parsed payload if valid and unexpired, or null otherwise.
 */
export async function verifySessionToken(
  token: string | undefined | null,
  nowMs: number = Date.now()
): Promise<SessionPayload | null> {
  if (!token || typeof token !== "string") {
    return null;
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }

  const [headerSegment, payloadSegment, signatureSegment] = parts;
  if (!headerSegment || !payloadSegment || !signatureSegment) {
    return null;
  }

  try {
    const key = await importHmacKey("verify");
    const signatureBytes = fromBase64Url(signatureSegment);
    const signingBytes = textEncoder.encode(`${headerSegment}.${payloadSegment}`);

    const isValidSig = await getSubtle().verify(
      "HMAC",
      key,
      toArrayBuffer(signatureBytes),
      toArrayBuffer(signingBytes)
    );

    if (!isValidSig) {
      return null;
    }

    const header = JSON.parse(textDecoder.decode(fromBase64Url(headerSegment))) as {
      alg?: string;
      typ?: string;
    };
    if (header.alg !== "HS256" || header.typ !== "JWT") {
      return null;
    }

    const payload = JSON.parse(
      textDecoder.decode(fromBase64Url(payloadSegment))
    ) as SessionPayload;

    const nowSec = Math.floor(nowMs / 1000);
    if (
      payload.sub !== "vault-owner" ||
      typeof payload.exp !== "number" ||
      typeof payload.iat !== "number" ||
      payload.exp <= nowSec
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

export function extractSessionCookieFromHeader(
  cookieHeader: string | null
): string | null {
  if (!cookieHeader) {
    return null;
  }

  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;
    const name = trimmed.slice(0, eqIdx).trim();
    if (name === SESSION_COOKIE_NAME) {
      return decodeURIComponent(trimmed.slice(eqIdx + 1).trim());
    }
  }
  return null;
}

export async function verifyRequestSession(
  request: Request
): Promise<SessionPayload | null> {
  const token = extractSessionCookieFromHeader(request.headers.get("cookie"));
  return verifySessionToken(token);
}

export function getSessionCookieOptions() {
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict" as const,
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  };
}
