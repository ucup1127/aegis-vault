import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export type TotpFormat = "numeric" | "alphanumeric";
export type TotpSecretEncoding = "base32" | "hex";

export interface TotpOptions {
  /** Number of characters in the generated code (default: 8). */
  length?: number;
  /** Time step interval in seconds (default: 60). */
  stepSeconds?: number;
  /** Clock drift tolerance in steps before/after current step (default: 1). */
  window?: number;
  /** Character format for generated codes (default: "numeric"). */
  format?: TotpFormat;
  /** Override current UNIX timestamp in milliseconds (primarily for testing). */
  timestampMs?: number;
}

export interface TotpVerificationResult {
  valid: boolean;
  /** Matched step offset within [-window, +window], or null when invalid. */
  delta: number | null;
  /** Seconds remaining in the current time step. */
  remainingSeconds: number;
}

export const DEFAULT_TOTP_LENGTH = 8;
export const DEFAULT_TOTP_STEP_SECONDS = 60;
export const DEFAULT_TOTP_WINDOW = 1;
export const TOTP_SECRET_BYTES = 32;

const MIN_SECRET_BYTES = 16;
const MIN_CODE_LENGTH = 6;
const MAX_CODE_LENGTH = 16;

// RFC 4648 Base32 alphabet
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// 32-character unambiguous uppercase alphanumeric alphabet (256 % 32 === 0 -> zero modulo bias)
const ALPHANUMERIC_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/**
 * Generates a cryptographically secure 32-byte (256-bit) random TOTP secret.
 */
export function generateTotpSecret(encoding: TotpSecretEncoding = "base32"): string {
  const raw = randomBytes(TOTP_SECRET_BYTES);
  if (encoding === "hex") {
    return raw.toString("hex");
  }
  return encodeBase32(raw);
}

/**
 * Returns the remaining seconds until the current TOTP interval rotates.
 */
export function getTotpRemainingSeconds(
  stepSeconds: number = DEFAULT_TOTP_STEP_SECONDS,
  timestampMs: number = Date.now()
): number {
  validateStepSeconds(stepSeconds);
  validateTimestamp(timestampMs);
  const unixSeconds = Math.floor(timestampMs / 1000);
  const elapsed = ((unixSeconds % stepSeconds) + stepSeconds) % stepSeconds;
  return stepSeconds - elapsed;
}

/**
 * Generates an HMAC-SHA256 TOTP code for the given secret and time step.
 */
export function generateTotpCode(secret: string, options: TotpOptions = {}): string {
  const { length, stepSeconds, format, timestampMs } = normalizeOptions(options);
  const secretKey = decodeTotpSecret(secret);
  const counter = computeCounter(timestampMs, stepSeconds);
  return deriveCodeFromCounter(secretKey, counter, length, format);
}

/**
 * Verifies a user-supplied TOTP code using constant-time comparison (`crypto.timingSafeEqual`)
 * across the configured clock drift window (`[-window, +window]`).
 */
export function verifyTotpCode(
  secret: string,
  code: string,
  options: TotpOptions = {}
): boolean {
  return verifyTotpCodeDetailed(secret, code, options).valid;
}

/**
 * Verifies a TOTP code in constant time and reports matched drift offset and remaining TTL.
 */
export function verifyTotpCodeDetailed(
  secret: string,
  code: string,
  options: TotpOptions = {}
): TotpVerificationResult {
  const { length, stepSeconds, window, format, timestampMs } = normalizeOptions(options);
  const secretKey = decodeTotpSecret(secret);
  const baseCounter = computeCounter(timestampMs, stepSeconds);
  const remainingSeconds = getTotpRemainingSeconds(stepSeconds, timestampMs);

  const normalizedInput =
    typeof code === "string"
      ? format === "alphanumeric"
        ? code.trim().toUpperCase()
        : code.trim()
      : "";

  const inputBytes = Buffer.from(normalizedInput, "utf8");
  const isLengthValid =
    normalizedInput.length === length && inputBytes.length === length;

  // Always compare fixed-length buffers across every offset in the window
  // so neither length mismatches nor early matches leak timing side-channels.
  const comparisonBuf = isLengthValid ? inputBytes : Buffer.alloc(length);

  let matched = 0;
  let matchedDelta: number | null = null;

  for (let offset = -window; offset <= window; offset++) {
    const stepCounter = baseCounter + BigInt(offset);
    if (stepCounter < 0n) {
      // Perform dummy constant-time comparison to keep loop timing uniform.
      const dummy = Buffer.alloc(length);
      timingSafeEqual(comparisonBuf, dummy);
      continue;
    }

    const expectedCode = deriveCodeFromCounter(secretKey, stepCounter, length, format);
    const expectedBuf = Buffer.from(expectedCode, "utf8");
    const isEqual = timingSafeEqual(comparisonBuf, expectedBuf);

    if (isEqual && isLengthValid) {
      matched |= 1;
      if (matchedDelta === null) {
        matchedDelta = offset;
      }
    }
  }

  return {
    valid: isLengthValid && matched === 1,
    delta: isLengthValid && matched === 1 ? matchedDelta : null,
    remainingSeconds,
  };
}

/**
 * Decodes a Base32 or Hex TOTP secret into raw key bytes.
 */
export function decodeTotpSecret(secret: string): Buffer {
  if (typeof secret !== "string") {
    throw new Error("TOTP secret must be a string.");
  }

  const cleaned = secret.replace(/[\s-]+/g, "");
  if (cleaned.length === 0) {
    throw new Error("TOTP secret cannot be empty.");
  }

  let keyBytes: Buffer;

  if (cleaned.toLowerCase().startsWith("hex:")) {
    const hexBody = cleaned.slice(4);
    keyBytes = decodeHex(hexBody);
  } else if (isLikelyHexSecret(cleaned)) {
    keyBytes = decodeHex(cleaned);
  } else {
    keyBytes = decodeBase32(cleaned);
  }

  if (keyBytes.length < MIN_SECRET_BYTES) {
    throw new Error(
      `TOTP secret is too short (${keyBytes.length} bytes). Minimum required is ${MIN_SECRET_BYTES} bytes.`
    );
  }

  return keyBytes;
}

function normalizeOptions(options: TotpOptions) {
  const length = options.length ?? DEFAULT_TOTP_LENGTH;
  const stepSeconds = options.stepSeconds ?? DEFAULT_TOTP_STEP_SECONDS;
  const window = options.window ?? DEFAULT_TOTP_WINDOW;
  const format: TotpFormat = options.format ?? "numeric";
  const timestampMs = options.timestampMs ?? Date.now();

  if (!Number.isInteger(length) || length < MIN_CODE_LENGTH || length > MAX_CODE_LENGTH) {
    throw new Error(
      `Invalid TOTP code length: ${length}. Must be an integer between ${MIN_CODE_LENGTH} and ${MAX_CODE_LENGTH}.`
    );
  }

  validateStepSeconds(stepSeconds);
  validateTimestamp(timestampMs);

  if (!Number.isInteger(window) || window < 0 || window > 10) {
    throw new Error(
      `Invalid TOTP drift window: ${window}. Must be an integer between 0 and 10.`
    );
  }

  if (format !== "numeric" && format !== "alphanumeric") {
    throw new Error(`Invalid TOTP format: ${String(format)}.`);
  }

  return { length, stepSeconds, window, format, timestampMs };
}

function validateStepSeconds(stepSeconds: number): void {
  if (!Number.isInteger(stepSeconds) || stepSeconds <= 0) {
    throw new Error(`Invalid TOTP stepSeconds: ${stepSeconds}. Must be a positive integer.`);
  }
}

function validateTimestamp(timestampMs: number): void {
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new Error(`Invalid timestampMs: ${timestampMs}. Must be a non-negative finite number.`);
  }
}

function computeCounter(timestampMs: number, stepSeconds: number): bigint {
  const unixSeconds = Math.floor(timestampMs / 1000);
  return BigInt(Math.floor(unixSeconds / stepSeconds));
}

function deriveCodeFromCounter(
  secretKey: Buffer,
  counter: bigint,
  length: number,
  format: TotpFormat
): string {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);

  const hmac = createHmac("sha256", secretKey).update(counterBuf).digest();

  if (format === "alphanumeric") {
    return formatAlphanumericCode(hmac, length);
  }

  if (length <= 9) {
    // RFC 4226 / RFC 6238 dynamic truncation adapted for 32-byte HMAC-SHA256 digest
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    const mod = 10 ** length;
    return (binary % mod).toString(10).padStart(length, "0");
  }

  return formatExtendedNumericCode(secretKey, counterBuf, hmac, length);
}

function formatAlphanumericCode(hmac: Buffer, length: number): string {
  let result = "";
  for (let i = 0; i < length; i++) {
    const byte = hmac[i % hmac.length];
    result += ALPHANUMERIC_ALPHABET[byte & 0x1f];
  }
  return result;
}

function formatExtendedNumericCode(
  secretKey: Buffer,
  counterBuf: Buffer,
  initialHmac: Buffer,
  length: number
): string {
  let digits = "";
  let currentBlock = initialHmac;
  let round = 1;

  while (digits.length < length) {
    for (let i = 0; i < currentBlock.length && digits.length < length; i++) {
      const byte = currentBlock[i];
      // Rejection sampling (< 250) eliminates modulo bias for base-10 digits
      if (byte < 250) {
        digits += (byte % 10).toString(10);
      }
    }
    if (digits.length < length) {
      currentBlock = createHmac("sha256", secretKey)
        .update(counterBuf)
        .update(Buffer.from([round++]))
        .digest();
    }
  }

  return digits;
}

function isLikelyHexSecret(value: string): boolean {
  if (value.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(value)) {
    return false;
  }
  // A 32-byte hex secret is 64 chars (Base32 of 32 bytes is 52 or 56 chars),
  // or contains characters outside the RFC 4648 Base32 alphabet (0, 1, 8, 9, a-f).
  return value.length === 64 || /[0189a-f]/.test(value);
}

function decodeHex(hex: string): Buffer {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("Invalid hex TOTP secret.");
  }
  return Buffer.from(hex, "hex");
}

function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }

  return output;
}

function decodeBase32(input: string): Buffer {
  const normalized = input.toUpperCase().replace(/=+$/, "");
  if (normalized.length === 0) {
    throw new Error("Invalid Base32 TOTP secret.");
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < normalized.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(normalized[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character in TOTP secret at position ${i}.`);
    }

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}
