import { describe, expect, it } from "vitest";
import {
  decodeTotpSecret,
  generateTotpCode,
  generateTotpSecret,
  getTotpRemainingSeconds,
  verifyTotpCode,
  verifyTotpCodeDetailed,
} from "../src/core/totp";
import { generateClientTotpCode } from "../src/core/client-totp";
import {
  PBKDF2_ITERATIONS,
  SALT_BYTE_LENGTH,
  IV_BYTE_LENGTH,
  GCM_TAG_BYTE_LENGTH,
  decryptBlob,
  decryptText,
  deriveKey,
  encryptBlob,
  encryptText,
} from "../src/core/client-crypto";

describe("TOTP Rolling Code Engine (HMAC-SHA256)", () => {
  it("generates unique 32-byte secrets in Base32 and Hex encodings", () => {
    const base32A = generateTotpSecret("base32");
    const base32B = generateTotpSecret("base32");
    const hexSecret = generateTotpSecret("hex");

    expect(base32A).not.toBe(base32B);
    expect(decodeTotpSecret(base32A).byteLength).toBe(32);
    expect(decodeTotpSecret(hexSecret).byteLength).toBe(32);
    expect(hexSecret).toMatch(/^[0-9a-f]{64}$/);
  });

  it("generates and validates a legitimate 8-character TOTP code with default 60s step", () => {
    const secret = generateTotpSecret("base32");
    const fixedTimeMs = 1_700_000_040_000;

    const code = generateTotpCode(secret, { timestampMs: fixedTimeMs });
    expect(code).toMatch(/^\d{8}$/);

    const result = verifyTotpCodeDetailed(secret, code, { timestampMs: fixedTimeMs });
    expect(result.valid).toBe(true);
    expect(result.delta).toBe(0);
    expect(verifyTotpCode(secret, code, { timestampMs: fixedTimeMs })).toBe(true);
  });

  it("supports custom code length, custom step interval, and alphanumeric format", () => {
    const secret = generateTotpSecret("hex");
    const fixedTimeMs = 1_700_000_120_000;

    const alphaCode = generateTotpCode(secret, {
      length: 10,
      stepSeconds: 30,
      format: "alphanumeric",
      timestampMs: fixedTimeMs,
    });

    expect(alphaCode).toHaveLength(10);
    expect(alphaCode).toMatch(/^[2-9A-HJ-NP-Z]{10}$/);

    // Case-insensitive acceptance for alphanumeric codes
    expect(
      verifyTotpCode(secret, alphaCode.toLowerCase(), {
        length: 10,
        stepSeconds: 30,
        format: "alphanumeric",
        timestampMs: fixedTimeMs,
      })
    ).toBe(true);
  });

  it("accepts codes within clock drift window = 1 (-1 and +1 steps) and rejects codes outside window", () => {
    const secret = generateTotpSecret("base32");
    const stepSeconds = 60;
    const baseTimeMs = 1_700_000_100_000;

    const prevStepCode = generateTotpCode(secret, {
      stepSeconds,
      timestampMs: baseTimeMs - stepSeconds * 1000,
    });
    const nextStepCode = generateTotpCode(secret, {
      stepSeconds,
      timestampMs: baseTimeMs + stepSeconds * 1000,
    });
    const expiredTwoStepsAgo = generateTotpCode(secret, {
      stepSeconds,
      timestampMs: baseTimeMs - 2 * stepSeconds * 1000,
    });
    const futureTwoStepsAhead = generateTotpCode(secret, {
      stepSeconds,
      timestampMs: baseTimeMs + 2 * stepSeconds * 1000,
    });

    const prevResult = verifyTotpCodeDetailed(secret, prevStepCode, {
      stepSeconds,
      window: 1,
      timestampMs: baseTimeMs,
    });
    expect(prevResult.valid).toBe(true);
    expect(prevResult.delta).toBe(-1);

    const nextResult = verifyTotpCodeDetailed(secret, nextStepCode, {
      stepSeconds,
      window: 1,
      timestampMs: baseTimeMs,
    });
    expect(nextResult.valid).toBe(true);
    expect(nextResult.delta).toBe(1);

    expect(
      verifyTotpCode(secret, expiredTwoStepsAgo, {
        stepSeconds,
        window: 1,
        timestampMs: baseTimeMs,
      })
    ).toBe(false);

    expect(
      verifyTotpCode(secret, futureTwoStepsAhead, {
        stepSeconds,
        window: 1,
        timestampMs: baseTimeMs,
      })
    ).toBe(false);
  });

  it("rejects incorrect codes and malformed lengths cleanly", () => {
    const secret = generateTotpSecret("base32");
    const fixedTimeMs = 1_700_000_000_000;
    const validCode = generateTotpCode(secret, { timestampMs: fixedTimeMs });

    // Flip the last digit deterministically
    const lastDigit = Number(validCode[validCode.length - 1]);
    const wrongCode = validCode.slice(0, -1) + String((lastDigit + 1) % 10);

    expect(verifyTotpCode(secret, wrongCode, { timestampMs: fixedTimeMs })).toBe(false);
    expect(verifyTotpCode(secret, "123", { timestampMs: fixedTimeMs })).toBe(false);
    expect(verifyTotpCode(secret, "", { timestampMs: fixedTimeMs })).toBe(false);
    expect(verifyTotpCode(secret, "123456789012", { timestampMs: fixedTimeMs })).toBe(false);
  });

  it("computes remaining seconds accurately within an interval", () => {
    // 1_700_000_040 is divisible by 60 -> start of interval (60s remaining)
    expect(getTotpRemainingSeconds(60, 1_700_000_040_000)).toBe(60);
    // 40s elapsed into the interval -> 20s remaining
    expect(getTotpRemainingSeconds(60, 1_700_000_040_000 + 40_000)).toBe(20);
  });

  it("matches browser Web Crypto TOTP output byte-for-byte with server TOTP engine", async () => {
    const secret = generateTotpSecret("base32");
    const fixedTimeMs = 1_700_000_095_000;
    const serverCode = generateTotpCode(secret, { timestampMs: fixedTimeMs });
    const clientCode = await generateClientTotpCode(secret, 8, 60, fixedTimeMs);
    expect(clientCode).toBe(serverCode);
  });
});

describe("Client-Side Zero-Knowledge Crypto (PBKDF2 + AES-256-GCM)", () => {
  const passphrase = "correct-horse-battery-staple-!@#";

  it("derives an AES-256-GCM key using PBKDF2 with 310,000 iterations", async () => {
    expect(PBKDF2_ITERATIONS).toBeGreaterThanOrEqual(310_000);

    const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTE_LENGTH));
    const key = await deriveKey(passphrase, salt);

    expect(key.type).toBe("secret");
    expect(key.extractable).toBe(false);
    expect(key.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    expect(key.usages).toContain("encrypt");
    expect(key.usages).toContain("decrypt");
  });

  it("encrypts and decrypts binary data returning 100% identical bytes", async () => {
    const original = new Uint8Array(4096);
    for (let i = 0; i < original.length; i++) {
      original[i] = (i * 31 + 7) & 0xff;
    }

    const encrypted = await encryptBlob(original.buffer, passphrase);
    expect(encrypted.byteLength).toBe(
      SALT_BYTE_LENGTH + IV_BYTE_LENGTH + original.byteLength + GCM_TAG_BYTE_LENGTH
    );

    const decrypted = await decryptBlob(encrypted, passphrase);
    const decryptedBytes = new Uint8Array(decrypted);

    expect(decryptedBytes.byteLength).toBe(original.byteLength);
    expect(Buffer.from(decryptedBytes).equals(Buffer.from(original))).toBe(true);
  });

  it("handles empty binary payloads cleanly", async () => {
    const empty = new Uint8Array(0).buffer;
    const encrypted = await encryptBlob(empty, passphrase);
    const decrypted = await decryptBlob(encrypted, passphrase);

    expect(decrypted.byteLength).toBe(0);
  });

  it("generates fresh random salt and IV on every encryption call", async () => {
    const payload = new TextEncoder().encode("identical-secret-payload").buffer;

    const pkg1 = new Uint8Array(await encryptBlob(payload, passphrase));
    const pkg2 = new Uint8Array(await encryptBlob(payload, passphrase));

    const salt1 = pkg1.slice(0, SALT_BYTE_LENGTH);
    const salt2 = pkg2.slice(0, SALT_BYTE_LENGTH);
    const iv1 = pkg1.slice(SALT_BYTE_LENGTH, SALT_BYTE_LENGTH + IV_BYTE_LENGTH);
    const iv2 = pkg2.slice(SALT_BYTE_LENGTH, SALT_BYTE_LENGTH + IV_BYTE_LENGTH);

    expect(Buffer.from(salt1).equals(Buffer.from(salt2))).toBe(false);
    expect(Buffer.from(iv1).equals(Buffer.from(iv2))).toBe(false);
    expect(Buffer.from(pkg1).equals(Buffer.from(pkg2))).toBe(false);
  });

  it("fails decryption when passphrase is incorrect", async () => {
    const payload = new TextEncoder().encode("top-secret-vault-entry").buffer;
    const encrypted = await encryptBlob(payload, passphrase);

    await expect(decryptBlob(encrypted, "wrong-passphrase")).rejects.toThrow();
  });

  it("fails GCM integrity verification if 1 byte of ciphertext or tag is modified", async () => {
    const payload = new TextEncoder().encode("integrity-protected-binary-blob").buffer;
    const encrypted = await encryptBlob(payload, passphrase);

    // Flip 1 bit in the ciphertext region (right after 16B salt + 12B iv)
    const tamperedCiphertext = new Uint8Array(encrypted.slice(0));
    tamperedCiphertext[SALT_BYTE_LENGTH + IV_BYTE_LENGTH] ^= 0x01;
    await expect(decryptBlob(tamperedCiphertext.buffer, passphrase)).rejects.toThrow();

    // Flip 1 bit in the trailing GCM authentication tag
    const tamperedTag = new Uint8Array(encrypted.slice(0));
    tamperedTag[tamperedTag.length - 1] ^= 0x80;
    await expect(decryptBlob(tamperedTag.buffer, passphrase)).rejects.toThrow();

    // Flip 1 bit in the IV header
    const tamperedIv = new Uint8Array(encrypted.slice(0));
    tamperedIv[SALT_BYTE_LENGTH] ^= 0x01;
    await expect(decryptBlob(tamperedIv.buffer, passphrase)).rejects.toThrow();
  });

  it("encrypts and decrypts UTF-8 text via convenience wrappers", async () => {
    const secretNote = "Aegis Vault // Kunci Rahasia: αβγ 🔐";
    const encrypted = await encryptText(secretNote, passphrase);
    const decrypted = await decryptText(encrypted, passphrase);

    expect(decrypted).toBe(secretNote);
  });
});
