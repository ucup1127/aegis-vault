import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_TOTP_LENGTH,
  DEFAULT_TOTP_STEP_SECONDS,
  verifyTotpCode,
  type TotpFormat,
} from "../core/totp";
import { dispatchSecurityAlertAsync } from "./alerts";
import { createAuditLog, hasPriorLoginSuccessFromIp } from "./db";
import {
  DEMO_DEFAULT_PASSWORD,
  DEMO_DEFAULT_TOTP_SECRET,
  isDemoMode,
} from "./env";
import {
  checkLoginRateLimit,
  clearLoginRateLimit,
  recordFailedLoginAttempt,
} from "./rate-limit";
import { createSessionToken } from "./session";

export interface LoginAttemptInput {
  password: string;
  totpCode: string;
  ipAddress: string;
  userAgent: string;
  timestampMs?: number;
}

export type LoginAttemptResult =
  | {
      ok: true;
      status: 200;
      token: string;
    }
  | {
      ok: false;
      status: 401 | 429;
      error: string;
      retryAfterSeconds?: number;
    };

/**
 * Hashes a password with a random 16-byte salt using scrypt (N=16384, r=8, p=1).
 * Output format: `scrypt$<saltHex>$<derivedKeyHex>`.
 */
export function hashPassword(password: string): string {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Password cannot be empty.");
  }
  const saltHex = randomBytes(16).toString("hex");
  const derivedHex = scryptSync(password, saltHex, 64).toString("hex");
  return `scrypt$${saltHex}$${derivedHex}`;
}

/**
 * Verifies the primary vault password against `ADMIN_PASSWORD_HASH` in `.env`
 * using `crypto.scryptSync` and `crypto.timingSafeEqual`.
 * When `DEMO_MODE=true` and `ADMIN_PASSWORD_HASH` is unset, falls back to the
 * documented demo password.
 */
export function verifyAdminPassword(password: string): boolean {
  if (typeof password !== "string" || password.length === 0) {
    return false;
  }

  const configuredHash = process.env.ADMIN_PASSWORD_HASH?.trim();
  if (configuredHash) {
    return verifyScryptHash(password, configuredHash);
  }

  if (isDemoMode()) {
    const demoPassword =
      process.env.DEMO_ADMIN_PASSWORD?.trim() || DEMO_DEFAULT_PASSWORD;
    const candidateDigest = createHash("sha256").update(password, "utf8").digest();
    const expectedDigest = createHash("sha256")
      .update(demoPassword, "utf8")
      .digest();
    return timingSafeEqual(candidateDigest, expectedDigest);
  }

  return false;
}

function verifyScryptHash(password: string, storedHash: string): boolean {
  let saltHex: string;
  let expectedHex: string;

  if (storedHash.startsWith("scrypt$")) {
    const parts = storedHash.split("$");
    if (parts.length !== 3) {
      return false;
    }
    saltHex = parts[1];
    expectedHex = parts[2];
  } else if (storedHash.includes(":")) {
    const parts = storedHash.split(":");
    if (parts.length !== 2) {
      return false;
    }
    saltHex = parts[0];
    expectedHex = parts[1];
  } else {
    return false;
  }

  if (
    !/^[0-9a-f]+$/i.test(saltHex) ||
    !/^[0-9a-f]+$/i.test(expectedHex) ||
    expectedHex.length % 2 !== 0
  ) {
    return false;
  }

  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (expectedBuf.length === 0) {
    return false;
  }

  const derivedBuf = scryptSync(password, saltHex, expectedBuf.length);
  return timingSafeEqual(derivedBuf, expectedBuf);
}

/**
 * Verifies the custom HMAC-SHA256 rolling TOTP code using `src/core/totp.ts`.
 */
export function verifyAdminTotp(
  totpCode: string,
  timestampMs?: number
): boolean {
  if (typeof totpCode !== "string" || totpCode.trim().length === 0) {
    return false;
  }

  const configuredSecret = process.env.TOTP_SECRET?.trim();
  const secret =
    configuredSecret || (isDemoMode() ? DEMO_DEFAULT_TOTP_SECRET : "");

  if (!secret) {
    return false;
  }

  const stepSeconds = parsePositiveInt(
    process.env.TOTP_STEP_SECONDS,
    DEFAULT_TOTP_STEP_SECONDS
  );
  const length = parsePositiveInt(
    process.env.TOTP_CODE_LENGTH,
    DEFAULT_TOTP_LENGTH
  );
  const format: TotpFormat =
    process.env.TOTP_FORMAT?.toLowerCase() === "alphanumeric"
      ? "alphanumeric"
      : "numeric";

  return verifyTotpCode(secret, totpCode, {
    length,
    stepSeconds,
    window: 1,
    format,
    timestampMs,
  });
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

/**
 * Enforces rate-limiting, 2-factor authentication (password + TOTP), audit
 * logging, async Telegram intrusion/new-IP alerts, and issues a 10-minute JWT.
 */
export async function authenticateLogin(
  input: LoginAttemptInput
): Promise<LoginAttemptResult> {
  const { password, totpCode, ipAddress, userAgent, timestampMs } = input;

  const rateLimit = await checkLoginRateLimit(ipAddress);
  if (!rateLimit.allowed) {
    await createAuditLog({
      event: "RATE_LIMIT_LOCKOUT",
      ipAddress,
      userAgent,
      metadata: {
        failedAttempts: rateLimit.count,
        retryAfterSeconds: rateLimit.retryAfterSeconds,
      },
    });

    dispatchSecurityAlertAsync({
      kind: "RATE_LIMIT_LOCKOUT",
      ipAddress,
      userAgent,
      timestampIso: new Date().toISOString(),
      details: `Blocked after ${rateLimit.count} failed attempts`,
    });

    return {
      ok: false,
      status: 429,
      error: "Too many failed login attempts. Try again later.",
      retryAfterSeconds: rateLimit.retryAfterSeconds,
    };
  }

  const passwordValid = verifyAdminPassword(password);
  if (!passwordValid) {
    await recordFailedLoginAttempt(ipAddress);
    await createAuditLog({
      event: "LOGIN_FAILED_PASSWORD",
      ipAddress,
      userAgent,
    });
    return {
      ok: false,
      status: 401,
      error: "Invalid credentials.",
    };
  }

  const totpValid = verifyAdminTotp(totpCode, timestampMs);
  if (!totpValid) {
    await recordFailedLoginAttempt(ipAddress);
    await createAuditLog({
      event: "LOGIN_FAILED_TOTP",
      ipAddress,
      userAgent,
    });
    return {
      ok: false,
      status: 401,
      error: "Invalid credentials.",
    };
  }

  const knownIp = await hasPriorLoginSuccessFromIp(ipAddress);
  await clearLoginRateLimit(ipAddress);
  await createAuditLog({
    event: "LOGIN_SUCCESS",
    ipAddress,
    userAgent,
    metadata: {
      newIp: !knownIp,
      mode: isDemoMode() ? "demo" : "prod",
    },
  });

  if (!knownIp) {
    dispatchSecurityAlertAsync({
      kind: "NEW_IP_LOGIN",
      ipAddress,
      userAgent,
      timestampIso: new Date().toISOString(),
    });
  }

  const token = await createSessionToken();
  return {
    ok: true,
    status: 200,
    token,
  };
}
