import Redis from "ioredis";
import { isDemoMode } from "./env";

export const MAX_FAILED_LOGIN_ATTEMPTS = 3;
export const LOGIN_LOCKOUT_WINDOW_SECONDS = 15 * 60; // 15 minutes

export interface RateLimitCheckResult {
  allowed: boolean;
  count: number;
  remainingAttempts: number;
  retryAfterSeconds: number;
}

interface MemoryRateLimitEntry {
  count: number;
  expiresAtMs: number;
}

const globalForRateLimit = globalThis as unknown as {
  __aegisRedis?: Redis;
  __aegisDemoRateLimit?: Map<string, MemoryRateLimitEntry>;
};

function getMemoryStore(): Map<string, MemoryRateLimitEntry> {
  if (!globalForRateLimit.__aegisDemoRateLimit) {
    globalForRateLimit.__aegisDemoRateLimit = new Map<string, MemoryRateLimitEntry>();
  }
  return globalForRateLimit.__aegisDemoRateLimit;
}

export function resetDemoRateLimitStore(): void {
  globalForRateLimit.__aegisDemoRateLimit = new Map<string, MemoryRateLimitEntry>();
}

function getRedisClient(): Redis {
  if (!globalForRateLimit.__aegisRedis) {
    const redisUrl = process.env.REDIS_URL?.trim() || "redis://localhost:6379";
    globalForRateLimit.__aegisRedis = new Redis(redisUrl, {
      lazyConnect: true,
      maxRetriesPerRequest: 2,
    });
  }
  return globalForRateLimit.__aegisRedis;
}

function makeKey(ipAddress: string): string {
  return `aegis:rl:login:${ipAddress}`;
}

export async function checkLoginRateLimit(
  ipAddress: string,
  nowMs: number = Date.now()
): Promise<RateLimitCheckResult> {
  const key = makeKey(ipAddress);

  if (isDemoMode()) {
    const store = getMemoryStore();
    const entry = store.get(key);

    if (!entry || entry.expiresAtMs <= nowMs) {
      if (entry) store.delete(key);
      return {
        allowed: true,
        count: 0,
        remainingAttempts: MAX_FAILED_LOGIN_ATTEMPTS,
        retryAfterSeconds: 0,
      };
    }

    const remainingAttempts = Math.max(0, MAX_FAILED_LOGIN_ATTEMPTS - entry.count);
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((entry.expiresAtMs - nowMs) / 1000)
    );

    return {
      allowed: entry.count < MAX_FAILED_LOGIN_ATTEMPTS,
      count: entry.count,
      remainingAttempts,
      retryAfterSeconds: entry.count >= MAX_FAILED_LOGIN_ATTEMPTS ? retryAfterSeconds : 0,
    };
  }

  const redis = getRedisClient();
  const [rawCount, rawTtl] = await Promise.all([
    redis.get(key),
    redis.ttl(key),
  ]);

  const count = rawCount ? Number.parseInt(rawCount, 10) || 0 : 0;
  const ttl = rawTtl > 0 ? rawTtl : LOGIN_LOCKOUT_WINDOW_SECONDS;
  const remainingAttempts = Math.max(0, MAX_FAILED_LOGIN_ATTEMPTS - count);

  return {
    allowed: count < MAX_FAILED_LOGIN_ATTEMPTS,
    count,
    remainingAttempts,
    retryAfterSeconds: count >= MAX_FAILED_LOGIN_ATTEMPTS ? ttl : 0,
  };
}

export async function recordFailedLoginAttempt(
  ipAddress: string,
  nowMs: number = Date.now()
): Promise<RateLimitCheckResult> {
  const key = makeKey(ipAddress);

  if (isDemoMode()) {
    const store = getMemoryStore();
    const existing = store.get(key);

    let entry: MemoryRateLimitEntry;
    if (!existing || existing.expiresAtMs <= nowMs) {
      entry = {
        count: 1,
        expiresAtMs: nowMs + LOGIN_LOCKOUT_WINDOW_SECONDS * 1000,
      };
    } else {
      entry = {
        count: existing.count + 1,
        expiresAtMs: existing.expiresAtMs,
      };
    }

    store.set(key, entry);
    const remainingAttempts = Math.max(0, MAX_FAILED_LOGIN_ATTEMPTS - entry.count);
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((entry.expiresAtMs - nowMs) / 1000)
    );

    return {
      allowed: entry.count < MAX_FAILED_LOGIN_ATTEMPTS,
      count: entry.count,
      remainingAttempts,
      retryAfterSeconds,
    };
  }

  const redis = getRedisClient();
  const count = await redis.incr(key);
  if (count === 1) {
    await redis.expire(key, LOGIN_LOCKOUT_WINDOW_SECONDS);
  }
  const ttl = await redis.ttl(key);
  const retryAfterSeconds = ttl > 0 ? ttl : LOGIN_LOCKOUT_WINDOW_SECONDS;

  return {
    allowed: count < MAX_FAILED_LOGIN_ATTEMPTS,
    count,
    remainingAttempts: Math.max(0, MAX_FAILED_LOGIN_ATTEMPTS - count),
    retryAfterSeconds,
  };
}

export async function clearLoginRateLimit(ipAddress: string): Promise<void> {
  const key = makeKey(ipAddress);

  if (isDemoMode()) {
    getMemoryStore().delete(key);
    return;
  }

  await getRedisClient().del(key);
}
