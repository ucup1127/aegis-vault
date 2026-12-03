export const DEMO_DEFAULT_PASSWORD = "aegis-demo-2026";
export const DEMO_DEFAULT_TOTP_SECRET =
  "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const DEMO_DEFAULT_SESSION_SECRET =
  "aegis-vault-demo-session-secret-do-not-use-in-production-32bytes";

export function isDemoMode(): boolean {
  return process.env.DEMO_MODE === "true";
}

export function getSessionSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length >= 32) {
    return configured;
  }
  if (isDemoMode()) {
    return configured || DEMO_DEFAULT_SESSION_SECRET;
  }
  throw new Error(
    "SESSION_SECRET must be configured with at least 32 characters in non-demo mode."
  );
}

export function getRequestClientInfo(request: Request): {
  ipAddress: string;
  userAgent: string;
} {
  const forwarded = request.headers.get("x-forwarded-for");
  const realIp = request.headers.get("x-real-ip");
  const rawIp = forwarded ? forwarded.split(",")[0]?.trim() : realIp?.trim();
  const ipAddress = rawIp && rawIp.length > 0 ? rawIp.slice(0, 128) : "127.0.0.1";
  const userAgent = (request.headers.get("user-agent") ?? "unknown").slice(0, 512);
  return { ipAddress, userAgent };
}
