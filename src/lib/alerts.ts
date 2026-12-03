export type SecurityAlertKind = "RATE_LIMIT_LOCKOUT" | "NEW_IP_LOGIN";

export interface SecurityAlertPayload {
  kind: SecurityAlertKind;
  ipAddress: string;
  userAgent: string;
  timestampIso: string;
  details?: string;
}

/**
 * Dispatches an asynchronous security alert to Telegram when
 * `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are configured.
 * Never throws or blocks authentication flows.
 */
export function dispatchSecurityAlertAsync(payload: SecurityAlertPayload): void {
  const botToken = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const chatId = process.env.TELEGRAM_CHAT_ID?.trim();

  if (!botToken || !chatId) {
    return;
  }

  const title =
    payload.kind === "RATE_LIMIT_LOCKOUT"
      ? "AEGIS VAULT // SECURITY LOCKOUT (HTTP 429)"
      : "AEGIS VAULT // LOGIN FROM NEW IP";

  const lines = [
    title,
    `IP: ${payload.ipAddress}`,
    `UA: ${payload.userAgent}`,
    `TIME: ${payload.timestampIso}`,
  ];
  if (payload.details) {
    lines.push(`DETAILS: ${payload.details}`);
  }

  const endpoint = `https://api.telegram.org/bot${botToken}/sendMessage`;

  void fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text: lines.join("\n"),
    }),
  }).catch(() => {
    // Non-blocking alert: ignore network errors to preserve vault availability.
  });
}
