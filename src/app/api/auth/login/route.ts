import { NextResponse } from "next/server";
import { authenticateLogin } from "@/lib/auth";
import { getRequestClientInfo } from "@/lib/env";
import { getSessionCookieOptions } from "@/lib/session";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON payload." },
      { status: 400 }
    );
  }

  if (!body || typeof body !== "object") {
    return NextResponse.json(
      { error: "Request body must be a JSON object." },
      { status: 400 }
    );
  }

  const { password, totpCode } = body as {
    password?: unknown;
    totpCode?: unknown;
  };

  if (typeof password !== "string" || typeof totpCode !== "string") {
    return NextResponse.json(
      { error: "Both password and totpCode are required." },
      { status: 400 }
    );
  }

  const { ipAddress, userAgent } = getRequestClientInfo(request);
  const result = await authenticateLogin({
    password,
    totpCode,
    ipAddress,
    userAgent,
  });

  if (!result.ok) {
    const headers: HeadersInit = {};
    if (result.status === 429 && result.retryAfterSeconds !== undefined) {
      headers["Retry-After"] = String(result.retryAfterSeconds);
    }
    return NextResponse.json(
      { error: result.error },
      { status: result.status, headers }
    );
  }

  const response = NextResponse.json(
    { authenticated: true, expiresInSeconds: 600 },
    { status: 200 }
  );

  const cookieOptions = getSessionCookieOptions();
  response.cookies.set(cookieOptions.name, result.token, {
    httpOnly: cookieOptions.httpOnly,
    secure: cookieOptions.secure,
    sameSite: cookieOptions.sameSite,
    path: cookieOptions.path,
    maxAge: cookieOptions.maxAge,
  });

  return response;
}
