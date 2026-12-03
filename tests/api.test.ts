import fs from "node:fs";
import path from "node:path";
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  decryptBlob,
  decryptText,
  encryptBlob,
  encryptText,
} from "../src/core/client-crypto";
import { generateTotpCode, generateTotpSecret } from "../src/core/totp";
import { middleware } from "../src/middleware";
import { POST as loginPost } from "../src/app/api/auth/login/route";
import { POST as logoutPost } from "../src/app/api/auth/logout/route";
import {
  GET as listDocumentsGet,
  MAX_ENCRYPTED_FILE_BYTES,
  POST as uploadDocumentPost,
} from "../src/app/api/vault/documents/route";
import { DELETE as deleteDocumentDelete } from "../src/app/api/vault/documents/[id]/route";
import { GET as downloadDocumentGet } from "../src/app/api/vault/documents/[id]/download/route";
import { hashPassword } from "../src/lib/auth";
import { listRecentAuditLogs, resetDemoDb } from "../src/lib/db";
import {
  DEMO_DEFAULT_PASSWORD,
  DEMO_DEFAULT_TOTP_SECRET,
} from "../src/lib/env";
import { resetDemoRateLimitStore } from "../src/lib/rate-limit";
import { createSessionToken, SESSION_COOKIE_NAME } from "../src/lib/session";
import {
  deleteEncryptedBlob,
  generateSafeStorageFilename,
  readEncryptedBlobStream,
  resetDemoBlobStore,
  resolveSafeBlobPath,
  saveEncryptedBlob,
} from "../src/lib/storage";

function extractCookieValue(setCookieHeader: string | null, name: string): string {
  if (!setCookieHeader) return "";
  const match = new RegExp(`${name}=([^;]+)`).exec(setCookieHeader);
  return match ? decodeURIComponent(match[1]) : "";
}

async function streamToArrayBuffer(stream: ReadableStream<Uint8Array>): Promise<ArrayBuffer> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalLength = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      totalLength += value.byteLength;
    }
  }

  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined.buffer;
}

describe("Vault Backend API, Auth 2FA, Rate-Limiting & Blob Lifecycle", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    process.env = { ...originalEnv };
    process.env.DEMO_MODE = "true";
    process.env.SESSION_SECRET =
      "test-session-secret-with-more-than-32-characters-123456";
    resetDemoDb();
    resetDemoRateLimitStore();
    resetDemoBlobStore();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    process.env = { ...originalEnv };
  });

  it("authenticates with valid password + TOTP and issues strict 10-minute HttpOnly cookie", async () => {
    const secret = generateTotpSecret("base32");
    process.env.TOTP_SECRET = secret;
    process.env.ADMIN_PASSWORD_HASH = hashPassword("VaultMaster!99");
    process.env.TELEGRAM_BOT_TOKEN = "test-bot-token";
    process.env.TELEGRAM_CHAT_ID = "123456";

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));

    const validTotp = generateTotpCode(secret);
    const req = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": "203.0.113.10",
        "user-agent": "Vitest-Client/1.0",
      },
      body: JSON.stringify({
        password: "VaultMaster!99",
        totpCode: validTotp,
      }),
    });

    const res = await loginPost(req);
    expect(res.status).toBe(200);

    const body = (await res.json()) as { authenticated: boolean; expiresInSeconds: number };
    expect(body.authenticated).toBe(true);
    expect(body.expiresInSeconds).toBe(600);

    const setCookie = res.headers.get("set-cookie");
    expect(setCookie).toContain(`${SESSION_COOKIE_NAME}=`);
    expect(setCookie?.toLowerCase()).toContain("httponly");
    expect(setCookie?.toLowerCase()).toContain("samesite=strict");
    expect(setCookie?.toLowerCase()).toContain("max-age=600");

    const logs = await listRecentAuditLogs(10);
    expect(logs[0]?.event).toBe("LOGIN_SUCCESS");
    expect(logs[0]?.ipAddress).toBe("203.0.113.10");

    // Telegram new-IP alert dispatched asynchronously
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy.mock.calls[0]?.[0]).toContain("api.telegram.org/bottest-bot-token/sendMessage");
  });

  it("supports DEMO_MODE standard credentials when hashes/secrets are unset", async () => {
    delete process.env.ADMIN_PASSWORD_HASH;
    delete process.env.TOTP_SECRET;

    const demoCode = generateTotpCode(DEMO_DEFAULT_TOTP_SECRET);
    const req = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password: DEMO_DEFAULT_PASSWORD,
        totpCode: demoCode,
      }),
    });

    const res = await loginPost(req);
    expect(res.status).toBe(200);
  });

  it("locks out IP with HTTP 429 on 4th attempt after 3 failed logins and records RATE_LIMIT_LOCKOUT", async () => {
    const secret = generateTotpSecret("base32");
    process.env.TOTP_SECRET = secret;
    process.env.ADMIN_PASSWORD_HASH = hashPassword("CorrectPassword#1");
    process.env.TELEGRAM_BOT_TOKEN = "test-bot-token";
    process.env.TELEGRAM_CHAT_ID = "999999";

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));

    const attackerIp = "198.51.100.77";

    // Attempt 1 & 2: wrong password
    for (let i = 0; i < 2; i++) {
      const res = await loginPost(
        new Request("http://localhost:3000/api/auth/login", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-forwarded-for": attackerIp,
          },
          body: JSON.stringify({ password: "WrongPassword", totpCode: "00000000" }),
        })
      );
      expect(res.status).toBe(401);
    }

    // Attempt 3: valid password, wrong TOTP
    const attempt3 = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-forwarded-for": attackerIp,
        },
        body: JSON.stringify({ password: "CorrectPassword#1", totpCode: "00000000" }),
      })
    );
    expect(attempt3.status).toBe(401);

    // Attempt 4: even with valid credentials, IP is locked out -> HTTP 429
    const validTotp = generateTotpCode(secret);
    const attempt4 = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-forwarded-for": attackerIp,
        },
        body: JSON.stringify({ password: "CorrectPassword#1", totpCode: validTotp }),
      })
    );
    expect(attempt4.status).toBe(429);
    expect(Number(attempt4.headers.get("retry-after"))).toBeGreaterThan(0);

    // Different IP can still authenticate cleanly
    const otherIpAttempt = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-forwarded-for": "198.51.100.88",
        },
        body: JSON.stringify({ password: "CorrectPassword#1", totpCode: validTotp }),
      })
    );
    expect(otherIpAttempt.status).toBe(200);

    const logs = await listRecentAuditLogs(10);
    const events = logs.map((l) => l.event);
    expect(events).toContain("LOGIN_FAILED_PASSWORD");
    expect(events).toContain("LOGIN_FAILED_TOTP");
    expect(events).toContain("RATE_LIMIT_LOCKOUT");
    expect(fetchSpy).toHaveBeenCalled();
  });

  it("blocks unauthenticated /api/vault/* requests in middleware and route handlers", async () => {
    const unauthNextReq = new NextRequest("http://localhost:3000/api/vault/documents");
    const mwRejected = await middleware(unauthNextReq);
    expect(mwRejected.status).toBe(401);

    const badCookieReq = new NextRequest("http://localhost:3000/api/vault/documents", {
      headers: { cookie: `${SESSION_COOKIE_NAME}=tampered.jwt.token` },
    });
    const mwBadCookie = await middleware(badCookieReq);
    expect(mwBadCookie.status).toBe(401);

    const validToken = await createSessionToken();
    const validNextReq = new NextRequest("http://localhost:3000/api/vault/documents", {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${validToken}` },
    });
    const mwPassed = await middleware(validNextReq);
    expect(mwPassed.status).toBe(200);

    const directUnauth = await listDocumentsGet(
      new Request("http://localhost:3000/api/vault/documents")
    );
    expect(directUnauth.status).toBe(401);
  });

  it("completes encrypted upload -> list -> download -> client decrypt -> delete lifecycle", async () => {
    // 1. Authenticate
    const secret = generateTotpSecret("base32");
    process.env.TOTP_SECRET = secret;
    process.env.ADMIN_PASSWORD_HASH = hashPassword("ZeroKnowledgePass!");

    const loginRes = await loginPost(
      new Request("http://localhost:3000/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password: "ZeroKnowledgePass!",
          totpCode: generateTotpCode(secret),
        }),
      })
    );
    expect(loginRes.status).toBe(200);

    const sessionToken = extractCookieValue(
      loginRes.headers.get("set-cookie"),
      SESSION_COOKIE_NAME
    );
    const cookieHeader = `${SESSION_COOKIE_NAME}=${sessionToken}`;

    // 2. Encrypt title + binary file purely on client side
    const clientPassphrase = "user-only-master-passphrase";
    const originalTitle = "KTP_Luthfi_2026.jpg";
    const originalBinary = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8]);

    const encryptedTitleBuf = await encryptText(originalTitle, clientPassphrase);
    const encryptedTitleB64 = Buffer.from(encryptedTitleBuf).toString("base64");
    const encryptedFileBuf = await encryptBlob(originalBinary.buffer, clientPassphrase);

    // 3. Upload encrypted blob
    const formData = new FormData();
    formData.append(
      "file",
      new Blob([encryptedFileBuf], { type: "application/octet-stream" }),
      "opaque-upload.enc"
    );
    formData.append("encryptedTitle", encryptedTitleB64);
    formData.append("category", "IDENTITY");
    formData.append("mimeType", "image/jpeg");
    formData.append("expiresAt", "2030-01-01T00:00:00.000Z");

    const uploadRes = await uploadDocumentPost(
      new Request("http://localhost:3000/api/vault/documents", {
        method: "POST",
        headers: { cookie: cookieHeader },
        body: formData,
      })
    );
    expect(uploadRes.status).toBe(201);

    const uploadJson = (await uploadRes.json()) as {
      document: {
        id: string;
        encryptedTitle: string;
        category: string;
        mimeType: string;
        fileSize: number;
      };
    };
    const docId = uploadJson.document.id;
    expect(uploadJson.document.encryptedTitle).toBe(encryptedTitleB64);
    expect(uploadJson.document.category).toBe("IDENTITY");
    expect(uploadJson.document.fileSize).toBe(encryptedFileBuf.byteLength);

    // 4. List documents and recent 10 audit logs
    const listRes = await listDocumentsGet(
      new Request("http://localhost:3000/api/vault/documents", {
        method: "GET",
        headers: { cookie: cookieHeader },
      })
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      documents: Array<{ id: string; encryptedTitle: string }>;
      auditLogs: Array<{ event: string }>;
    };
    expect(listJson.documents).toHaveLength(1);
    expect(listJson.documents[0]?.id).toBe(docId);

    const decodedTitle = await decryptText(
      Uint8Array.from(Buffer.from(listJson.documents[0].encryptedTitle, "base64")).buffer,
      clientPassphrase
    );
    expect(decodedTitle).toBe(originalTitle);
    expect(listJson.auditLogs.map((l) => l.event)).toContain("DOC_UPLOAD");

    // 5. Download raw encrypted stream and decrypt back to original bytes
    const downloadRes = await downloadDocumentGet(
      new Request(`http://localhost:3000/api/vault/documents/${docId}/download`, {
        method: "GET",
        headers: { cookie: cookieHeader },
      }),
      { params: Promise.resolve({ id: docId }) }
    );
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers.get("content-type")).toBe("application/octet-stream");

    const downloadedEncrypted = await downloadRes.arrayBuffer();
    const decryptedBytes = new Uint8Array(
      await decryptBlob(downloadedEncrypted, clientPassphrase)
    );
    expect(Buffer.from(decryptedBytes).equals(Buffer.from(originalBinary))).toBe(true);

    // 6. Delete document & verify physical/logical removal + DOC_DELETE audit log
    const deleteRes = await deleteDocumentDelete(
      new Request(`http://localhost:3000/api/vault/documents/${docId}`, {
        method: "DELETE",
        headers: { cookie: cookieHeader },
      }),
      { params: Promise.resolve({ id: docId }) }
    );
    expect(deleteRes.status).toBe(200);

    const downloadAfterDelete = await downloadDocumentGet(
      new Request(`http://localhost:3000/api/vault/documents/${docId}/download`, {
        method: "GET",
        headers: { cookie: cookieHeader },
      }),
      { params: Promise.resolve({ id: docId }) }
    );
    expect(downloadAfterDelete.status).toBe(404);

    const postDeleteList = await listDocumentsGet(
      new Request("http://localhost:3000/api/vault/documents", {
        method: "GET",
        headers: { cookie: cookieHeader },
      })
    );
    const postDeleteJson = (await postDeleteList.json()) as {
      documents: Array<{ id: string }>;
      auditLogs: Array<{ event: string }>;
    };
    expect(postDeleteJson.documents).toHaveLength(0);
    expect(postDeleteJson.auditLogs.map((l) => l.event)).toEqual(
      expect.arrayContaining(["DOC_DELETE", "DOC_DOWNLOAD", "DOC_UPLOAD", "LOGIN_SUCCESS"])
    );

    // 7. Logout clears cookie
    const logoutRes = await logoutPost();
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  it("enforces path traversal protection and 15MB upload limit", async () => {
    expect(() => resolveSafeBlobPath("../secret.txt")).toThrow();
    expect(() => resolveSafeBlobPath("..\\..\\etc\\passwd")).toThrow();
    expect(() => resolveSafeBlobPath("not-a-uuid.enc")).toThrow();

    // Test local disk storage mode save -> stream -> delete
    process.env.DEMO_MODE = "false";
    const filename = generateSafeStorageFilename();
    const payload = new Uint8Array([10, 20, 30, 40]);
    await saveEncryptedBlob(filename, payload);

    const diskPath = path.resolve(process.cwd(), "storage", "blobs", filename);
    expect(fs.existsSync(diskPath)).toBe(true);

    const stream = await readEncryptedBlobStream(filename);
    const readBack = new Uint8Array(await streamToArrayBuffer(stream));
    expect(Buffer.from(readBack).equals(Buffer.from(payload))).toBe(true);

    await deleteEncryptedBlob(filename);
    expect(fs.existsSync(diskPath)).toBe(false);

    // Switch back to demo mode to verify 15MB limit on upload route
    process.env.DEMO_MODE = "true";
    const validToken = await createSessionToken();
    const oversized = new Uint8Array(MAX_ENCRYPTED_FILE_BYTES + 1);
    const formData = new FormData();
    formData.append("file", new Blob([oversized]), "too-large.enc");
    formData.append("encryptedTitle", "dGVzdA==");
    formData.append("category", "OTHER");
    formData.append("mimeType", "application/octet-stream");

    const res = await uploadDocumentPost(
      new Request("http://localhost:3000/api/vault/documents", {
        method: "POST",
        headers: { cookie: `${SESSION_COOKIE_NAME}=${validToken}` },
        body: formData,
      })
    );
    expect(res.status).toBe(413);
  });
});
