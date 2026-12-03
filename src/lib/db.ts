import { PrismaClient, type Prisma } from "@prisma/client";
import { randomUUID } from "node:crypto";
import { isDemoMode } from "./env";

export interface VaultDocumentRecord {
  id: string;
  encryptedTitle: string;
  category: string;
  mimeType: string;
  fileSize: number;
  storagePath: string;
  expiresAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface VaultAuditLogRecord {
  id: string;
  event: string;
  ipAddress: string;
  userAgent: string;
  metadata: Record<string, unknown> | null;
  documentId: string | null;
  createdAt: Date;
}

export type AuditEventType =
  | "LOGIN_SUCCESS"
  | "LOGIN_FAILED_PASSWORD"
  | "LOGIN_FAILED_TOTP"
  | "RATE_LIMIT_LOCKOUT"
  | "DOC_UPLOAD"
  | "DOC_DOWNLOAD"
  | "DOC_DELETE";

interface DemoMemoryDb {
  documents: VaultDocumentRecord[];
  auditLogs: VaultAuditLogRecord[];
}

const globalForDb = globalThis as unknown as {
  __aegisPrisma?: PrismaClient;
  __aegisDemoDb?: DemoMemoryDb;
};

export function getPrismaClient(): PrismaClient {
  if (!globalForDb.__aegisPrisma) {
    globalForDb.__aegisPrisma = new PrismaClient();
  }
  return globalForDb.__aegisPrisma;
}

function getDemoDb(): DemoMemoryDb {
  if (!globalForDb.__aegisDemoDb) {
    globalForDb.__aegisDemoDb = {
      documents: [],
      auditLogs: [],
    };
  }
  return globalForDb.__aegisDemoDb;
}

export function resetDemoDb(): void {
  globalForDb.__aegisDemoDb = {
    documents: [],
    auditLogs: [],
  };
}

export async function listDocuments(): Promise<VaultDocumentRecord[]> {
  if (isDemoMode()) {
    return [...getDemoDb().documents].sort(
      (a, b) => b.createdAt.getTime() - a.createdAt.getTime()
    );
  }

  return getPrismaClient().document.findMany({
    orderBy: { createdAt: "desc" },
  });
}

export async function findDocumentById(
  id: string
): Promise<VaultDocumentRecord | null> {
  if (isDemoMode()) {
    return getDemoDb().documents.find((doc) => doc.id === id) ?? null;
  }

  return getPrismaClient().document.findUnique({
    where: { id },
  });
}

export async function createDocumentRecord(input: {
  encryptedTitle: string;
  category: string;
  mimeType: string;
  fileSize: number;
  storagePath: string;
  expiresAt: Date | null;
}): Promise<VaultDocumentRecord> {
  if (isDemoMode()) {
    const now = new Date();
    const record: VaultDocumentRecord = {
      id: randomUUID(),
      encryptedTitle: input.encryptedTitle,
      category: input.category,
      mimeType: input.mimeType,
      fileSize: input.fileSize,
      storagePath: input.storagePath,
      expiresAt: input.expiresAt,
      createdAt: now,
      updatedAt: now,
    };
    getDemoDb().documents.push(record);
    return record;
  }

  return getPrismaClient().document.create({
    data: {
      encryptedTitle: input.encryptedTitle,
      category: input.category,
      mimeType: input.mimeType,
      fileSize: input.fileSize,
      storagePath: input.storagePath,
      expiresAt: input.expiresAt,
    },
  });
}

export async function deleteDocumentRecord(id: string): Promise<void> {
  if (isDemoMode()) {
    const db = getDemoDb();
    db.documents = db.documents.filter((doc) => doc.id !== id);
    return;
  }

  await getPrismaClient().document.delete({
    where: { id },
  });
}

export async function createAuditLog(input: {
  event: AuditEventType;
  ipAddress: string;
  userAgent: string;
  metadata?: Record<string, unknown> | null;
  documentId?: string | null;
}): Promise<VaultAuditLogRecord> {
  if (isDemoMode()) {
    const record: VaultAuditLogRecord = {
      id: randomUUID(),
      event: input.event,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: input.metadata ?? null,
      documentId: input.documentId ?? null,
      createdAt: new Date(),
    };
    getDemoDb().auditLogs.push(record);
    return record;
  }

  const created = await getPrismaClient().auditLog.create({
    data: {
      event: input.event,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: (input.metadata ?? undefined) as Prisma.InputJsonValue | undefined,
      documentId: input.documentId ?? undefined,
    },
  });

  return {
    ...created,
    metadata:
      created.metadata && typeof created.metadata === "object"
        ? (created.metadata as Record<string, unknown>)
        : null,
  };
}

export async function listRecentAuditLogs(
  limit: number = 10
): Promise<VaultAuditLogRecord[]> {
  if (isDemoMode()) {
    return [...getDemoDb().auditLogs]
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .slice(0, limit);
  }

  const rows = await getPrismaClient().auditLog.findMany({
    orderBy: { createdAt: "desc" },
    take: limit,
  });

  return rows.map((row) => ({
    ...row,
    metadata:
      row.metadata && typeof row.metadata === "object"
        ? (row.metadata as Record<string, unknown>)
        : null,
  }));
}

export async function hasPriorLoginSuccessFromIp(
  ipAddress: string
): Promise<boolean> {
  if (isDemoMode()) {
    return getDemoDb().auditLogs.some(
      (log) => log.event === "LOGIN_SUCCESS" && log.ipAddress === ipAddress
    );
  }

  const existing = await getPrismaClient().auditLog.findFirst({
    where: {
      event: "LOGIN_SUCCESS",
      ipAddress,
    },
    select: { id: true },
  });

  return existing !== null;
}
