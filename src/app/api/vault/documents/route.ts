import { NextResponse } from "next/server";
import {
  createAuditLog,
  createDocumentRecord,
  listDocuments,
  listRecentAuditLogs,
  type VaultDocumentRecord,
} from "@/lib/db";
import { getRequestClientInfo } from "@/lib/env";
import { verifyRequestSession } from "@/lib/session";
import {
  deleteEncryptedBlob,
  generateSafeStorageFilename,
  saveEncryptedBlob,
} from "@/lib/storage";

export const MAX_ENCRYPTED_FILE_BYTES = 15 * 1024 * 1024; // 15 MB

const ALLOWED_CATEGORIES = new Set([
  "IDENTITY",
  "FINANCIAL",
  "ACADEMIC",
  "OTHER",
]);

const MIME_TYPE_REGEX =
  /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i;

function serializeDocument(doc: VaultDocumentRecord) {
  return {
    id: doc.id,
    encryptedTitle: doc.encryptedTitle,
    category: doc.category,
    mimeType: doc.mimeType,
    fileSize: doc.fileSize,
    expiresAt: doc.expiresAt ? doc.expiresAt.toISOString() : null,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export async function GET(request: Request) {
  const session = await verifyRequestSession(request);
  if (!session) {
    return NextResponse.json(
      { error: "Unauthorized: valid vault session required." },
      { status: 401 }
    );
  }

  const [documents, auditLogs] = await Promise.all([
    listDocuments(),
    listRecentAuditLogs(10),
  ]);

  return NextResponse.json(
    {
      documents: documents.map(serializeDocument),
      auditLogs: auditLogs.map((log) => ({
        id: log.id,
        event: log.event,
        ipAddress: log.ipAddress,
        userAgent: log.userAgent,
        metadata: log.metadata,
        documentId: log.documentId,
        createdAt: log.createdAt.toISOString(),
      })),
    },
    { status: 200 }
  );
}

export async function POST(request: Request) {
  const session = await verifyRequestSession(request);
  if (!session) {
    return NextResponse.json(
      { error: "Unauthorized: valid vault session required." },
      { status: 401 }
    );
  }

  let formData: FormData;
  try {
    formData = await request.formData();
  } catch {
    return NextResponse.json(
      { error: "Invalid multipart/form-data payload." },
      { status: 400 }
    );
  }

  const fileField = formData.get("file");
  const encryptedTitleField = formData.get("encryptedTitle");
  const categoryField = formData.get("category");
  const mimeTypeField = formData.get("mimeType");
  const expiresAtField = formData.get("expiresAt");

  if (!(fileField instanceof Blob)) {
    return NextResponse.json(
      { error: "Encrypted binary 'file' field is required." },
      { status: 400 }
    );
  }

  if (fileField.size === 0) {
    return NextResponse.json(
      { error: "Encrypted file payload cannot be empty." },
      { status: 400 }
    );
  }

  if (fileField.size > MAX_ENCRYPTED_FILE_BYTES) {
    return NextResponse.json(
      {
        error: `Encrypted file exceeds maximum allowed size of ${MAX_ENCRYPTED_FILE_BYTES} bytes (15MB).`,
      },
      { status: 413 }
    );
  }

  if (
    typeof encryptedTitleField !== "string" ||
    encryptedTitleField.trim().length === 0 ||
    encryptedTitleField.length > 4096
  ) {
    return NextResponse.json(
      { error: "Valid 'encryptedTitle' string is required." },
      { status: 400 }
    );
  }

  const normalizedCategory =
    typeof categoryField === "string" ? categoryField.trim().toUpperCase() : "";
  if (!ALLOWED_CATEGORIES.has(normalizedCategory)) {
    return NextResponse.json(
      {
        error: "Invalid 'category'. Allowed values: IDENTITY, FINANCIAL, ACADEMIC, OTHER.",
      },
      { status: 400 }
    );
  }

  const normalizedMimeType =
    typeof mimeTypeField === "string" ? mimeTypeField.trim() : "";
  if (!MIME_TYPE_REGEX.test(normalizedMimeType)) {
    return NextResponse.json(
      { error: "Valid 'mimeType' is required." },
      { status: 400 }
    );
  }

  let parsedExpiresAt: Date | null = null;
  if (typeof expiresAtField === "string" && expiresAtField.trim().length > 0) {
    const candidateDate = new Date(expiresAtField.trim());
    if (Number.isNaN(candidateDate.getTime())) {
      return NextResponse.json(
        { error: "Invalid 'expiresAt' ISO date string." },
        { status: 400 }
      );
    }
    parsedExpiresAt = candidateDate;
  }

  const blobBytes = new Uint8Array(await fileField.arrayBuffer());
  const storageFilename = generateSafeStorageFilename();

  await saveEncryptedBlob(storageFilename, blobBytes);

  try {
    const document = await createDocumentRecord({
      encryptedTitle: encryptedTitleField.trim(),
      category: normalizedCategory,
      mimeType: normalizedMimeType,
      fileSize: blobBytes.byteLength,
      storagePath: storageFilename,
      expiresAt: parsedExpiresAt,
    });

    const { ipAddress, userAgent } = getRequestClientInfo(request);
    await createAuditLog({
      event: "DOC_UPLOAD",
      ipAddress,
      userAgent,
      documentId: document.id,
      metadata: {
        category: document.category,
        fileSize: document.fileSize,
      },
    });

    return NextResponse.json(
      { document: serializeDocument(document) },
      { status: 201 }
    );
  } catch (error) {
    await deleteEncryptedBlob(storageFilename).catch(() => {});
    throw error;
  }
}
