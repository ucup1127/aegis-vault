import { encryptBlob, encryptText } from "@/core/client-crypto";
import { arrayBufferToBase64 } from "@/lib/encoding";
import type { VaultCategory } from "@/components/UploadModal";
import type { VaultAuditLogItem } from "@/components/AuditLogDrawer";

export interface DemoRawDocument {
  id: string;
  encryptedTitle: string;
  category: VaultCategory;
  mimeType: string;
  fileSize: number;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  encryptedBlobB64: string;
}

interface DemoVaultState {
  initialized: boolean;
  documents: DemoRawDocument[];
  auditLogs: VaultAuditLogItem[];
}

const STORAGE_KEY = "aegis_vault_portfolio_demo_v1";

function createSamplePdfBytes(): ArrayBuffer {
  const pdfContent = `%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 134 >> stream
BT /F1 18 Tf 50 720 Td (Aegis Vault - Zero-Knowledge Architecture) Tj
0 -28 Td /F1 12 Tf (Encrypted locally in browser memory via PBKDF2 + AES-256-GCM.) Tj ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
xref
0 6
0000000000 65535 f 
0000000009 00000 n 
0000000058 00000 n 
0000000115 00000 n 
0000000244 00000 n 
0000000428 00000 n 
trailer << /Size 6 /Root 1 0 R >>
startxref
496
%%EOF`;
  return new TextEncoder().encode(pdfContent).buffer;
}

function createSamplePngBytes(): ArrayBuffer {
  const b64 =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPj/HwADBwIAMCbHYQAAAABJRU5ErkJggg==";
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function readState(): DemoVaultState {
  if (typeof window === "undefined") {
    return { initialized: false, documents: [], auditLogs: [] };
  }
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return { initialized: false, documents: [], auditLogs: [] };
    return JSON.parse(raw) as DemoVaultState;
  } catch {
    return { initialized: false, documents: [], auditLogs: [] };
  }
}

function writeState(state: DemoVaultState): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore quota errors in sandbox
  }
}

function getDemoUserAgent(): string {
  if (typeof navigator !== "undefined" && navigator.userAgent) {
    return navigator.userAgent.slice(0, 120);
  }
  return "Browser Sandbox";
}

function appendLog(
  state: DemoVaultState,
  event: string,
  documentId: string | null = null,
  metadata: Record<string, unknown> | null = null
): void {
  state.auditLogs.unshift({
    id: crypto.randomUUID(),
    event,
    ipAddress: "sandbox-client",
    userAgent: getDemoUserAgent(),
    metadata,
    documentId,
    createdAt: new Date().toISOString(),
  });
  if (state.auditLogs.length > 50) {
    state.auditLogs = state.auditLogs.slice(0, 50);
  }
}

export async function ensureDemoInitialized(
  passphrase: string
): Promise<DemoVaultState> {
  const state = readState();
  if (state.initialized && state.documents.length > 0) {
    return state;
  }

  const now = new Date().toISOString();
  const samplePdf = createSamplePdfBytes();
  const samplePng = createSamplePngBytes();

  const [encPdfBlob, encPdfTitle, encPngBlob, encPngTitle] = await Promise.all([
    encryptBlob(samplePdf, passphrase),
    encryptText("Zero-Knowledge Architecture Spec", passphrase),
    encryptBlob(samplePng, passphrase),
    encryptText("Identity Verification Badge", passphrase),
  ]);

  const nextState: DemoVaultState = {
    initialized: true,
    documents: [
      {
        id: "demo-doc-1",
        encryptedTitle: arrayBufferToBase64(encPdfTitle),
        category: "ACADEMIC",
        mimeType: "application/pdf",
        fileSize: samplePdf.byteLength,
        expiresAt: null,
        createdAt: now,
        updatedAt: now,
        encryptedBlobB64: arrayBufferToBase64(encPdfBlob),
      },
      {
        id: "demo-doc-2",
        encryptedTitle: arrayBufferToBase64(encPngTitle),
        category: "IDENTITY",
        mimeType: "image/png",
        fileSize: samplePng.byteLength,
        expiresAt: new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
        createdAt: now,
        updatedAt: now,
        encryptedBlobB64: arrayBufferToBase64(encPngBlob),
      },
    ],
    auditLogs: [
      {
        id: crypto.randomUUID(),
        event: "DEMO_SESSION_STARTED",
        ipAddress: "sandbox-client",
        userAgent: getDemoUserAgent(),
        metadata: { mode: "client-side-sandbox" },
        documentId: null,
        createdAt: now,
      },
    ],
  };

  writeState(nextState);
  return nextState;
}

export async function addDemoDocument(params: {
  encryptedBlobBuffer: ArrayBuffer;
  encryptedTitleB64: string;
  category: VaultCategory;
  mimeType: string;
  fileSize: number;
  expiresAt: string | null;
}): Promise<void> {
  const state = readState();
  const now = new Date().toISOString();
  const docId = `demo-${crypto.randomUUID()}`;

  state.documents.unshift({
    id: docId,
    encryptedTitle: params.encryptedTitleB64,
    category: params.category,
    mimeType: params.mimeType,
    fileSize: params.fileSize,
    expiresAt: params.expiresAt,
    createdAt: now,
    updatedAt: now,
    encryptedBlobB64: arrayBufferToBase64(params.encryptedBlobBuffer),
  });

  appendLog(state, "DOCUMENT_UPLOADED", docId, { mimeType: params.mimeType });
  writeState(state);
}

export function getDemoEncryptedBlob(id: string): ArrayBuffer | null {
  const state = readState();
  const doc = state.documents.find((d) => d.id === id);
  if (!doc) return null;

  const binary = atob(doc.encryptedBlobB64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  appendLog(state, "DOCUMENT_DECRYPTED", id);
  writeState(state);
  return bytes.buffer;
}

export function deleteDemoDocument(id: string): void {
  const state = readState();
  state.documents = state.documents.filter((d) => d.id !== id);
  appendLog(state, "DOCUMENT_DELETED", id);
  writeState(state);
}

export function clearDemoStorage(): void {
  if (typeof window === "undefined") return;
  window.sessionStorage.removeItem(STORAGE_KEY);
}