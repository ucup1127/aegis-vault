"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AuditLogDrawer,
  type VaultAuditLogItem,
} from "@/components/AuditLogDrawer";
import { PreviewModal, type PreviewTarget } from "@/components/PreviewModal";
import { UploadModal, type VaultCategory } from "@/components/UploadModal";
import { useVault } from "@/context/VaultContext";
import { decryptBlob, decryptText } from "@/core/client-crypto";
import {
  deleteDemoDocument,
  ensureDemoInitialized,
  getDemoEncryptedBlob,
} from "@/lib/demo-storage";
import {
  base64ToArrayBuffer,
  formatBytes,
  formatCountdownMmSs,
  getExpiryStatus,
  getExtensionForMime,
} from "@/lib/encoding";

type FilterCategory = "ALL" | VaultCategory;

interface RawVaultDocument {
  id: string;
  encryptedTitle: string;
  category: VaultCategory;
  mimeType: string;
  fileSize: number;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

interface DecryptedVaultDocument extends RawVaultDocument {
  decryptedTitle: string;
  titleDecryptionFailed: boolean;
}

const CATEGORY_TABS: Array<{ id: FilterCategory; label: string }> = [
  { id: "ALL", label: "All Documents" },
  { id: "IDENTITY", label: "Identity" },
  { id: "FINANCIAL", label: "Financial" },
  { id: "ACADEMIC", label: "Academic" },
  { id: "OTHER", label: "Other" },
];

const CATEGORY_LABELS: Record<VaultCategory, string> = {
  IDENTITY: "Identity",
  FINANCIAL: "Financial",
  ACADEMIC: "Academic",
  OTHER: "Other",
};

export default function VaultDashboardPage() {
  const router = useRouter();
  const {
    passphrase,
    isUnlocked,
    isDemoSession,
    remainingLockSeconds,
    lockVault,
  } = useVault();

  const [documents, setDocuments] = useState<DecryptedVaultDocument[]>([]);
  const [auditLogs, setAuditLogs] = useState<VaultAuditLogItem[]>([]);
  const [activeCategory, setActiveCategory] = useState<FilterCategory>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [isUploadOpen, setIsUploadOpen] = useState<boolean>(false);
  const [isAuditOpen, setIsAuditOpen] = useState<boolean>(false);
  const [previewTarget, setPreviewTarget] = useState<PreviewTarget | null>(null);
  const [busyDocId, setBusyDocId] = useState<string | null>(null);

  const handleUnauthorized = useCallback(async () => {
    await lockVault(true);
  }, [lockVault]);

  const fetchAndDecryptVault = useCallback(async () => {
    if (!passphrase) return;

    setIsLoading(true);
    setErrorMessage(null);

    try {
      let rawDocs: RawVaultDocument[] = [];
      let rawLogs: VaultAuditLogItem[] = [];

      if (isDemoSession) {
        const demoState = await ensureDemoInitialized(passphrase);
        rawDocs = demoState.documents;
        rawLogs = demoState.auditLogs;
      } else {
        const response = await fetch("/api/vault/documents", {
          method: "GET",
          credentials: "same-origin",
        });

        if (response.status === 401) {
          await handleUnauthorized();
          return;
        }

        if (!response.ok) {
          throw new Error("Failed to load vault documents.");
        }

        const data = (await response.json()) as {
          documents: RawVaultDocument[];
          auditLogs: VaultAuditLogItem[];
        };
        rawDocs = data.documents;
        rawLogs = data.auditLogs;
      }

      const decryptedDocs = await Promise.all(
        rawDocs.map(async (doc): Promise<DecryptedVaultDocument> => {
          try {
            const encryptedBuf = base64ToArrayBuffer(doc.encryptedTitle);
            const title = await decryptText(encryptedBuf, passphrase);
            return {
              ...doc,
              decryptedTitle: title,
              titleDecryptionFailed: false,
            };
          } catch {
            return {
              ...doc,
              decryptedTitle: "Unable to decrypt title (passphrase mismatch)",
              titleDecryptionFailed: true,
            };
          }
        })
      );

      setDocuments(decryptedDocs);
      setAuditLogs(rawLogs);
    } catch {
      setErrorMessage("Unable to fetch or decrypt your vault documents.");
    } finally {
      setIsLoading(false);
    }
  }, [passphrase, isDemoSession, handleUnauthorized]);

  useEffect(() => {
    if (!isUnlocked || !passphrase) {
      return;
    }
    void fetchAndDecryptVault();
  }, [isUnlocked, passphrase, fetchAndDecryptVault]);

  const filteredDocuments = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return documents.filter((doc) => {
      const matchesCategory =
        activeCategory === "ALL" || doc.category === activeCategory;
      const matchesSearch =
        query.length === 0 ||
        doc.decryptedTitle.toLowerCase().includes(query) ||
        doc.category.toLowerCase().includes(query);
      return matchesCategory && matchesSearch;
    });
  }, [documents, activeCategory, searchQuery]);

  const handleDownloadDecrypted = async (doc: DecryptedVaultDocument) => {
    if (!passphrase) return;
    setBusyDocId(doc.id);
    setErrorMessage(null);

    try {
      let encryptedBuffer: ArrayBuffer;

      if (isDemoSession) {
        const demoBlob = getDemoEncryptedBlob(doc.id);
        if (!demoBlob) throw new Error("Demo blob not found.");
        encryptedBuffer = demoBlob;
      } else {
        const response = await fetch(
          `/api/vault/documents/${doc.id}/download`,
          {
            method: "GET",
            credentials: "same-origin",
          }
        );

        if (response.status === 401) {
          await handleUnauthorized();
          return;
        }

        if (!response.ok) {
          throw new Error("Download request failed.");
        }

        encryptedBuffer = await response.arrayBuffer();
      }

      const decryptedBuffer = await decryptBlob(encryptedBuffer, passphrase);
      const blob = new Blob([decryptedBuffer], { type: doc.mimeType });
      const downloadUrl = URL.createObjectURL(blob);

      const safeBaseName = doc.titleDecryptionFailed
        ? `vault-${doc.id}`
        : doc.decryptedTitle.replace(/[\\/:*?"<>|]+/g, "_");
      const ext = getExtensionForMime(doc.mimeType);
      const filename = safeBaseName.toLowerCase().endsWith(ext)
        ? safeBaseName
        : `${safeBaseName}${ext}`;

      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);

      await fetchAndDecryptVault();
    } catch {
      setErrorMessage("Unable to decrypt or download the selected file.");
    } finally {
      setBusyDocId(null);
    }
  };

  const handleDeleteDocument = async (doc: DecryptedVaultDocument) => {
    if (!passphrase) return;
    setBusyDocId(doc.id);
    setErrorMessage(null);

    try {
      if (isDemoSession) {
        deleteDemoDocument(doc.id);
        await fetchAndDecryptVault();
        return;
      }

      const response = await fetch(`/api/vault/documents/${doc.id}`, {
        method: "DELETE",
        credentials: "same-origin",
      });

      if (response.status === 401) {
        await handleUnauthorized();
        return;
      }

      if (!response.ok) {
        throw new Error("Delete failed.");
      }

      await fetchAndDecryptVault();
    } catch {
      setErrorMessage("Unable to delete document.");
    } finally {
      setBusyDocId(null);
    }
  };

  if (!isUnlocked || !passphrase) {
    return (
      <main className="flex min-h-screen flex-col items-center justify-center bg-[#F3F7FB] px-4">
        <div className="w-full max-w-md rounded-2xl border border-[#E2E8F0] bg-white p-8 text-center shadow-[0_8px_30px_rgb(15,23,42,0.04)]">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-blue-50 text-blue-600">
            <svg
              className="h-6 w-6"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <h1 className="mt-4 text-xl font-semibold text-[#0F172A]">
            Session Locked
          </h1>
          <p className="mt-2 text-sm text-[#64748B]">
            Your master passphrase is kept strictly in browser memory and is
            cleared when you lock or refresh the page.
          </p>
          <button
            type="button"
            onClick={() => router.replace("/")}
            className="mt-6 w-full rounded-xl bg-[#1D63DC] py-3 text-sm font-medium text-white transition-colors hover:bg-[#1652B8]"
          >
            Return to Unlock Screen
          </button>
        </div>
      </main>
    );
  }

  return (
    <div className="min-h-screen bg-[#F3F7FB]">
      <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-3.5 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-50 text-[#1D63DC]">
                <svg
                  className="h-5 w-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  <path d="m9 12 2 2 4-4" />
                </svg>
              </div>
              <span className="text-lg font-semibold tracking-tight text-[#0F172A]">
                Personal Vault
              </span>
            </div>

            {isDemoSession && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-blue-200 bg-[#EFF6FF] px-3 py-1 text-xs font-medium text-[#1D63DC]">
                Portfolio Sandbox Mode
              </span>
            )}

            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200/80 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-700">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              Client-Side Encrypted • Auto-lock{" "}
              <span className="font-mono-code">
                {formatCountdownMmSs(remainingLockSeconds)}
              </span>
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => setIsAuditOpen(true)}
              className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-[#0F172A] transition-colors hover:bg-slate-50"
            >
              Activity Log ({auditLogs.length})
            </button>
            <button
              type="button"
              onClick={() => setIsUploadOpen(true)}
              className="rounded-xl bg-[#1D63DC] px-4 py-2 text-xs font-medium text-white shadow-sm transition-colors hover:bg-[#1652B8]"
            >
              + Upload Document
            </button>
            <button
              type="button"
              onClick={() => void lockVault(true)}
              className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-[#64748B] transition-colors hover:bg-slate-50 hover:text-[#0F172A]"
            >
              Lock
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <nav
            aria-label="Document categories"
            className="inline-flex flex-wrap gap-1 rounded-xl bg-slate-200/60 p-1"
          >
            {CATEGORY_TABS.map((tab) => {
              const isActive = activeCategory === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveCategory(tab.id)}
                  className={
                    isActive
                      ? "rounded-lg bg-white px-3.5 py-1.5 text-xs font-medium text-[#1D63DC] shadow-sm transition-all"
                      : "rounded-lg px-3.5 py-1.5 text-xs font-medium text-[#64748B] transition-all hover:text-[#0F172A]"
                  }
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          <div className="relative w-full md:w-72">
            <label htmlFor="vault-local-search" className="sr-only">
              Search documents
            </label>
            <svg
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              id="vault-local-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search decrypted documents..."
              className="w-full rounded-xl border border-[#CBD5E1] bg-white py-2 pl-9 pr-3.5 text-xs text-[#0F172A] placeholder:text-[#94A3B8] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
            />
          </div>
        </div>

        {errorMessage && (
          <div
            role="alert"
            className="mt-5 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700"
          >
            {errorMessage}
          </div>
        )}

        <div className="mt-6">
          {isLoading ? (
            <div className="rounded-2xl border border-[#E2E8F0] bg-white p-12 text-center shadow-[0_8px_30px_rgb(15,23,42,0.04)]">
              <p className="text-sm font-medium text-[#64748B]">
                Decrypting document titles locally...
              </p>
            </div>
          ) : filteredDocuments.length === 0 ? (
            <div className="rounded-2xl border border-[#E2E8F0] bg-white p-12 text-center shadow-[0_8px_30px_rgb(15,23,42,0.04)]">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-[#EFF6FF] text-[#1D63DC]">
                <svg
                  className="h-5 w-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                  <polyline points="14 2 14 8 20 8" />
                </svg>
              </div>
              <p className="mt-3 text-sm font-semibold text-[#0F172A]">
                No documents found
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                Upload a document to encrypt and store it safely, or adjust your
                search filter.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
              {filteredDocuments.map((doc) => {
                const expiry = getExpiryStatus(doc.expiresAt);
                const isBusy = busyDocId === doc.id;
                const isPdf = doc.mimeType === "application/pdf";

                return (
                  <article
                    key={doc.id}
                    className="flex flex-col justify-between rounded-2xl border border-slate-200/70 bg-white p-5 shadow-[0_8px_30px_rgb(15,23,42,0.04)] transition-all hover:border-blue-300"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#EFF6FF] text-[#1D63DC]">
                          {isPdf ? (
                            <svg
                              className="h-5 w-5"
                              viewBox="0 0 24 24"
                              fill="none"
                              stroke="currentColor"
                              strokeWidth="1.8"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                              aria-hidden="true"
                            >
                              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                              <polyline points="14 2 14 8 20 8" />
                              <line x1="8" y1="13" x2="16" y2="13" />
                              <line x1="8" y1="17" x2="13" y2="17" />
                            </svg>
                          ) : (
                            <svg
                              className="h-5 w-5"
                              viewBox="0 0 24 24"
                              fill="none"
                              stroke="currentColor"
                              strokeWidth="1.8"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                              aria-hidden="true"
                            >
                              <rect
                                x="3"
                                y="3"
                                width="18"
                                height="18"
                                rx="2"
                                ry="2"
                              />
                              <circle cx="8.5" cy="8.5" r="1.5" />
                              <polyline points="21 15 16 10 5 21" />
                            </svg>
                          )}
                        </div>

                        <span className="rounded-full bg-[#EFF6FF] px-2.5 py-0.5 text-xs font-medium text-[#1D63DC]">
                          {CATEGORY_LABELS[doc.category]}
                        </span>
                      </div>

                      <h2 className="mt-4 line-clamp-2 text-base font-semibold leading-snug text-[#0F172A]">
                        {doc.decryptedTitle}
                      </h2>

                      <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-[#64748B]">
                        <span className="font-mono-code">
                          {formatBytes(doc.fileSize)}
                        </span>
                        <span>•</span>
                        <span>
                          {new Date(doc.createdAt).toLocaleDateString(
                            undefined,
                            {
                              year: "numeric",
                              month: "short",
                              day: "numeric",
                            }
                          )}
                        </span>
                      </div>

                      {expiry && (
                        <div className="mt-3">
                          <span
                            className={
                              expiry.urgent
                                ? "inline-block rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-[11px] font-medium text-amber-700"
                                : "inline-block rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-[#64748B]"
                            }
                          >
                            {expiry.label}
                          </span>
                        </div>
                      )}
                    </div>

                    <div className="mt-5 flex items-center justify-between border-t border-slate-100 pt-3.5">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            setPreviewTarget({
                              id: doc.id,
                              decryptedTitle: doc.decryptedTitle,
                              mimeType: doc.mimeType,
                              fileSize: doc.fileSize,
                            })
                          }
                          className="rounded-lg px-2.5 py-1.5 text-xs font-medium text-[#1D63DC] transition-colors hover:bg-[#EFF6FF] disabled:opacity-50"
                        >
                          Preview
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDownloadDecrypted(doc)}
                          className="rounded-lg px-2.5 py-1.5 text-xs font-medium text-[#0F172A] transition-colors hover:bg-slate-100 disabled:opacity-50"
                        >
                          {isBusy ? "Working..." : "Download"}
                        </button>
                      </div>

                      <button
                        type="button"
                        disabled={isBusy}
                        aria-label={`Delete ${doc.decryptedTitle}`}
                        onClick={() => void handleDeleteDocument(doc)}
                        className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-red-50 hover:text-red-600 disabled:opacity-50"
                      >
                        <svg
                          className="h-4 w-4"
                          viewBox="0 0 24 24"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="1.8"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          aria-hidden="true"
                        >
                          <polyline points="3 6 5 6 21 6" />
                          <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                        </svg>
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </main>

      <UploadModal
        isOpen={isUploadOpen}
        passphrase={passphrase}
        isDemoSession={isDemoSession}
        onClose={() => setIsUploadOpen(false)}
        onUploaded={fetchAndDecryptVault}
        onUnauthorized={handleUnauthorized}
      />

      <PreviewModal
        target={previewTarget}
        passphrase={passphrase}
        isDemoSession={isDemoSession}
        onClose={() => setPreviewTarget(null)}
        onUnauthorized={handleUnauthorized}
      />

      <AuditLogDrawer
        isOpen={isAuditOpen}
        logs={auditLogs}
        onClose={() => setIsAuditOpen(false)}
      />
    </div>
  );
}