"use client";

import { useEffect, useState } from "react";
import { decryptBlob } from "@/core/client-crypto";
import { getDemoEncryptedBlob } from "@/lib/demo-storage";
import { formatBytes } from "@/lib/encoding";

export interface PreviewTarget {
  id: string;
  decryptedTitle: string;
  mimeType: string;
  fileSize: number;
}

interface PreviewModalProps {
  target: PreviewTarget | null;
  passphrase: string;
  isDemoSession?: boolean;
  onClose: () => void;
  onUnauthorized: () => Promise<void>;
}

export function PreviewModal({
  target,
  passphrase,
  isDemoSession = false,
  onClose,
  onUnauthorized,
}: PreviewModalProps) {
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);

  useEffect(() => {
    if (!target) {
      setObjectUrl(null);
      setErrorMessage(null);
      return;
    }

    let cancelled = false;
    let createdUrl: string | null = null;

    const loadAndDecrypt = async () => {
      setIsLoading(true);
      setErrorMessage(null);
      setObjectUrl(null);

      try {
        let encryptedBuffer: ArrayBuffer;

        if (isDemoSession) {
          const demoBlob = getDemoEncryptedBlob(target.id);
          if (!demoBlob) {
            throw new Error("Demo blob missing.");
          }
          encryptedBuffer = demoBlob;
        } else {
          const response = await fetch(
            `/api/vault/documents/${target.id}/download`,
            {
              method: "GET",
              credentials: "same-origin",
            }
          );

          if (response.status === 401) {
            await onUnauthorized();
            return;
          }

          if (!response.ok) {
            throw new Error("Failed to fetch encrypted blob from server.");
          }

          encryptedBuffer = await response.arrayBuffer();
        }

        const decryptedBuffer = await decryptBlob(encryptedBuffer, passphrase);
        const blob = new Blob([decryptedBuffer], { type: target.mimeType });
        createdUrl = URL.createObjectURL(blob);

        if (cancelled) {
          URL.revokeObjectURL(createdUrl);
          return;
        }

        setObjectUrl(createdUrl);
      } catch {
        if (!cancelled) {
          setErrorMessage(
            "Unable to decrypt document in memory. Please verify your passphrase or file integrity."
          );
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    };

    void loadAndDecrypt();

    return () => {
      cancelled = true;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [target, passphrase, isDemoSession, onUnauthorized]);

  if (!target) {
    return null;
  }

  const handleClose = () => {
    if (objectUrl) {
      URL.revokeObjectURL(objectUrl);
      setObjectUrl(null);
    }
    onClose();
  };

  const isImage = target.mimeType.startsWith("image/");
  const isPdf = target.mimeType === "application/pdf";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="preview-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/20 p-4 backdrop-blur-sm"
    >
      <div className="flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-[#E2E8F0] bg-white shadow-xl">
        <div className="flex items-center justify-between gap-4 border-b border-slate-100 px-6 py-4">
          <div className="min-w-0">
            <h2
              id="preview-modal-title"
              className="truncate text-base font-semibold text-[#0F172A]"
            >
              {target.decryptedTitle}
            </h2>
            <p className="mt-0.5 text-xs text-[#64748B]">
              <span>{target.mimeType}</span>
              {" • "}
              <span className="font-mono-code">
                {formatBytes(target.fileSize)}
              </span>
              {" • "}
              <span>Decrypted in temporary memory</span>
            </p>
          </div>

          <button
            type="button"
            onClick={handleClose}
            className="shrink-0 rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2 text-xs font-medium text-[#0F172A] transition-colors hover:bg-slate-50"
          >
            Close Viewer
          </button>
        </div>

        <div className="flex flex-1 items-center justify-center overflow-auto bg-[#F3F7FB] p-6">
          {isLoading && (
            <p className="text-sm font-medium text-[#64748B]">
              Decrypting document locally via AES-256-GCM...
            </p>
          )}

          {!isLoading && errorMessage && (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700"
            >
              {errorMessage}
            </div>
          )}

          {!isLoading && !errorMessage && objectUrl && isImage && (
            <img
              src={objectUrl}
              alt={target.decryptedTitle}
              className="max-h-[72vh] w-auto rounded-xl border border-[#E2E8F0] bg-white object-contain shadow-sm"
            />
          )}

          {!isLoading && !errorMessage && objectUrl && isPdf && (
            <iframe
              src={objectUrl}
              title={target.decryptedTitle}
              className="h-[72vh] w-full rounded-xl border border-[#E2E8F0] bg-white"
            />
          )}

          {!isLoading && !errorMessage && objectUrl && !isImage && !isPdf && (
            <p className="text-xs text-[#64748B]">
              Document decrypted successfully. Inline preview supports images
              and PDFs; use Download to save the file locally.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}