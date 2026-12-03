"use client";

import { useState, type ChangeEvent, type DragEvent, type FormEvent } from "react";
import { encryptBlob, encryptText } from "@/core/client-crypto";
import { addDemoDocument } from "@/lib/demo-storage";
import { arrayBufferToBase64, formatBytes } from "@/lib/encoding";

export type VaultCategory = "IDENTITY" | "FINANCIAL" | "ACADEMIC" | "OTHER";

const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
const ALLOWED_MIME_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "application/pdf",
]);

interface UploadModalProps {
  isOpen: boolean;
  passphrase: string;
  isDemoSession?: boolean;
  onClose: () => void;
  onUploaded: () => Promise<void>;
  onUnauthorized: () => Promise<void>;
}

export function UploadModal({
  isOpen,
  passphrase,
  isDemoSession = false,
  onClose,
  onUploaded,
  onUnauthorized,
}: UploadModalProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [title, setTitle] = useState<string>("");
  const [category, setCategory] = useState<VaultCategory>("IDENTITY");
  const [expiresAt, setExpiresAt] = useState<string>("");
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isProcessing, setIsProcessing] = useState<boolean>(false);

  if (!isOpen) {
    return null;
  }

  const resetForm = () => {
    setSelectedFile(null);
    setTitle("");
    setCategory("IDENTITY");
    setExpiresAt("");
    setIsDragging(false);
    setStatusMessage(null);
    setErrorMessage(null);
  };

  const handleClose = () => {
    if (isProcessing) return;
    resetForm();
    onClose();
  };

  const acceptFile = (file: File | null) => {
    setErrorMessage(null);
    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (!ALLOWED_MIME_TYPES.has(file.type)) {
      setErrorMessage(
        "Unsupported file format. Please choose JPG, PNG, WEBP, or PDF."
      );
      setSelectedFile(null);
      return;
    }

    if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
      setErrorMessage("File size must be between 1 byte and 15 MB.");
      setSelectedFile(null);
      return;
    }

    setSelectedFile(file);
    if (!title.trim()) {
      const baseName = file.name.replace(/\.[^/.]+$/, "");
      setTitle(baseName);
    }
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    acceptFile(event.target.files?.[0] ?? null);
  };

  const handleDragOver = (event: DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    if (!isProcessing) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (event: DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    setIsDragging(false);
    if (isProcessing) return;
    acceptFile(event.dataTransfer.files?.[0] ?? null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    if (!selectedFile) {
      setErrorMessage("Please select a document file to encrypt.");
      return;
    }

    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setErrorMessage("Please enter a document title.");
      return;
    }

    setIsProcessing(true);
    try {
      setStatusMessage("Encrypting locally via Web Crypto API...");
      const rawBuffer = await selectedFile.arrayBuffer();

      const [encryptedFileBuffer, encryptedTitleBuffer] = await Promise.all([
        encryptBlob(rawBuffer, passphrase),
        encryptText(trimmedTitle, passphrase),
      ]);

      const encryptedTitleB64 = arrayBufferToBase64(encryptedTitleBuffer);

      if (isDemoSession) {
        setStatusMessage("Saving encrypted blob to browser sandbox...");
        await addDemoDocument({
          encryptedBlobBuffer: encryptedFileBuffer,
          encryptedTitleB64,
          category,
          mimeType: selectedFile.type,
          fileSize: selectedFile.size,
          expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        });
        resetForm();
        await onUploaded();
        onClose();
        return;
      }

      setStatusMessage("Uploading encrypted file...");
      const formData = new FormData();
      formData.append(
        "file",
        new Blob([encryptedFileBuffer], { type: "application/octet-stream" }),
        "encrypted.enc"
      );
      formData.append("encryptedTitle", encryptedTitleB64);
      formData.append("category", category);
      formData.append("mimeType", selectedFile.type);
      if (expiresAt) {
        formData.append("expiresAt", new Date(expiresAt).toISOString());
      }

      const response = await fetch("/api/vault/documents", {
        method: "POST",
        credentials: "same-origin",
        body: formData,
      });

      if (response.status === 401) {
        await onUnauthorized();
        return;
      }

      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as {
          error?: string;
        };
        setErrorMessage(body.error || "Upload failed.");
        setStatusMessage(null);
        return;
      }

      resetForm();
      await onUploaded();
      onClose();
    } catch {
      setErrorMessage("Unable to encrypt or upload this document.");
      setStatusMessage(null);
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/20 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-lg rounded-2xl border border-[#E2E8F0] bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-100 px-6 py-4">
          <div>
            <h2
              id="upload-modal-title"
              className="text-base font-semibold text-[#0F172A]"
            >
              Upload Encrypted Document
            </h2>
            <p className="mt-0.5 text-xs text-[#64748B]">
              Encrypted in your browser before leaving your device.
            </p>
          </div>
          <button
            type="button"
            onClick={handleClose}
            disabled={isProcessing}
            aria-label="Close upload dialog"
            className="rounded-lg p-1.5 text-[#64748B] transition-colors hover:bg-slate-100 hover:text-[#0F172A] disabled:opacity-50"
          >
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
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-6">
          <div>
            <label
              htmlFor="vault-file-input"
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              className={
                isDragging
                  ? "flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-[#1D63DC] bg-blue-50/70 p-6 text-center transition-colors"
                  : "flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-blue-200 bg-blue-50/30 p-6 text-center transition-colors hover:border-[#1D63DC]"
              }
            >
              <div className="flex h-10 w-10 items-center justify-center rounded-full bg-white text-[#1D63DC] shadow-sm">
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
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="17 8 12 3 7 8" />
                  <line x1="12" y1="3" x2="12" y2="15" />
                </svg>
              </div>
              <p className="mt-3 text-xs font-medium text-[#0F172A]">
                {selectedFile
                  ? selectedFile.name
                  : "Click to choose or drag and drop a file"}
              </p>
              <p className="mt-1 text-[11px] text-[#64748B]">
                {selectedFile ? (
                  <span className="font-mono-code">
                    {selectedFile.type} • {formatBytes(selectedFile.size)}
                  </span>
                ) : (
                  "JPG, PNG, WEBP, or PDF up to 15 MB"
                )}
              </p>
              <input
                id="vault-file-input"
                type="file"
                accept="image/jpeg,image/png,image/webp,application/pdf"
                onChange={handleFileChange}
                disabled={isProcessing}
                className="sr-only"
              />
            </label>
          </div>

          <div>
            <label
              htmlFor="vault-doc-title"
              className="block text-xs font-medium text-[#0F172A]"
            >
              Document Title
            </label>
            <input
              id="vault-doc-title"
              type="text"
              required
              maxLength={256}
              disabled={isProcessing}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. National ID Card 2026"
              className="mt-1.5 w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-sm text-[#0F172A] placeholder:text-[#94A3B8] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="vault-doc-category"
                className="block text-xs font-medium text-[#0F172A]"
              >
                Category
              </label>
              <select
                id="vault-doc-category"
                disabled={isProcessing}
                value={category}
                onChange={(e) => setCategory(e.target.value as VaultCategory)}
                className="mt-1.5 w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-sm text-[#0F172A] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
              >
                <option value="IDENTITY">Identity</option>
                <option value="FINANCIAL">Financial</option>
                <option value="ACADEMIC">Academic</option>
                <option value="OTHER">Other</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="vault-doc-expiry"
                className="block text-xs font-medium text-[#0F172A]"
              >
                Expiration Date (Optional)
              </label>
              <input
                id="vault-doc-expiry"
                type="date"
                disabled={isProcessing}
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
                className="mt-1.5 w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-sm text-[#0F172A] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
              />
            </div>
          </div>

          {statusMessage && (
            <div className="rounded-xl border border-blue-200 bg-[#EFF6FF] px-3.5 py-2.5 text-xs font-medium text-[#1D63DC]">
              {statusMessage}
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-700"
            >
              {errorMessage}
            </div>
          )}

          <div className="flex justify-end gap-2.5 border-t border-slate-100 pt-4">
            <button
              type="button"
              onClick={handleClose}
              disabled={isProcessing}
              className="rounded-xl border border-[#CBD5E1] bg-white px-4 py-2.5 text-xs font-medium text-[#0F172A] transition-colors hover:bg-slate-50 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isProcessing || !selectedFile}
              className="rounded-xl bg-[#1D63DC] px-5 py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#1652B8] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isProcessing ? "Encrypting..." : "Encrypt & Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}