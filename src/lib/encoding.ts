export function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatCountdownMmSs(totalSeconds: number): string {
  const clamped = Math.max(0, Math.floor(totalSeconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function getExtensionForMime(mimeType: string): string {
  switch (mimeType.toLowerCase()) {
    case "image/jpeg":
      return ".jpg";
    case "image/png":
      return ".png";
    case "image/webp":
      return ".webp";
    case "application/pdf":
      return ".pdf";
    default:
      return "";
  }
}

export function getExpiryStatus(
  expiresAtIso: string | null,
  nowMs: number = Date.now()
): { label: string; urgent: boolean } | null {
  if (!expiresAtIso) return null;
  const expiryMs = new Date(expiresAtIso).getTime();
  if (Number.isNaN(expiryMs)) return null;

  const diffDays = Math.ceil((expiryMs - nowMs) / (1000 * 60 * 60 * 24));
  const formattedDate = new Date(expiryMs).toISOString().slice(0, 10);

  if (diffDays < 0) {
    return { label: `EXPIRED (${formattedDate})`, urgent: true };
  }
  if (diffDays <= 30) {
    return { label: `EXPIRING IN ${diffDays}D (${formattedDate})`, urgent: true };
  }
  return { label: `EXPIRES ${formattedDate}`, urgent: false };
}
