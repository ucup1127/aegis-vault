import { randomUUID } from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { Readable } from "node:stream";
import { isDemoMode } from "./env";

const BLOBS_BASE_DIR = path.resolve(process.cwd(), "storage", "blobs");
const STORAGE_FILENAME_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.enc$/i;

const globalForStorage = globalThis as unknown as {
  __aegisDemoBlobs?: Map<string, Uint8Array>;
};

function getDemoBlobStore(): Map<string, Uint8Array> {
  if (!globalForStorage.__aegisDemoBlobs) {
    globalForStorage.__aegisDemoBlobs = new Map<string, Uint8Array>();
  }
  return globalForStorage.__aegisDemoBlobs;
}

export function resetDemoBlobStore(): void {
  globalForStorage.__aegisDemoBlobs = new Map<string, Uint8Array>();
}

/**
 * Generates an opaque, random UUID filename with `.enc` extension.
 * Original client filenames are never used on disk.
 */
export function generateSafeStorageFilename(): string {
  return `${randomUUID()}.enc`;
}

/**
 * Validates and resolves a storage filename inside `storage/blobs/` while
 * strictly preventing any path traversal outside the vault blob root.
 */
export function resolveSafeBlobPath(storageFilename: string): string {
  if (!STORAGE_FILENAME_REGEX.test(storageFilename)) {
    throw new Error("Invalid storage filename format.");
  }

  const resolved = path.resolve(BLOBS_BASE_DIR, storageFilename);
  const expectedPrefix = `${BLOBS_BASE_DIR}${path.sep}`;
  if (!resolved.startsWith(expectedPrefix)) {
    throw new Error("Path traversal detected while resolving blob storage path.");
  }

  return resolved;
}

export async function saveEncryptedBlob(
  storageFilename: string,
  data: Uint8Array
): Promise<void> {
  // Always validate filename against traversal rules regardless of mode
  const targetPath = resolveSafeBlobPath(storageFilename);

  if (isDemoMode()) {
    getDemoBlobStore().set(storageFilename, new Uint8Array(data));
    return;
  }

  await fsp.mkdir(BLOBS_BASE_DIR, { recursive: true });
  await fsp.writeFile(targetPath, data);
}

export async function readEncryptedBlobStream(
  storageFilename: string
): Promise<ReadableStream<Uint8Array>> {
  const targetPath = resolveSafeBlobPath(storageFilename);

  if (isDemoMode()) {
    const bytes = getDemoBlobStore().get(storageFilename);
    if (!bytes) {
      throw new Error("Encrypted blob not found in demo storage.");
    }
    return new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(bytes));
        controller.close();
      },
    });
  }

  // Verify file exists before opening read stream
  await fsp.access(targetPath, fs.constants.R_OK);
  const nodeStream = fs.createReadStream(targetPath);
  return Readable.toWeb(nodeStream) as ReadableStream<Uint8Array>;
}

export async function deleteEncryptedBlob(storageFilename: string): Promise<void> {
  const targetPath = resolveSafeBlobPath(storageFilename);

  if (isDemoMode()) {
    getDemoBlobStore().delete(storageFilename);
    return;
  }

  try {
    await fsp.unlink(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      throw error;
    }
  }
}
