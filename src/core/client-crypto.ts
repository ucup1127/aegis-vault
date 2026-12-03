/**
 * Zero-Knowledge Client-Side Cryptography Module
 *
 * Uses the Web Crypto API (`window.crypto.subtle`) exclusively so plaintext
 * passphrases and decrypted payloads never leave the client environment.
 *
 * Binary package layout:
 * [ salt (16 bytes) | iv (12 bytes) | ciphertext + 16-byte GCM auth tag ]
 */

export const PBKDF2_ITERATIONS = 310_000;
export const SALT_BYTE_LENGTH = 16;
export const IV_BYTE_LENGTH = 12;
export const GCM_TAG_BYTE_LENGTH = 16;

const HEADER_BYTE_LENGTH = SALT_BYTE_LENGTH + IV_BYTE_LENGTH;
const MIN_ENCRYPTED_PACKAGE_BYTES = HEADER_BYTE_LENGTH + GCM_TAG_BYTE_LENGTH;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getWebCrypto(): Crypto {
  if (typeof window !== "undefined" && window.crypto?.subtle) {
    return window.crypto;
  }
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle) {
    return globalThis.crypto;
  }
  throw new Error("Web Crypto API (crypto.subtle) is unavailable in this environment.");
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

function validatePassphrase(passphrase: string): void {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Passphrase must be a non-empty string.");
  }
}

/**
 * Derives an AES-256-GCM key from a user passphrase and 16-byte salt
 * using PBKDF2-HMAC-SHA256 with 310,000 iterations.
 */
export async function deriveKey(
  passphrase: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  validatePassphrase(passphrase);

  if (!(salt instanceof Uint8Array) || salt.byteLength !== SALT_BYTE_LENGTH) {
    throw new Error(`Salt must be a Uint8Array of exactly ${SALT_BYTE_LENGTH} bytes.`);
  }

  const cryptoApi = getWebCrypto();
  const passphraseBytes = textEncoder.encode(passphrase);

  const baseKey = await cryptoApi.subtle.importKey(
    "raw",
    toArrayBuffer(passphraseBytes),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts an ArrayBuffer using AES-256-GCM with a fresh random 16-byte salt
 * and 12-byte IV. Returns a single contiguous ArrayBuffer:
 * `[salt (16B) + iv (12B) + ciphertext]`.
 */
export async function encryptBlob(
  data: ArrayBuffer,
  passphrase: string
): Promise<ArrayBuffer> {
  if (!(data instanceof ArrayBuffer)) {
    throw new Error("Data to encrypt must be an ArrayBuffer.");
  }
  validatePassphrase(passphrase);

  const cryptoApi = getWebCrypto();
  const salt = cryptoApi.getRandomValues(new Uint8Array(SALT_BYTE_LENGTH));
  const iv = cryptoApi.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));

  const aesKey = await deriveKey(passphrase, salt);
  const ciphertextBuffer = await cryptoApi.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      tagLength: GCM_TAG_BYTE_LENGTH * 8,
    },
    aesKey,
    data
  );

  const ciphertextBytes = new Uint8Array(ciphertextBuffer);
  const packaged = new Uint8Array(HEADER_BYTE_LENGTH + ciphertextBytes.byteLength);
  packaged.set(salt, 0);
  packaged.set(iv, SALT_BYTE_LENGTH);
  packaged.set(ciphertextBytes, HEADER_BYTE_LENGTH);

  return packaged.buffer;
}

/**
 * Decrypts a binary blob created by `encryptBlob`.
 * Throws an error if the passphrase is incorrect or if any byte in the
 * salt, IV, ciphertext, or GCM authentication tag has been tampered with.
 */
export async function decryptBlob(
  encryptedPackage: ArrayBuffer,
  passphrase: string
): Promise<ArrayBuffer> {
  if (!(encryptedPackage instanceof ArrayBuffer)) {
    throw new Error("Encrypted package must be an ArrayBuffer.");
  }
  validatePassphrase(passphrase);

  if (encryptedPackage.byteLength < MIN_ENCRYPTED_PACKAGE_BYTES) {
    throw new Error("Encrypted package is truncated or malformed.");
  }

  const cryptoApi = getWebCrypto();
  const packageBytes = new Uint8Array(encryptedPackage);

  const salt = packageBytes.slice(0, SALT_BYTE_LENGTH);
  const iv = packageBytes.slice(SALT_BYTE_LENGTH, HEADER_BYTE_LENGTH);
  const ciphertext = packageBytes.slice(HEADER_BYTE_LENGTH);

  const aesKey = await deriveKey(passphrase, salt);

  try {
    return await cryptoApi.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        tagLength: GCM_TAG_BYTE_LENGTH * 8,
      },
      aesKey,
      toArrayBuffer(ciphertext)
    );
  } catch {
    throw new Error("Decryption failed: invalid passphrase or corrupted ciphertext.");
  }
}

/**
 * Convenience helper for encrypting UTF-8 text into a zero-knowledge binary package.
 */
export async function encryptText(
  plaintext: string,
  passphrase: string
): Promise<ArrayBuffer> {
  if (typeof plaintext !== "string") {
    throw new Error("Plaintext must be a string.");
  }
  const encoded = textEncoder.encode(plaintext);
  return encryptBlob(toArrayBuffer(encoded), passphrase);
}

/**
 * Convenience helper for decrypting a binary package back into UTF-8 text.
 */
export async function decryptText(
  encryptedPackage: ArrayBuffer,
  passphrase: string
): Promise<string> {
  const plaintextBuffer = await decryptBlob(encryptedPackage, passphrase);
  return textDecoder.decode(new Uint8Array(plaintextBuffer));
}
