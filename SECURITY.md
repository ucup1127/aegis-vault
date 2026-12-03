# Security Architecture & Threat Model

Aegis Vault is engineered around a **Zero-Knowledge** trust boundary: even if the host database, blob storage volume, or application server memory is inspected, plaintext documents and document titles remain unrecoverable without the owner's Master Passphrase.

---

## 1. Threat Model & Trust Boundaries

| Asset / Surface | Threat Vector | Mitigation |
| --- | --- | --- |
| **Stored Files & Titles** | Database dump, disk theft, cloud snapshot leak | Encrypted client-side via `AES-256-GCM` before upload; database stores only `encryptedTitle` and opaque `<uuid>.enc` file pointers. |
| **Passphrase Persistence** | XSS reading `localStorage`, session theft | Master Passphrase is stored strictly in volatile React state (`VaultContext`) and cleared on manual lock, page reload, or 10-minute idle timeout. |
| **Brute-Force Login** | Credential stuffing / password guessing | Redis IP rate-limiter blocks after **3 failed attempts in 15 minutes** (HTTP `429`), records `RATE_LIMIT_LOCKOUT`, and optionally alerts via Telegram. |
| **Timing Side-Channels** | Character-by-character TOTP or hash oracle | Both `verifyTotpCode` (`src/core/totp.ts`) and `verifyAdminPassword` (`src/lib/auth.ts`) use `crypto.timingSafeEqual`; TOTP evaluates the entire drift window without early return. |
| **XSS & Clickjacking** | Injected scripts, iframe embedding, MIME sniffing | Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and zero inline JS/CSS. |
| **Path Traversal** | Malicious filenames overwriting system files | Original client filenames are discarded; blobs are saved exclusively as `<random-uuid>.enc` verified against `storage/blobs/` prefix (`src/lib/storage.ts`). |
| **Lateral Network Movement** | Compromised app reaching external/DB ports | `vault-db` and `vault-redis` sit on an `internal: true` Docker bridge (`internal_net`); `vault-app` binds only to `127.0.0.1:3050` behind Cloudflare Tunnel. |

---

## 2. Cryptographic Specifications

### Client-Side Encryption (`src/core/client-crypto.ts`)
- **Key Derivation Function:** `PBKDF2` with `HMAC-SHA256` and **`310,000` iterations** (`deriveKey`), producing a non-extractable 256-bit `CryptoKey`.
- **Authenticated Encryption:** `AES-256-GCM` with a 128-bit authentication tag.
- **Nonce / Salt Hygiene:** Every `encryptBlob()` call generates a fresh **16-byte random salt** and **12-byte random IV** via `crypto.getRandomValues()`.
- **Binary Blob Format:** `[ salt (16B) | iv (12B) | ciphertext + GCM tag (16B) ]`.
- **Memory Cleanup:** In-memory preview creates ephemeral `Blob` object URLs (`URL.createObjectURL`) and immediately revokes them (`URL.revokeObjectURL`) when the modal closes or unmounts.

### Custom Rolling Code Engine (`src/core/totp.ts`)
- **Algorithm:** Independent `HMAC-SHA256` TOTP implementation with 32-byte (256-bit) random secrets (`Base32` / `Hex`).
- **Parameters:** Default **8-character** code, **60-second** step interval, and clock-drift tolerance `window = 1` (`-1`, `0`, `+1` steps).
- **Constant-Time Verification:** Normalizes candidate inputs to fixed-length buffers and compares every offset across `[-window, +window]` with `crypto.timingSafeEqual`.

### Password Hashing & Session Tokens (`src/lib/auth.ts`, `src/lib/session.ts`)
- **Password Storage:** `scrypt` (`crypto.scryptSync` with 16-byte random salt and 64-byte derived key) verified via `crypto.timingSafeEqual`.
- **Session Cookie:** HS256-signed JWT with **10-minute (`600s`)** expiration stored in an `HttpOnly`, `SameSite=Strict`, `Secure` (in production) cookie (`aegis_session`), enforced across `/api/vault/*` by `src/middleware.ts` and inside every route handler.

---

## 3. Docker Network Isolation (`docker-compose.yml`)

```text
Internet <---> Cloudflare Tunnel <---> 127.0.0.1:3050 [vault-app]
                                                           |
                                               (internal_net: internal=true)
                                                           |
                                              +------------+------------+
                                              |                         |
                                         [vault-db]               [vault-redis]
                                     (postgres:16-alpine)        (redis:7-alpine)
```

- **`internal_net` (`internal: true`):** Blocks all outbound internet routing from PostgreSQL and Redis containers.
- **Non-Root Container Execution:** `Dockerfile` runs Next.js as UID `1001` (`nextjs:nodejs`) with isolated ownership over `/app/storage/blobs`.
- **Localhost Port Binding:** `127.0.0.1:3050:3000` prevents direct LAN or WAN access to the application port, forcing all external traffic through an authenticated reverse proxy / Cloudflare Tunnel.
