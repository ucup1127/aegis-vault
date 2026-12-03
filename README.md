# Aegis Vault — Personal Zero-Knowledge Encrypted Vault

A self-hosted, zero-knowledge personal document vault built with **Next.js (App Router)**, **TypeScript**, **Web Crypto API**, **PostgreSQL (Prisma)**, and **Redis**. Documents and document titles are encrypted and decrypted exclusively inside your browser's volatile memory—the server only ever stores opaque ciphertext blobs and encrypted metadata.

---

## Key Features

- **100% Client-Side Zero-Knowledge Encryption:** Files and titles are encrypted in the browser (`src/core/client-crypto.ts`) using **AES-256-GCM** with keys derived from your Master Passphrase via **PBKDF2-HMAC-SHA256** (`310,000` iterations, fresh 16-byte salt & 12-byte IV per blob).
- **Volatile RAM Key Management:** Your Master Passphrase exists **only in React memory** (`src/context/VaultContext.tsx`)—never written to `localStorage`, `sessionStorage`, or cookies. Includes a **10-minute idle auto-lock** timer and manual **Lock** button.
- **Custom 2-Factor Gate (Password + HMAC-SHA256 TOTP):** Login (`POST /api/auth/login`) requires both your `scrypt`-hashed Master Password and an 8-digit rolling code verified in constant time (`crypto.timingSafeEqual`) with `±1` step clock-drift tolerance (`src/core/totp.ts`).
- **Brute-Force Protection & Audit Trail:** Redis-backed IP rate-limiting locks out an IP with HTTP `429` after **3 failed login attempts in 15 minutes**, logs all auth and document actions to PostgreSQL (`AuditLog`), and optionally dispatches async Telegram webhook alerts.
- **Ephemeral In-Memory Preview:** Encrypted blobs are streamed from `/api/vault/documents/[id]/download`, decrypted in browser RAM, rendered via temporary `URL.createObjectURL()`, and immediately revoked (`URL.revokeObjectURL()`) when closed.
- **Sandbox / Demo Mode:** Dual-mode fallback (`DEMO_MODE=true` + `NEXT_PUBLIC_DEMO_MODE=true`) runs completely in memory without PostgreSQL or Redis, complete with an interactive client-side TOTP simulator widget.

---

## Architecture & Zero-Knowledge Data Flow

```mermaid
flowchart LR
  subgraph Browser["Client Browser (Trusted Zone)"]
    Pass["Master Passphrase (RAM Only)"]
    KDF["PBKDF2-SHA256 (310,000 iter)"]
    AES["AES-256-GCM Encrypt / Decrypt"]
    Preview["Ephemeral Blob URL Viewer"]
  end

  subgraph Server["Next.js App Server (Zero-Knowledge Zone)"]
    Auth["2FA Gate (scrypt + HMAC-SHA256 TOTP)"]
    RL["Redis Rate Limiter (3 fails / 15m)"]
    API["/api/vault/* (HttpOnly JWT 10m)"]
  end

  subgraph Storage["Isolated Internal Network"]
    PG["PostgreSQL (Encrypted Titles + AuditLog)"]
    Disk["./storage/blobs/<uuid>.enc"]
  end

  Pass --> KDF --> AES
  AES -- "Encrypted Title + [16B Salt | 12B IV | Ciphertext]" --> API
  API --> PG
  API --> Disk
  API -- "Raw Encrypted Stream" --> AES --> Preview
  Auth --> RL
```

---

## Project Structure

```text
src/
  core/
    totp.ts             # Custom HMAC-SHA256 rolling code engine (Node.js crypto)
    client-totp.ts      # Browser Web Crypto TOTP simulator (Demo Mode)
    client-crypto.ts    # PBKDF2 + AES-256-GCM blob & title encryption
  lib/
    auth.ts             # scrypt password check + TOTP verification + audit logging
    session.ts          # Edge-compatible HS256 JWT (10m TTL, HttpOnly/Strict)
    rate-limit.ts       # Redis / Demo-mode IP lockout (3 attempts / 15m)
    storage.ts          # UUID .enc blob storage with path traversal guard
    db.ts               # PrismaClient + Demo-mode in-memory repository
    alerts.ts           # Optional async Telegram webhook alerts
  app/
    page.tsx            # Lock Screen (LoginGate + optional DemoTotpWidget)
    vault/page.tsx      # Cloud-Paper Vault Dashboard
    api/                # Auth & Encrypted Document Route Handlers
scripts/
  init-credentials.ts   # Interactive CLI to generate .env secrets & hashes
  totp-cli.ts           # Offline TOTP code generator reading local .env
prisma/
  schema.prisma         # Document & AuditLog models
```

---

## Quick Start: Demo Mode (Local or Vercel)

Run the full Zero-Knowledge UI and APIs without setting up PostgreSQL or Redis:

```bash
npm install
```

Create `.env.local` (or set environment variables):

```env
DEMO_MODE=true
NEXT_PUBLIC_DEMO_MODE=true
```

Start the development server:

```bash
npm run dev
```

Open `http://localhost:3000`. Use the **Sandbox Demo Credentials** card (`aegis-demo-2026` + live rolling TOTP) to auto-fill and unlock the vault.

---

## Self-Hosted Production Deployment (Docker + Home Server)

### 1. Generate Production Credentials

Run the interactive credential generator:

```bash
npm run init:vault
```

Copy the generated output into `.env` (never commit `.env` to Git). Keep a backup of `TOTP_SECRET` offline so you can generate rolling codes anytime via:

```bash
npm run totp
```

### 2. Start Isolated Docker Stack

```bash
docker compose up -d --build
```

Push the Prisma schema to the PostgreSQL container on initial setup:

```bash
docker compose exec vault-app prisma db push
```

`vault-app` binds strictly to `127.0.0.1:3050` on the host. Neither `vault-db` nor `vault-redis` has external port bindings or outbound internet access (`internal_net` with `internal: true`).

### 3. Expose Privately via Cloudflare Tunnel

Route your private subdomain (e.g., `vault.yourdomain.com`) to `http://127.0.0.1:3050` in your `cloudflared` tunnel configuration so the vault is accessible over HTTPS without opening inbound firewall ports on your home router.

---

## Testing & Verification

```bash
npm test        # Run crypto & API integration tests (Vitest)
npm run typecheck
npm run build
```
