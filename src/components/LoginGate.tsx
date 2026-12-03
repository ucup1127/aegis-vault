"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { DemoTotpWidget } from "@/components/DemoTotpWidget";
import { useVault } from "@/context/VaultContext";
import {
  CLIENT_TOTP_CODE_LENGTH,
  CLIENT_TOTP_STEP_SECONDS,
  generateClientTotpCode,
} from "@/core/client-totp";
import { DEMO_DEFAULT_PASSWORD, DEMO_DEFAULT_TOTP_SECRET } from "@/lib/env";

interface LoginGateProps {
  initialDemoMode?: boolean;
}

export function LoginGate({ initialDemoMode = false }: LoginGateProps) {
  const router = useRouter();
  const { unlockVault } = useVault();

  const [isDemoQuery, setIsDemoQuery] = useState<boolean>(initialDemoMode);
  const [password, setPassword] = useState<string>("");
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [totpCode, setTotpCode] = useState<string>("");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("demo") === "1" || params.get("demo") === "true") {
      setIsDemoQuery(true);
    }
  }, []);

  const handleFillDemo = (demoPassword: string, demoCode: string) => {
    setPassword(demoPassword);
    setTotpCode(demoCode);
    setErrorMessage(null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    const cleanedTotp = totpCode.trim();
    if (!password || cleanedTotp.length < 6) {
      setErrorMessage(
        "Please enter both your Master Passphrase and 8-digit verification code."
      );
      return;
    }

    setIsSubmitting(true);
    try {
      if (isDemoQuery) {
        const expectedCode = await generateClientTotpCode(
          DEMO_DEFAULT_TOTP_SECRET,
          CLIENT_TOTP_CODE_LENGTH,
          CLIENT_TOTP_STEP_SECONDS,
          Date.now()
        );
        if (password !== DEMO_DEFAULT_PASSWORD || cleanedTotp !== expectedCode) {
          setErrorMessage(
            "Invalid demo credentials. Use the Auto-Fill button in the Sandbox Demo card below."
          );
          return;
        }
        unlockVault(password, true);
        setPassword("");
        setTotpCode("");
        router.push("/vault");
        return;
      }

      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          password,
          totpCode: cleanedTotp,
        }),
      });

      const payload = (await response.json().catch(() => ({}))) as {
        authenticated?: boolean;
        error?: string;
      };

      if (!response.ok) {
        if (response.status === 429) {
          const retryAfter = response.headers.get("retry-after");
          setErrorMessage(
            retryAfter
              ? `Too many failed attempts. Please wait ${retryAfter} seconds before trying again.`
              : payload.error || "Too many failed attempts. Please try again later."
          );
        } else {
          setErrorMessage(
            payload.error || "Invalid credentials. Please try again."
          );
        }
        return;
      }

      unlockVault(password, false);
      setPassword("");
      setTotpCode("");
      router.push("/vault");
    } catch {
      setErrorMessage("Unable to reach the authentication server.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-[#F3F7FB] px-4 py-12">
      <div className="flex w-full max-w-md flex-col items-center gap-5">
        <section className="w-full rounded-2xl border border-[#E2E8F0] bg-white p-8 shadow-[0_8px_30px_rgb(15,23,42,0.04)]">
          <div className="text-center">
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
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="m9 12 2 2 4-4" />
              </svg>
            </div>
            <h1 className="mt-4 text-2xl font-semibold tracking-tight text-[#0F172A]">
              {isDemoQuery ? "Personal Vault (Demo)" : "Personal Vault"}
            </h1>
            <p className="mt-1 text-sm text-[#64748B]">
              End-to-end encrypted document storage
            </p>
          </div>

          <form onSubmit={handleSubmit} className="mt-7 space-y-5">
            <div>
              <label
                htmlFor="master-password"
                className="block text-sm font-medium text-[#0F172A]"
              >
                Master Passphrase
              </label>
              <div className="relative mt-1.5">
                <input
                  id="master-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your master passphrase"
                  className="w-full rounded-xl border border-[#CBD5E1] bg-white py-2.5 pl-3.5 pr-11 text-sm text-[#0F172A] placeholder:text-[#94A3B8] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide passphrase" : "Show passphrase"}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] transition-colors hover:text-[#0F172A]"
                >
                  {showPassword ? (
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
                      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
                      <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
                      <line x1="1" y1="1" x2="23" y2="23" />
                    </svg>
                  ) : (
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
                      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  )}
                </button>
              </div>
            </div>

            <div>
              <label
                htmlFor="totp-code"
                className="block text-sm font-medium text-[#0F172A]"
              >
                Rolling Verification Code
              </label>
              <input
                id="totp-code"
                name="totpCode"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                required
                value={totpCode}
                onChange={(e) =>
                  setTotpCode(
                    e.target.value.replace(/[^0-9A-Za-z]/g, "").slice(0, 8)
                  )
                }
                placeholder="00000000"
                className="mt-1.5 w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-center font-mono-code text-lg font-medium tracking-[0.35em] text-[#0F172A] placeholder:text-[#94A3B8] transition-colors focus:border-[#1D63DC] focus:ring-4 focus:ring-blue-500/10 focus:outline-none"
              />
            </div>

            {errorMessage && (
              <div
                role="alert"
                className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-700"
              >
                {errorMessage}
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full rounded-xl bg-[#1D63DC] py-3 text-sm font-medium text-white transition-colors hover:bg-[#1652B8] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isSubmitting ? "Verifying..." : "Unlock Vault"}
            </button>
          </form>
        </section>

        <DemoTotpWidget
          visible={isDemoQuery}
          onFillDemoCredentials={handleFillDemo}
        />

        <p className="text-center text-xs text-[#64748B]">
          Keys are derived locally via PBKDF2 and held only in browser memory.
        </p>
      </div>
    </main>
  );
}