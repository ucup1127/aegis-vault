"use client";

import { useEffect, useState } from "react";
import {
  CLIENT_TOTP_CODE_LENGTH,
  CLIENT_TOTP_STEP_SECONDS,
  generateClientTotpCode,
  getClientTotpRemainingSeconds,
} from "@/core/client-totp";
import { DEMO_DEFAULT_PASSWORD, DEMO_DEFAULT_TOTP_SECRET } from "@/lib/env";

interface DemoTotpWidgetProps {
  onFillDemoCredentials: (password: string, totpCode: string) => void;
}

export function DemoTotpWidget({ onFillDemoCredentials }: DemoTotpWidgetProps) {
  const isPublicDemoEnabled = process.env.NEXT_PUBLIC_DEMO_MODE === "true";
  const [code, setCode] = useState<string>("--------");
  const [remainingSeconds, setRemainingSeconds] = useState<number>(
    CLIENT_TOTP_STEP_SECONDS
  );
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    if (!isPublicDemoEnabled) {
      return;
    }

    let cancelled = false;

    const refresh = async () => {
      const now = Date.now();
      const rem = getClientTotpRemainingSeconds(CLIENT_TOTP_STEP_SECONDS, now);
      try {
        const nextCode = await generateClientTotpCode(
          DEMO_DEFAULT_TOTP_SECRET,
          CLIENT_TOTP_CODE_LENGTH,
          CLIENT_TOTP_STEP_SECONDS,
          now
        );
        if (!cancelled) {
          setCode(nextCode);
          setRemainingSeconds(rem);
        }
      } catch {
        if (!cancelled) {
          setCode("ERR00000");
        }
      }
    };

    void refresh();
    const interval = window.setInterval(() => {
      void refresh();
    }, 1000);

    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [isPublicDemoEnabled]);

  if (!isPublicDemoEnabled) {
    return null;
  }

  const handleCopy = async () => {
    if (!code || code.includes("-")) return;
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <aside
      aria-label="Sandbox Demo Credentials"
      className="w-full max-w-md rounded-2xl border border-blue-200/80 bg-white p-6 shadow-[0_8px_30px_rgb(15,23,42,0.04)]"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 rounded-full bg-[#EFF6FF] px-3 py-1 text-xs font-medium text-[#1D63DC]">
          <span className="h-1.5 w-1.5 rounded-full bg-[#1D63DC]" />
          Sandbox Demo Credentials
        </span>
        <span className="font-mono-code text-xs text-[#64748B]">
          {String(remainingSeconds).padStart(2, "0")}s /{" "}
          {CLIENT_TOTP_STEP_SECONDS}s
        </span>
      </div>

      <div className="mt-4 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="text-xs font-medium text-[#64748B]">
              Demo Passphrase
            </p>
            <p className="mt-0.5 font-mono-code text-sm font-medium text-[#0F172A]">
              {DEMO_DEFAULT_PASSWORD}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onFillDemoCredentials(DEMO_DEFAULT_PASSWORD, code)}
            disabled={code.includes("-")}
            className="rounded-xl border border-blue-200 bg-[#EFF6FF] px-3 py-1.5 text-xs font-medium text-[#1D63DC] transition-colors hover:bg-blue-100 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Auto-Fill Passphrase
          </button>
        </div>

        <div className="mt-4 border-t border-[#E2E8F0] pt-3.5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <p className="text-xs font-medium text-[#64748B]">
                Active Rolling Code
              </p>
              <p className="mt-1 font-mono-code text-xl font-semibold tracking-[0.22em] text-[#0F172A]">
                {code}
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A] transition-colors hover:border-[#1D63DC] hover:text-[#1D63DC]"
            >
              {copied ? "Copied" : "Copy Code"}
            </button>
          </div>

          <progress
            className="aegis-progress mt-3"
            value={remainingSeconds}
            max={CLIENT_TOTP_STEP_SECONDS}
            aria-label="Verification code countdown"
          />
        </div>
      </div>
    </aside>
  );
}
