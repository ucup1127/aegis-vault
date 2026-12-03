"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useRouter } from "next/navigation";
import { clearDemoStorage } from "@/lib/demo-storage";

export const AUTO_LOCK_IDLE_SECONDS = 600; // 10 minutes

interface VaultContextValue {
  /** Zero-knowledge passphrase held exclusively in React memory (never persisted). */
  passphrase: string | null;
  isUnlocked: boolean;
  isDemoSession: boolean;
  remainingLockSeconds: number;
  unlockVault: (secretPassphrase: string, demoMode?: boolean) => void;
  lockVault: (redirectToLogin?: boolean) => Promise<void>;
  touchActivity: () => void;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function VaultProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [passphrase, setPassphrase] = useState<string | null>(null);
  const [isDemoSession, setIsDemoSession] = useState<boolean>(false);
  const [remainingLockSeconds, setRemainingLockSeconds] = useState<number>(
    AUTO_LOCK_IDLE_SECONDS
  );
  const lastActivityRef = useRef<number>(Date.now());
  const lockingRef = useRef<boolean>(false);

  const touchActivity = useCallback(() => {
    lastActivityRef.current = Date.now();
    setRemainingLockSeconds(AUTO_LOCK_IDLE_SECONDS);
  }, []);

  const unlockVault = useCallback(
    (secretPassphrase: string, demoMode: boolean = false) => {
      lastActivityRef.current = Date.now();
      lockingRef.current = false;
      setPassphrase(secretPassphrase);
      setIsDemoSession(demoMode);
      setRemainingLockSeconds(AUTO_LOCK_IDLE_SECONDS);
    },
    []
  );

  const lockVault = useCallback(
    async (redirectToLogin: boolean = true) => {
      if (lockingRef.current) return;
      lockingRef.current = true;

      const wasDemo = isDemoSession;
      setPassphrase(null);
      setIsDemoSession(false);
      setRemainingLockSeconds(0);

      if (wasDemo) {
        clearDemoStorage();
        lockingRef.current = false;
        if (redirectToLogin) {
          router.replace("/?demo=1");
        }
        return;
      }

      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          credentials: "same-origin",
        });
      } catch {
        // Ignore network errors while locking locally
      } finally {
        lockingRef.current = false;
        if (redirectToLogin) {
          router.replace("/");
        }
      }
    },
    [isDemoSession, router]
  );

  useEffect(() => {
    if (passphrase === null) {
      return;
    }

    const handleActivity = () => {
      const now = Date.now();
      if (now - lastActivityRef.current >= 2000) {
        lastActivityRef.current = now;
        setRemainingLockSeconds(AUTO_LOCK_IDLE_SECONDS);
      }
    };

    const events: Array<keyof WindowEventMap> = [
      "pointerdown",
      "keydown",
      "scroll",
      "touchstart",
    ];
    for (const evt of events) {
      window.addEventListener(evt, handleActivity, { passive: true });
    }

    const timer = window.setInterval(() => {
      const elapsedSec = Math.floor(
        (Date.now() - lastActivityRef.current) / 1000
      );
      const remaining = Math.max(0, AUTO_LOCK_IDLE_SECONDS - elapsedSec);
      setRemainingLockSeconds(remaining);

      if (remaining <= 0) {
        void lockVault(true);
      }
    }, 1000);

    return () => {
      for (const evt of events) {
        window.removeEventListener(evt, handleActivity);
      }
      window.clearInterval(timer);
    };
  }, [passphrase, lockVault]);

  return (
    <VaultContext.Provider
      value={{
        passphrase,
        isUnlocked: passphrase !== null,
        isDemoSession,
        remainingLockSeconds,
        unlockVault,
        lockVault,
        touchActivity,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) {
    throw new Error("useVault must be used within a VaultProvider.");
  }
  return ctx;
}