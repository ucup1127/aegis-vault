"use client";

export interface VaultAuditLogItem {
  id: string;
  event: string;
  ipAddress: string;
  userAgent: string;
  metadata: Record<string, unknown> | null;
  documentId: string | null;
  createdAt: string;
}

interface AuditLogDrawerProps {
  isOpen: boolean;
  logs: VaultAuditLogItem[];
  onClose: () => void;
}

export function AuditLogDrawer({ isOpen, logs, onClose }: AuditLogDrawerProps) {
  if (!isOpen) {
    return null;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="audit-drawer-title"
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/20 backdrop-blur-sm"
    >
      <div className="flex h-full w-full max-w-md flex-col rounded-l-2xl border-l border-[#E2E8F0] bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-100 px-6 py-4">
          <div>
            <h2
              id="audit-drawer-title"
              className="text-base font-semibold text-[#0F172A]"
            >
              Activity Log
            </h2>
            <p className="mt-0.5 text-xs text-[#64748B]">
              Latest 10 security and document events
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A] transition-colors hover:bg-slate-50"
          >
            Close
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {logs.length === 0 ? (
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-6 text-center text-xs text-[#64748B]">
              No activity recorded yet.
            </div>
          ) : (
            <ul className="space-y-3">
              {logs.map((log) => {
                const isAlertEvent =
                  log.event.includes("FAILED") ||
                  log.event === "RATE_LIMIT_LOCKOUT";

                return (
                  <li
                    key={log.id}
                    className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={
                          isAlertEvent
                            ? "rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-[11px] font-medium text-red-700"
                            : "rounded-full bg-[#EFF6FF] px-2.5 py-0.5 text-[11px] font-medium text-[#1D63DC]"
                        }
                      >
                        {log.event}
                      </span>
                      <span className="font-mono-code text-[11px] text-[#64748B]">
                        {new Date(log.createdAt).toLocaleString()}
                      </span>
                    </div>

                    <div className="mt-2.5 space-y-1 text-xs text-[#64748B]">
                      <p>
                        IP:{" "}
                        <span className="font-mono-code text-[#0F172A]">
                          {log.ipAddress}
                        </span>
                      </p>
                      <p className="truncate">Agent: {log.userAgent}</p>
                      {log.documentId && (
                        <p className="truncate">
                          Document:{" "}
                          <span className="font-mono-code">
                            {log.documentId}
                          </span>
                        </p>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
