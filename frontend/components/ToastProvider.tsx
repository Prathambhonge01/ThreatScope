"use client";

import React, { createContext, useContext, useState, useCallback } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { CheckCircle2, AlertTriangle, Info, ShieldAlert, X } from "lucide-react";

type ToastTone = "success" | "info" | "warning" | "error";

interface ToastItem {
  id: string;
  title: string;
  message?: string;
  tone: ToastTone;
}

interface ToastContextValue {
  showToast: (title: string, options?: { message?: string; tone?: ToastTone; durationMs?: number }) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const TONE_MAP: Record<ToastTone, { icon: React.ElementType; border: string; iconColor: string }> = {
  success: { icon: CheckCircle2, border: "border-emerald-500/40", iconColor: "text-emerald-400" },
  info: { icon: Info, border: "border-[#00D9FF]/40", iconColor: "text-[#00D9FF]" },
  warning: { icon: AlertTriangle, border: "border-amber-500/40", iconColor: "text-amber-400" },
  error: { icon: ShieldAlert, border: "border-red-500/45", iconColor: "text-red-400" },
};

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (title: string, options?: { message?: string; tone?: ToastTone; durationMs?: number }) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const tone = options?.tone || "info";
      const durationMs = options?.durationMs ?? 4500;
      setToasts((prev) => [...prev.slice(-3), { id, title, message: options?.message, tone }]);
      setTimeout(() => dismiss(id), durationMs);
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      <div
        aria-live="polite"
        className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none"
      >
        <AnimatePresence>
          {toasts.map((toast) => {
            const cfg = TONE_MAP[toast.tone];
            const Icon = cfg.icon;
            return (
              <motion.div
                key={toast.id}
                initial={{ opacity: 0, x: 24, scale: 0.96 }}
                animate={{ opacity: 1, x: 0, scale: 1 }}
                exit={{ opacity: 0, x: 24, scale: 0.96 }}
                transition={{ duration: 0.2 }}
                className={`pointer-events-auto ts-card ${cfg.border} p-3.5 shadow-2xl flex items-start gap-2.5`}
              >
                <Icon className={`h-4 w-4 shrink-0 mt-0.5 ${cfg.iconColor}`} />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold text-[var(--text-primary)]">{toast.title}</div>
                  {toast.message && (
                    <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">{toast.message}</div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismiss(toast.id)}
                  className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  aria-label="Dismiss notification"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used inside ToastProvider");
  return ctx;
}

