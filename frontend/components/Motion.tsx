"use client";

import React, { useEffect, useRef, useState } from "react";
import { RefreshCw, Shield, ShieldAlert, Eye } from "lucide-react";
import { SYNC_OPTIONS } from "@/lib/use-auto-refresh";
import { UserRole } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * Smoothly interpolates numeric KPI values using requestAnimationFrame.
 */
export const AnimatedNumber: React.FC<{ value: number; className?: string }> = ({
  value,
  className,
}) => {
  const [display, setDisplay] = useState<number>(value);
  const prevRef = useRef<number>(value);

  useEffect(() => {
    const start = prevRef.current;
    const end = value;
    if (start === end) return;

    const duration = 420;
    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const t = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(Math.round(start + (end - start) * eased));
      if (t < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        prevRef.current = end;
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [value]);

  return <span className={className}>{display.toLocaleString()}</span>;
};

/**
 * Crisp RBAC Role Badge aligned with ThreatScope 2.0 semantic tokens.
 */
export const RoleBadge: React.FC<{ role: UserRole | string; size?: "sm" | "md" }> = ({
  role,
  size = "sm",
}) => {
  const normalized = role.toLowerCase();
  const config =
    normalized === "admin"
      ? {
          label: "ADMIN",
          icon: ShieldAlert,
          cls: "bg-[#8B5CF6]/15 text-[#C084FC] border-[#8B5CF6]/40",
        }
      : normalized === "analyst"
      ? {
          label: "ANALYST",
          icon: Shield,
          cls: "bg-[#00D9FF]/12 text-[#00D9FF] border-[#00D9FF]/35",
        }
      : {
          label: "VIEWER",
          icon: Eye,
          cls: "bg-[#10B981]/15 text-emerald-400 border-[#10B981]/35",
        };

  const Icon = config.icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-mono uppercase rounded-md border shrink-0",
        size === "sm" ? "text-[10px] px-1.5 py-0.5" : "text-[11px] px-2.5 py-1",
        config.cls
      )}
    >
      <Icon className={size === "sm" ? "h-2.5 w-2.5" : "h-3 w-3"} />
      {config.label}
    </span>
  );
};

/**
 * Automatic data-fetching status & interval selector bar.
 */
export const AutoSyncBar: React.FC<{
  intervalMs: number;
  setIntervalMs: (ms: number) => void;
  isSyncing: boolean;
  lastSyncedAt: Date | null;
  countdownSec: number;
  onSyncNow: () => void;
}> = ({
  intervalMs,
  setIntervalMs,
  isSyncing,
  lastSyncedAt,
  countdownSec,
  onSyncNow,
}) => {
  const active = intervalMs > 0;
  return (
    <div className="inline-flex items-center gap-2 rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-2.5 py-1.5 text-[11px]">
      <span className="relative flex h-2 w-2">
        {active && (
          <span className="live-sonar absolute inline-flex h-full w-full rounded-full bg-[#10B981]" />
        )}
        <span
          className={cn(
            "relative inline-flex rounded-full h-2 w-2",
            active ? "bg-[#10B981]" : "bg-[var(--text-muted)]"
          )}
        />
      </span>

      <span className="font-mono text-[var(--text-secondary)] hidden sm:inline">
        {isSyncing
          ? "Syncing..."
          : active
          ? `Auto-Sync ${countdownSec}s`
          : "Sync Paused"}
      </span>

      {lastSyncedAt && !isSyncing && (
        <span className="font-mono text-[10px] text-[var(--text-muted)] hidden md:inline">
          ({lastSyncedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })})
        </span>
      )}

      <div className="flex items-center border-l border-[var(--border-default)] pl-2 gap-0.5">
        {SYNC_OPTIONS.map((opt) => (
          <button
            key={opt.ms}
            type="button"
            onClick={() => setIntervalMs(opt.ms)}
            className={cn(
              "px-1.5 py-0.5 rounded font-mono text-[10px] transition-colors cursor-pointer",
              intervalMs === opt.ms
                ? "bg-[#3B82F6] text-white font-semibold"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
            )}
          >
            {opt.label}
          </button>
        ))}
      </div>

      <button
        type="button"
        onClick={onSyncNow}
        disabled={isSyncing}
        title="Fetch fresh data now"
        className="p-1 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer disabled:opacity-50"
      >
        <RefreshCw className={cn("h-3.5 w-3.5", isSyncing && "animate-spin text-[#00D9FF]")} />
      </button>
    </div>
  );
};

/**
 * Animated circular Security Posture gauge.
 */
export const PostureGauge: React.FC<{ score: number }> = ({ score }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 20;
  const circumference = 2 * Math.PI * r;
  const dashOffset = circumference - (clamped / 100) * circumference;
  const stroke =
    clamped >= 75 ? "#10B981" : clamped >= 50 ? "#F59E0B" : "#EF4444";

  return (
    <div className="flex items-center gap-2.5 rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-3 py-1.5">
      <div className="relative h-11 w-11 flex items-center justify-center">
        <svg className="h-11 w-11 -rotate-90" viewBox="0 0 48 48">
          <circle
            cx="24"
            cy="24"
            r={r}
            fill="none"
            stroke="var(--border-default)"
            strokeWidth="4"
          />
          <circle
            cx="24"
            cy="24"
            r={r}
            fill="none"
            stroke={stroke}
            strokeWidth="4"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <span className="absolute text-[11px] font-mono font-bold text-[var(--text-primary)]">
          <AnimatedNumber value={clamped} />
        </span>
      </div>
      <div className="leading-tight">
        <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">Posture</div>
        <div className="text-xs font-semibold text-[var(--text-primary)]">
          {clamped >= 75 ? "Healthy" : clamped >= 50 ? "Elevated Risk" : "Critical"}
        </div>
      </div>
    </div>
  );
};
