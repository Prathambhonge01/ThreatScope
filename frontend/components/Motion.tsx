"use client";

import React, { useEffect, useRef, useState } from "react";
import { RefreshCw, Shield, ShieldAlert, Eye, Bot } from "lucide-react";
import { SYNC_OPTIONS } from "@/lib/use-auto-refresh";
import { UserRole } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * Standardized ThreatScope 3.0 motion timing & easing tokens.
 */
export const MOTION_TOKENS = {
  fast: 0.15,
  base: 0.24,
  slow: 0.42,
  easeOut: [0.16, 1, 0.3, 1] as const,
};

/**
 * Pauses continuous animations when the element is scrolled offscreen or the tab is hidden.
 */
export function useInViewPause(ref: React.RefObject<HTMLElement | null>): boolean {
  const [active, setActive] = useState(true);

  useEffect(() => {
    const el = ref.current;
    let inView = true;
    let tabVisible = typeof document !== "undefined" ? document.visibilityState === "visible" : true;

    const update = () => setActive(inView && tabVisible);

    const observer =
      typeof IntersectionObserver !== "undefined" && el
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((entry) => entry.isIntersecting);
              update();
            },
            { threshold: 0.05 }
          )
        : null;

    if (observer && el) observer.observe(el);

    const onVisibility = () => {
      tabVisible = document.visibilityState === "visible";
      update();
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      observer?.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [ref]);

  return active;
}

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
    <div className="inline-flex items-center gap-2 rounded-md bg-[var(--bg-inset)] border border-[var(--border-default)] px-2.5 py-1.5 text-[11px]">
      <span
        className={cn(
          "inline-flex rounded-full h-2 w-2",
          active ? "bg-[#3FB950]" : "bg-[var(--text-muted)]"
        )}
      />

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

export type AiOrbState = "idle" | "analyzing" | "streaming" | "verified" | "error";

const AI_ORB_STYLES: Record<AiOrbState, { tone: string; label: string }> = {
  idle: {
    tone: "bg-[var(--bg-elevated)] border-[#A78BFA]/40 text-[#A78BFA]",
    label: "AI Analyst idle",
  },
  analyzing: {
    tone: "bg-[#6D28D9]/20 border-[#A78BFA]/60 text-[#C4B5FD]",
    label: "AI Analyst running",
  },
  streaming: {
    tone: "bg-[#1F6FEB]/20 border-[#58A6FF]/60 text-[#58A6FF]",
    label: "AI Analyst streaming evidence",
  },
  verified: {
    tone: "bg-[#3FB950]/15 border-[#3FB950]/50 text-[#3FB950]",
    label: "AI investigation verified",
  },
  error: {
    tone: "bg-[#F85149]/15 border-[#F85149]/50 text-[#F85149]",
    label: "AI investigation error",
  },
};

/**
 * Technical AI Investigation Status Indicator (restrained Graphite Engineering style).
 */
export const AiIntelligenceOrb: React.FC<{
  state?: AiOrbState;
  size?: "sm" | "md" | "lg";
  className?: string;
}> = ({ state = "idle", size = "md", className }) => {
  const style = AI_ORB_STYLES[state];
  const sizeCls =
    size === "sm" ? "h-7 w-7 rounded-md" : size === "lg" ? "h-9 w-9 rounded-md" : "h-8 w-8 rounded-md";
  const iconCls = size === "sm" ? "h-3.5 w-3.5" : size === "lg" ? "h-4 w-4" : "h-4 w-4";

  return (
    <div
      role="status"
      aria-label={style.label}
      title={style.label}
      className={cn(
        "inline-flex items-center justify-center border shrink-0 transition-colors duration-150",
        sizeCls,
        style.tone,
        className
      )}
    >
      <Bot className={iconCls} />
    </div>
  );
};
