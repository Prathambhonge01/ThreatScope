"use client";

import React, { useEffect, useRef, useState } from "react";
import { RefreshCw, Shield, ShieldAlert, Eye, Bot } from "lucide-react";
import { SYNC_OPTIONS } from "@/lib/use-auto-refresh";
import { UserRole } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useUiPreferences } from "@/lib/ui-preferences";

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

export type AiOrbState = "idle" | "analyzing" | "streaming" | "verified" | "error";

const AI_ORB_STYLES: Record<AiOrbState, { gradient: string; ring: string; label: string }> = {
  idle: {
    gradient: "from-[#8B5CF6]/85 to-[#3B82F6]/85 shadow-[0_0_12px_rgba(139,92,246,0.25)]",
    ring: "border-[#8B5CF6]/30",
    label: "AI Analyst idle",
  },
  analyzing: {
    gradient: "from-[#8B5CF6] to-[#00D9FF] shadow-[0_0_22px_rgba(139,92,246,0.5)]",
    ring: "border-[#00D9FF]/55",
    label: "AI Analyst analyzing telemetry",
  },
  streaming: {
    gradient: "from-[#00D9FF] to-[#8B5CF6] shadow-[0_0_24px_rgba(0,217,255,0.55)]",
    ring: "border-[#00D9FF]/65",
    label: "AI Analyst streaming tool evidence",
  },
  verified: {
    gradient: "from-[#10B981] to-[#00D9FF] shadow-[0_0_16px_rgba(16,185,129,0.4)]",
    ring: "border-[#10B981]/50",
    label: "AI investigation verified",
  },
  error: {
    gradient: "from-[#EF4444] to-[#F59E0B] shadow-[0_0_16px_rgba(239,68,68,0.4)]",
    ring: "border-[#EF4444]/55",
    label: "AI investigation error",
  },
};

/**
 * State-accurate AI Intelligence Orb: animates only during active analysis/streaming
 * when visible in viewport and allowed by visual/reduced-motion preferences.
 */
export const AiIntelligenceOrb: React.FC<{
  state?: AiOrbState;
  size?: "sm" | "md" | "lg";
  className?: string;
}> = ({ state = "idle", size = "md", className }) => {
  const ref = useRef<HTMLDivElement>(null);
  const inViewAndVisible = useInViewPause(ref);
  const { shouldAnimate, visualMode } = useUiPreferences();

  const isActive = state === "analyzing" || state === "streaming";
  const animateNow = isActive && inViewAndVisible && shouldAnimate;
  const style = AI_ORB_STYLES[state];
  const sizeCls =
    size === "sm" ? "h-7 w-7 rounded-lg" : size === "lg" ? "h-10 w-10 rounded-2xl" : "h-8 w-8 rounded-xl";
  const iconCls = size === "sm" ? "h-3.5 w-3.5" : size === "lg" ? "h-5 w-5" : "h-4 w-4";

  return (
    <div
      ref={ref}
      role="status"
      aria-label={style.label}
      title={style.label}
      className={cn(
        "relative inline-flex items-center justify-center bg-gradient-to-br text-white shrink-0 transition-all duration-300",
        sizeCls,
        style.gradient,
        animateNow && "ai-breathe",
        className
      )}
    >
      {animateNow && visualMode === "cinematic" && (
        <span
          aria-hidden="true"
          className={cn("absolute -inset-1 rounded-[inherit] border animate-ping opacity-40", style.ring)}
        />
      )}
      <Bot className={iconCls} />
    </div>
  );
};
