"use client";

import React from "react";
import { cn } from "@/lib/utils";

export type BadgeVariant =
  | "neutral"
  | "cyan"
  | "blue"
  | "ai"
  | "success"
  | "warning"
  | "critical"
  | "demo";

export type BadgeSize = "xs" | "sm";

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
  size?: BadgeSize;
  dot?: boolean;
  pulse?: boolean;
}

const VARIANT_CLASSES: Record<BadgeVariant, string> = {
  neutral:
    "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]",
  cyan: "bg-[#00D9FF]/12 text-[#00D9FF] border-[#00D9FF]/35",
  blue: "bg-[#3B82F6]/12 text-[#3B82F6] border-[#3B82F6]/35",
  ai: "bg-[#8B5CF6]/15 text-[#C084FC] border-[#8B5CF6]/40",
  success: "bg-[#10B981]/12 text-[#10B981] border-[#10B981]/35",
  warning: "bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/40",
  critical:
    "bg-[#EF4444]/15 text-[var(--status-critical-text)] border-[#EF4444]/40",
  demo: "bg-amber-500/15 text-[var(--status-warning)] border-amber-500/40",
};

const DOT_CLASSES: Record<BadgeVariant, string> = {
  neutral: "bg-[var(--text-muted)]",
  cyan: "bg-[#00D9FF]",
  blue: "bg-[#3B82F6]",
  ai: "bg-[#C084FC]",
  success: "bg-[#10B981]",
  warning: "bg-[#F59E0B]",
  critical: "bg-[#EF4444]",
  demo: "bg-[#F59E0B]",
};

const SIZE_CLASSES: Record<BadgeSize, string> = {
  xs: "px-1.5 py-0.5 text-[10px]",
  sm: "px-2 py-0.5 text-[11px]",
};

export const Badge: React.FC<BadgeProps> = ({
  variant = "neutral",
  size = "xs",
  dot = false,
  pulse = false,
  children,
  className,
  ...rest
}) => {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border font-mono font-semibold uppercase tracking-wider ts-tabular",
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className
      )}
      {...rest}
    >
      {dot && (
        <span className="relative flex h-1.5 w-1.5 shrink-0">
          {pulse && (
            <span
              className={cn(
                "animate-ping absolute inline-flex h-full w-full rounded-full opacity-75",
                DOT_CLASSES[variant]
              )}
            />
          )}
          <span
            className={cn("relative inline-flex rounded-full h-1.5 w-1.5", DOT_CLASSES[variant])}
          />
        </span>
      )}
      {children}
    </span>
  );
};

