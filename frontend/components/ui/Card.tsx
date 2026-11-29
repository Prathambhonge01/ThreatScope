"use client";

import React from "react";
import { AlertCircle, Inbox } from "lucide-react";
import { cn } from "@/lib/utils";

interface SocCardProps extends React.HTMLAttributes<HTMLDivElement> {
  interactive?: boolean;
  glass?: boolean;
  accent?: "none" | "cyan" | "blue" | "ai" | "emerald" | "amber" | "critical";
}

const ACCENT_TOP: Record<NonNullable<SocCardProps["accent"]>, string> = {
  none: "",
  cyan: "border-t-2 border-t-[#00D9FF]",
  blue: "border-t-2 border-t-[#3B82F6]",
  ai: "border-t-2 border-t-[#8B5CF6]",
  emerald: "border-t-2 border-t-[#10B981]",
  amber: "border-t-2 border-t-[#F59E0B]",
  critical: "border-t-2 border-t-[#EF4444]",
};

export const SocCard: React.FC<SocCardProps> = ({
  children,
  className,
  interactive = false,
  glass = false,
  accent = "none",
  ...rest
}) => {
  return (
    <div
      className={cn(
        glass ? "ts-glass rounded-[0.875rem]" : "ts-card",
        interactive && "ts-card-interactive",
        ACCENT_TOP[accent],
        className
      )}
      {...rest}
    >
      {children}
    </div>
  );
};

export const ErrorBanner: React.FC<{ message: string; className?: string }> = ({
  message,
  className,
}) => (
  <div
    role="alert"
    className={cn(
      "rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[var(--status-critical-text)] flex items-center gap-2",
      className
    )}
  >
    <AlertCircle className="h-4 w-4 text-[#EF4444] shrink-0" />
    <span>{message}</span>
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description?: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="py-12 px-4 text-center flex flex-col items-center justify-center gap-2">
    <div className="h-10 w-10 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-default)] flex items-center justify-center text-[var(--text-muted)]">
      <Inbox className="h-5 w-5" />
    </div>
    <div className="text-sm font-semibold text-[var(--text-primary)]">{title}</div>
    {description && (
      <div className="text-xs text-[var(--text-secondary)] max-w-md">{description}</div>
    )}
    {action && <div className="mt-2">{action}</div>}
  </div>
);

export const SkeletonBlock: React.FC<{ className?: string }> = ({ className }) => (
  <div className={cn("rounded-2xl skeleton-shimmer border border-[var(--border-default)]", className)} />
);

