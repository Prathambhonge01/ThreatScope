import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatRelativeTime(iso: string): string {
  const date = new Date(iso);
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return `${Math.max(1, diffSec)}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-[#EF4444]/15 text-red-400 border-[#EF4444]/40";
    case "high":
      return "bg-[#F59E0B]/15 text-amber-300 border-[#F59E0B]/40";
    case "medium":
      return "bg-[#3B82F6]/15 text-sky-300 border-[#3B82F6]/35";
    default:
      return "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]";
  }
}

export function statusBadgeClass(status: string): string {
  switch (status.toLowerCase()) {
    case "open":
    case "needs_review":
    case "pending_review":
      return "bg-[#F59E0B]/15 text-amber-300 border-[#F59E0B]/40";
    case "investigating":
    case "acknowledged":
      return "bg-[#00D9FF]/12 text-[#00D9FF] border-[#00D9FF]/35";
    case "contained":
    case "verified_blocked":
    case "blocked":
      return "bg-[#8B5CF6]/15 text-[#C084FC] border-[#8B5CF6]/40";
    case "resolved":
    case "approved":
    case "parsed":
      return "bg-[#10B981]/15 text-emerald-400 border-[#10B981]/40";
    case "false_positive":
    case "failed":
      return "bg-[#EF4444]/15 text-red-400 border-[#EF4444]/40";
    default:
      return "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]";
  }
}

export function originBadgeClass(origin: string): string {
  switch (origin.toLowerCase()) {
    case "live":
      return "bg-[#10B981]/15 text-emerald-400 border-[#10B981]/35";
    case "imported":
      return "bg-[#3B82F6]/15 text-sky-300 border-[#3B82F6]/35";
    case "historical":
      return "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]";
    case "synthetic":
      return "bg-[#F59E0B]/15 text-amber-300 border-[#F59E0B]/35";
    default:
      return "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]";
  }
}
