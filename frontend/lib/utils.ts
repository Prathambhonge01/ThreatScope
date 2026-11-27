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

/**
 * Crisp solid-surface badge classes aligned with ThreatScope's SOC severity hierarchy.
 */
export function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-[#2a1219] text-red-400 border-red-500/40";
    case "high":
      return "bg-[#271d0f] text-amber-300 border-amber-500/40";
    case "medium":
      return "bg-[#0f2238] text-sky-300 border-sky-500/35";
    default:
      return "bg-[#151e2e] text-slate-300 border-slate-700";
  }
}

export function statusBadgeClass(status: string): string {
  switch (status.toLowerCase()) {
    case "open":
    case "needs_review":
      return "bg-[#271d0f] text-amber-300 border-amber-500/40";
    case "investigating":
    case "acknowledged":
      return "bg-[#0f2238] text-sky-300 border-sky-500/35";
    case "contained":
    case "blocked":
      return "bg-[#1b1933] text-indigo-300 border-indigo-500/35";
    case "resolved":
    case "approved":
      return "bg-[#0e2620] text-emerald-400 border-emerald-500/40";
    default:
      return "bg-[#151e2e] text-slate-400 border-slate-700";
  }
}
