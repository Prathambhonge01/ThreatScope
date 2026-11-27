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
 * Restrained SOC badge palette: reserve red strictly for critical threats,
 * and keep high/medium/low restrained and legible.
 */
export function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-rose-500/15 text-rose-400 border-rose-500/40";
    case "high":
      return "bg-orange-500/15 text-orange-300 border-orange-500/35";
    case "medium":
      return "bg-indigo-500/12 text-indigo-300 border-indigo-500/25";
    default:
      return "bg-slate-800/80 text-slate-400 border-slate-700/60";
  }
}

export function statusBadgeClass(status: string): string {
  switch (status.toLowerCase()) {
    case "open":
    case "needs_review":
      return "bg-amber-500/12 text-amber-300 border-amber-500/30";
    case "investigating":
    case "acknowledged":
      return "bg-cyan-500/12 text-cyan-300 border-cyan-500/30";
    case "contained":
    case "blocked":
      return "bg-slate-800 text-slate-200 border-slate-700";
    case "resolved":
    case "approved":
      return "bg-emerald-500/12 text-emerald-400 border-emerald-500/30";
    default:
      return "bg-slate-900 text-slate-400 border-slate-800";
  }
}
