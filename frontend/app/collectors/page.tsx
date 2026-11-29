"use client";

import React, { useCallback, useState } from "react";
import { ServerCog, CheckCircle2, AlertTriangle } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, EmptyState, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { cn, formatRelativeTime } from "@/lib/utils";

interface CollectorRow {
  collector: string;
  status: "operational" | "degraded";
  total_events: number;
  parsed_count: number;
  partial_count: number;
  failed_count: number;
  parse_success_pct: number;
  origins: Record<string, number>;
  hosts_monitored: number;
  last_event_at: string;
}

export default function CollectorsHealthPage() {
  const [collectors, setCollectors] = useState<CollectorRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchCollectors = useCallback(async () => {
    try {
      const res = await apiFetch<CollectorRow[]>("/api/collectors");
      setCollectors(res);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load collectors status");
    } finally {
      setLoading(false);
    }
  }, []);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchCollectors, { defaultIntervalMs: 15000 });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="OVERVIEW • INGESTION PIPELINE"
        title="Telemetry Collectors & Parser Health"
        description="Live parse-success metrics, host coverage, and data origins across registered log collectors and webhook feeds."
        icon={<ServerCog className="h-5 w-5 text-[#00D9FF]" />}
        actions={
          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />
        }
      />

      {error && <ErrorBanner message={error} />}

      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <SkeletonBlock className="h-40" />
          <SkeletonBlock className="h-40" />
          <SkeletonBlock className="h-40" />
        </div>
      ) : collectors.length === 0 ? (
        <SocCard className="p-8">
          <EmptyState title="No Active Collectors" description="No telemetry events have been ingested yet." />
        </SocCard>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {collectors.map((c) => (
            <SocCard
              key={c.collector}
              accent={c.status === "operational" ? "emerald" : "amber"}
              className="p-5 space-y-4"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono text-sm font-bold text-[var(--text-primary)]">{c.collector}</div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    {c.hosts_monitored} host(s) • Last event {formatRelativeTime(c.last_event_at)}
                  </div>
                </div>
                <span
                  className={cn(
                    "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono uppercase border",
                    c.status === "operational"
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                      : "bg-amber-500/15 text-amber-300 border-amber-500/35"
                  )}
                >
                  {c.status === "operational" ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <AlertTriangle className="h-3 w-3" />
                  )}
                  {c.status}
                </span>
              </div>

              <div className="space-y-1.5">
                <div className="flex justify-between text-xs">
                  <span className="text-[var(--text-secondary)]">Normalization Parse Rate</span>
                  <span className="font-mono font-semibold text-[#00D9FF]">{c.parse_success_pct}%</span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-[var(--bg-inset)] overflow-hidden">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-[#00D9FF] to-[#10B981]"
                    style={{ width: `${c.parse_success_pct}%` }}
                  />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2 text-center text-xs">
                <div className="rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] p-2">
                  <div className="text-[10px] text-[var(--text-muted)]">Parsed</div>
                  <div className="font-mono font-bold text-emerald-300">{c.parsed_count}</div>
                </div>
                <div className="rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] p-2">
                  <div className="text-[10px] text-[var(--text-muted)]">Partial</div>
                  <div className="font-mono font-bold text-amber-300">{c.partial_count}</div>
                </div>
                <div className="rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] p-2">
                  <div className="text-[10px] text-[var(--text-muted)]">Failed</div>
                  <div className="font-mono font-bold text-red-400">{c.failed_count}</div>
                </div>
              </div>

              <div className="text-[11px] font-mono text-[var(--text-muted)] border-t border-[var(--border-default)] pt-2.5 flex flex-wrap gap-2">
                {Object.entries(c.origins).map(([orig, cnt]) => (
                  <span key={orig} className="px-2 py-0.5 rounded bg-[var(--bg-inset)] text-[var(--text-secondary)]">
                    {orig}: {cnt}
                  </span>
                ))}
              </div>
            </SocCard>
          ))}
        </div>
      )}
    </div>
  );
}

