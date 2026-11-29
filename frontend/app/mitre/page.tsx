"use client";

import React, { useCallback, useState } from "react";
import Link from "next/link";
import { Grid3X3, ShieldCheck, ExternalLink } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { cn, formatRelativeTime } from "@/lib/utils";

interface MitreTechniqueRow {
  technique_id: string;
  tactic: string;
  name: string;
  observed_events: number;
  max_risk: number;
  source_ips: string[];
  covered_by_rules: string[];
  last_seen: string | null;
}

interface MitreMatrixResponse {
  techniques: MitreTechniqueRow[];
  total_observed_hits: number;
  active_techniques: number;
}

export default function MitreMatrixPage() {
  const [data, setData] = useState<MitreMatrixResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchMatrix = useCallback(async () => {
    try {
      const res = await apiFetch<MitreMatrixResponse>("/api/mitre/matrix");
      setData(res);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load MITRE ATT&CK matrix");
    } finally {
      setLoading(false);
    }
  }, []);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchMatrix, { defaultIntervalMs: 20000 });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="THREAT INTELLIGENCE • ADVERSARY TACTICS"
        title="MITRE ATT&CK Detection Matrix"
        description="Live mapping of normalized telemetry and enabled detection rules to enterprise MITRE ATT&CK tactics and techniques."
        icon={<Grid3X3 className="h-5 w-5 text-[#00D9FF]" />}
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
          <SkeletonBlock className="h-44" />
          <SkeletonBlock className="h-44" />
          <SkeletonBlock className="h-44" />
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <SocCard className="p-4">
              <div className="text-xs text-[var(--text-secondary)]">Mapped Techniques</div>
              <div className="text-2xl font-bold font-mono text-[var(--text-primary)] mt-1">
                {data?.techniques.length ?? 0}
              </div>
            </SocCard>
            <SocCard className="p-4">
              <div className="text-xs text-[var(--text-secondary)]">Active Observed Techniques</div>
              <div className="text-2xl font-bold font-mono text-[#00D9FF] mt-1">
                {data?.active_techniques ?? 0}
              </div>
            </SocCard>
            <SocCard className="p-4">
              <div className="text-xs text-[var(--text-secondary)]">Total Technique Evidence Hits</div>
              <div className="text-2xl font-bold font-mono text-purple-300 mt-1">
                {data?.total_observed_hits ?? 0}
              </div>
            </SocCard>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {(data?.techniques ?? []).map((t) => {
              const active = t.observed_events > 0;
              return (
                <SocCard
                  key={t.technique_id}
                  accent={t.max_risk >= 85 ? "critical" : active ? "cyan" : "none"}
                  className="p-5 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-[#00D9FF]/15 text-[#00D9FF] border border-[#00D9FF]/30">
                        {t.technique_id}
                      </span>
                      <span className="text-[11px] font-mono text-purple-300">{t.tactic}</span>
                    </div>
                    <h2 className="text-sm font-semibold text-[var(--text-primary)]">{t.name}</h2>
                    <div className="flex items-center justify-between text-xs pt-1">
                      <span className="text-[var(--text-secondary)]">
                        Observed Events:{" "}
                        <strong className={cn("font-mono", active ? "text-white" : "text-slate-500")}>
                          {t.observed_events}
                        </strong>
                      </span>
                      <span className="font-mono text-xs text-amber-300">
                        Peak Risk: {t.max_risk}/100
                      </span>
                    </div>
                  </div>

                  <div className="space-y-2 border-t border-[var(--border-default)] pt-3 text-[11px]">
                    <div className="flex items-center gap-1.5 text-emerald-300">
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">
                        {t.covered_by_rules.length > 0
                          ? `Rules: ${t.covered_by_rules.join(", ")}`
                          : "Behavioral telemetry match"}
                      </span>
                    </div>

                    {t.source_ips.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {t.source_ips.map((ip) => (
                          <Link
                            key={ip}
                            href={`/intel?ip=${encodeURIComponent(ip)}`}
                            className="inline-flex items-center gap-1 font-mono px-2 py-0.5 rounded bg-[var(--bg-inset)] border border-[var(--border-default)] text-sky-400 hover:border-[#00D9FF]/50"
                          >
                            {ip} <ExternalLink className="h-2.5 w-2.5" />
                          </Link>
                        ))}
                      </div>
                    )}

                    <div className="text-[10px] font-mono text-[var(--text-muted)]">
                      Last seen: {t.last_seen ? formatRelativeTime(t.last_seen) : "No hits yet"}
                    </div>
                  </div>
                </SocCard>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

