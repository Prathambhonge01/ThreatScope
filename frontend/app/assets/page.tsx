"use client";

import React, { useCallback, useState } from "react";
import { HardDrive, ShieldAlert } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, EmptyState, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { cn, formatRelativeTime } from "@/lib/utils";

interface MonitoredAsset {
  asset_name: string;
  destination_ip: string;
  source_systems: string[];
  event_count: number;
  critical_high_count: number;
  alert_count: number;
  incident_count: number;
  max_risk: number;
  last_seen: string;
  top_vectors: string[];
  endpoints_count: number;
}

export default function AssetsInventoryPage() {
  const [assets, setAssets] = useState<MonitoredAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchAssets = useCallback(async () => {
    try {
      const res = await apiFetch<MonitoredAsset[]>("/api/assets");
      setAssets(res);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load monitored assets");
    } finally {
      setLoading(false);
    }
  }, []);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchAssets, { defaultIntervalMs: 20000 });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="SECURITY OPERATIONS • ASSET EXPOSURE"
        title="Monitored Assets Inventory"
        description="Real-time host, gateway, and service exposure aggregated from observed telemetry, alerts, and incidents."
        icon={<HardDrive className="h-5 w-5 text-[#00D9FF]" />}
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
        <SkeletonBlock className="h-72" />
      ) : assets.length === 0 ? (
        <SocCard className="p-8">
          <EmptyState title="No Monitored Assets" description="Ingest security telemetry to discover protected hosts." />
        </SocCard>
      ) : (
        <SocCard className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-default)] bg-[var(--bg-secondary)] text-[10px] uppercase font-mono text-[var(--text-muted)]">
                <tr>
                  <th className="px-4 py-3">Asset / Hostname</th>
                  <th className="px-4 py-3">Destination IP</th>
                  <th className="px-4 py-3">Collectors</th>
                  <th className="px-4 py-3">Events (Crit/High)</th>
                  <th className="px-4 py-3">Alerts / Incidents</th>
                  <th className="px-4 py-3">Peak Risk</th>
                  <th className="px-4 py-3">Top Attack Vectors</th>
                  <th className="px-4 py-3 text-right">Last Activity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                {assets.map((a) => (
                  <tr key={a.asset_name} className="hover:bg-[var(--bg-elevated)] transition-colors">
                    <td className="px-4 py-3 font-semibold text-[var(--text-primary)]">{a.asset_name}</td>
                    <td className="px-4 py-3 font-mono text-[#00D9FF]">{a.destination_ip}</td>
                    <td className="px-4 py-3 font-mono text-[var(--text-secondary)]">
                      {a.source_systems.join(", ")}
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <span className="text-[var(--text-primary)]">{a.event_count}</span>{" "}
                      <span className="text-red-400">({a.critical_high_count})</span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[var(--text-secondary)]">
                      {a.alert_count} alerts / {a.incident_count} inc
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1 font-mono font-semibold px-2 py-0.5 rounded border text-[11px]",
                          a.max_risk >= 85
                            ? "bg-red-500/15 text-red-300 border-red-500/35"
                            : a.max_risk >= 65
                            ? "bg-amber-500/15 text-amber-300 border-amber-500/35"
                            : "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                        )}
                      >
                        <ShieldAlert className="h-3 w-3" /> {a.max_risk}/100
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[var(--text-secondary)]">
                      {a.top_vectors.join(", ")}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-[var(--text-muted)]">
                      {formatRelativeTime(a.last_seen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </SocCard>
      )}
    </div>
  );
}

