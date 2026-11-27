"use client";

import React, { useEffect, useState, useCallback, useRef } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  Zap,
  ArrowUpRight,
  Flame,
  ShieldCheck,
  X,
  ExternalLink,
  TrendingUp,
  AlertTriangle,
  Shield,
  Eye,
  Radio,
  BarChart3,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from "recharts";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { DashboardOverview, SecurityEvent } from "@/lib/types";
import {
  cn,
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AnimatedNumber, AutoSyncBar, PostureGauge } from "@/components/Motion";
import { GeoThreatMap } from "@/components/GeoThreatMap";

const STAT_CARDS = [
  {
    key: "events",
    label: "Total Events",
    icon: TrendingUp,
    borderTop: "border-t-2 border-t-blue-500",
    iconWrap: "bg-[#112442] text-blue-400 border-blue-500/30",
    valColor: "text-white",
    getValue: (k?: DashboardOverview["kpis"]) => k?.total_events ?? 0,
    getSub: (k?: DashboardOverview["kpis"]) => `${k?.failed_logins ?? 0} failed logins`,
  },
  {
    key: "critical",
    label: "Critical Findings",
    icon: AlertTriangle,
    borderTop: "border-t-2 border-t-red-500",
    iconWrap: "bg-[#2a1219] text-red-400 border-red-500/35",
    valColor: "text-red-400",
    getValue: (k?: DashboardOverview["kpis"]) => k?.critical_events ?? 0,
    getSub: (k?: DashboardOverview["kpis"]) =>
      `${k?.critical_high_threats ?? 0} critical & high total`,
  },
  {
    key: "incidents",
    label: "Open Incidents",
    icon: Flame,
    borderTop: "border-t-2 border-t-amber-500",
    iconWrap: "bg-[#271d0f] text-amber-400 border-amber-500/35",
    valColor: "text-white",
    getValue: (k?: DashboardOverview["kpis"]) => k?.active_incidents ?? 0,
    getSub: (k?: DashboardOverview["kpis"]) => `${k?.open_alerts ?? 0} open alerts awaiting triage`,
  },
  {
    key: "blocked",
    label: "Blocked Threats",
    icon: Shield,
    borderTop: "border-t-2 border-t-emerald-500",
    iconWrap: "bg-[#0e2620] text-emerald-400 border-emerald-500/35",
    valColor: "text-emerald-400",
    getValue: (k?: DashboardOverview["kpis"]) => k?.blocked_events ?? 0,
    getSub: (k?: DashboardOverview["kpis"]) => `${k?.suspicious_ips ?? 0} malicious IPs tracked`,
  },
] as const;

export default function DashboardPage() {
  const { canMutate } = useAuth();
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [hours, setHours] = useState<number>(24);
  const [loading, setLoading] = useState<boolean>(true);
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [autoStream, setAutoStream] = useState<boolean>(false);
  const [newDataNotice, setNewDataNotice] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const prevEventCountRef = useRef<number | null>(null);

  const fetchOverview = useCallback(async () => {
    try {
      const res = await apiFetch<DashboardOverview>(`/api/dashboard/overview?hours=${hours}`);
      if (
        prevEventCountRef.current !== null &&
        res.kpis.total_events > prevEventCountRef.current
      ) {
        const diff = res.kpis.total_events - prevEventCountRef.current;
        setNewDataNotice(`+${diff} new security event${diff > 1 ? "s" : ""} fetched`);
        setTimeout(() => setNewDataNotice(null), 3500);
      }
      prevEventCountRef.current = res.kpis.total_events;
      setData(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [hours]);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(fetchOverview, {
    defaultIntervalMs: 10000,
    wsTypes: ["security_event", "alert", "alert_update", "incident", "incident_update"],
  });

  const handleIngestRealLogs = useCallback(
    async (count = 10) => {
      if (!canMutate) return;
      setIngesting(true);
      try {
        await apiFetch(`/api/datasets/ingest-real?dataset=openssh&count=${count}`, {
          method: "POST",
        });
        await triggerSync();
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setIngesting(false);
      }
    },
    [canMutate, triggerSync]
  );

  // Optional automatic real Loghub stream for live demonstrations (Analyst/Admin only)
  useEffect(() => {
    if (!autoStream || !canMutate) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") {
        void handleIngestRealLogs(4);
      }
    }, 15000);
    return () => clearInterval(timer);
  }, [autoStream, canMutate, handleIngestRealLogs]);

  if (loading && !data) {
    return (
      <div className="space-y-5">
        <div className="h-24 rounded-2xl skeleton-shimmer border border-[#1e293b]" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-2xl skeleton-shimmer border border-[#1e293b]" />
          ))}
        </div>
        <div className="h-72 rounded-2xl skeleton-shimmer border border-[#1e293b]" />
      </div>
    );
  }

  const kpis = data?.kpis;
  const maxVectorCount = Math.max(
    1,
    ...(data?.attack_vectors || []).map((v) => v.count)
  );

  return (
    <div className="space-y-5">
      {/* Header & Controls Bar */}
      <div className="soc-card p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4 animate-fade-up">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              SOC / Overview
            </span>
            <span className="text-slate-600">•</span>
            <span className="px-2 py-0.5 rounded bg-[#0b101b] text-slate-300 border border-[#1e293b]">
              DATASET: LOGHUB + LIVE FEEDS
            </span>
            <span className="text-slate-400">
              {data?.ingestion_health.enabled_rules}/{data?.ingestion_health.total_rules} rules active
            </span>
            {newDataNotice && (
              <span className="px-2 py-0.5 rounded bg-[#0e2620] text-emerald-400 border border-emerald-500/35 animate-fade-up">
                {newDataNotice}
              </span>
            )}
          </div>
          <h1 className="text-xl font-bold text-white mt-1.5 tracking-tight">
            Security Posture &amp; Telemetry
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <PostureGauge score={kpis?.posture_score ?? 80} />

          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />

          <div className="flex rounded-xl border border-[#1e293b] bg-[#0b101b] p-1 text-xs">
            {[
              { label: "24H", val: 24 },
              { label: "7D", val: 168 },
            ].map((opt) => (
              <button
                key={opt.val}
                type="button"
                onClick={() => setHours(opt.val)}
                className={cn(
                  "px-2.5 py-1 rounded-lg font-mono transition-colors cursor-pointer",
                  hours === opt.val
                    ? "bg-blue-600 text-white font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {canMutate && (
            <>
              <button
                type="button"
                onClick={() => setAutoStream((v) => !v)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium transition-colors cursor-pointer",
                  autoStream
                    ? "bg-[#0e2620] text-emerald-300 border-emerald-500/40"
                    : "bg-[#0b101b] text-slate-300 border-[#1e293b] hover:border-[#334155]"
                )}
                title="Automatically stream real Loghub logs every 15s"
              >
                <Radio className={cn("h-3.5 w-3.5", autoStream && "animate-pulse text-emerald-400")} />
                {autoStream ? "Streaming On" : "Auto-Stream"}
              </button>

              <button
                type="button"
                onClick={() => handleIngestRealLogs(10)}
                disabled={ingesting}
                className="soc-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer disabled:opacity-60"
              >
                <Zap className="h-3.5 w-3.5" />
                {ingesting ? "Ingesting..." : "Ingest Real Batch"}
              </button>
            </>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-4 py-2.5 text-xs text-red-300 animate-fade-up">
          {error}
        </div>
      )}

      {/* 4 Solid KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {STAT_CARDS.map((card, idx) => {
          const Icon = card.icon;
          const delayCls =
            idx === 0 ? "delay-1" : idx === 1 ? "delay-2" : idx === 2 ? "delay-3" : "delay-4";
          return (
            <div
              key={card.key}
              className={cn(
                "soc-card soc-card-interactive p-4 animate-fade-up",
                card.borderTop,
                delayCls
              )}
            >
              <div className="flex items-center justify-between mb-3">
                <span className="text-[11px] font-mono uppercase text-slate-400">
                  {card.label}
                </span>
                <div
                  className={cn(
                    "h-8 w-8 rounded-lg border flex items-center justify-center",
                    card.iconWrap
                  )}
                >
                  <Icon className="h-4 w-4" />
                </div>
              </div>
              <div className={cn("text-2xl font-bold font-mono", card.valColor)}>
                <AnimatedNumber value={card.getValue(kpis)} />
              </div>
              <div className="text-[11px] text-slate-400 mt-1">{card.getSub(kpis)}</div>
            </div>
          );
        })}
      </div>

      {/* Event Timeline + Detection Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 soc-card p-5 animate-fade-up delay-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Event Timeline</h3>
              <p className="text-[11px] text-slate-400">
                Normalized event volume and critical detections ({hours === 24 ? "24h" : "7d"})
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] font-mono">
              <span className="flex items-center gap-1.5 text-blue-400">
                <span className="h-2 w-2 rounded-full bg-blue-500" /> Total
              </span>
              <span className="flex items-center gap-1.5 text-red-400">
                <span className="h-2 w-2 rounded-full bg-red-500" /> Critical
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.timeline || []}>
                <defs>
                  <linearGradient id="solidBlueFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#2563eb" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#2563eb" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="solidRedFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis
                  stroke="#64748b"
                  fontSize={11}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b101b",
                    borderColor: "#334155",
                    borderRadius: "10px",
                    fontSize: "12px",
                    color: "#f8fafc",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="total"
                  stroke="#3b82f6"
                  strokeWidth={2}
                  fill="url(#solidBlueFill)"
                  animationDuration={650}
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  stroke="#ef4444"
                  strokeWidth={2}
                  fill="url(#solidRedFill)"
                  animationDuration={650}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Detection Rules + Attack Vectors */}
        <div className="soc-card p-5 flex flex-col justify-between gap-4 animate-fade-up delay-3">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">Detection Summary</h3>
              <Link
                href="/admin"
                className="text-[11px] text-blue-400 hover:text-blue-300 transition-colors"
              >
                Rules →
              </Link>
            </div>
            <div className="space-y-2">
              {(data?.detection_summary || []).slice(0, 5).map((rule) => (
                <div
                  key={rule.code}
                  className="soc-inset rounded-xl px-3 py-2 flex items-center justify-between gap-2 text-xs hover:border-[#334155] transition-colors"
                >
                  <div className="min-w-0">
                    <div className="text-slate-200 font-medium truncate">{rule.name}</div>
                    <div className="text-[10px] font-mono text-slate-500">
                      {rule.is_enabled ? "Enabled" : "Disabled"} • {rule.severity}
                    </div>
                  </div>
                  <span
                    className={cn(
                      "font-mono font-bold shrink-0 text-xs px-2 py-0.5 rounded-md border",
                      rule.hits > 0
                        ? "bg-[#112442] text-blue-300 border-blue-500/30"
                        : "bg-[#151e2e] text-slate-500 border-[#1e293b]"
                    )}
                  >
                    {rule.hits}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-3 border-t border-[#1e293b]">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300 mb-2">
              <BarChart3 className="h-3.5 w-3.5 text-blue-400" />
              Top Attack Vectors
            </div>
            <div className="space-y-2">
              {(data?.attack_vectors || []).slice(0, 3).map((vec) => {
                const pct = Math.round((vec.count / maxVectorCount) * 100);
                return (
                  <div key={vec.raw_type} className="space-y-1">
                    <div className="flex justify-between text-[11px]">
                      <span className="text-slate-300 truncate">{vec.type}</span>
                      <span className="font-mono text-slate-400">{vec.count}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-[#0b101b] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-blue-500 transition-all duration-700 ease-out"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Recent Security Events + Incidents */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-card p-5 animate-fade-up delay-4">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Eye className="h-4 w-4 text-blue-400" />
              <h3 className="text-sm font-semibold text-white">Recent Security Events</h3>
            </div>
            <Link
              href="/events"
              className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 transition-colors"
            >
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1e293b] text-[10px] uppercase font-mono text-slate-500">
                <tr>
                  <th className="py-2 pr-2">Source IP</th>
                  <th className="py-2 px-2">Detection</th>
                  <th className="py-2 px-2">Severity</th>
                  <th className="py-2 pl-2 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e293b]">
                {(data?.recent_events || []).slice(0, 7).map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-[#172033] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 pr-2 font-mono text-sky-400">{ev.source_ip}</td>
                    <td className="py-2.5 px-2 text-slate-200 max-w-[200px] truncate">
                      {ev.rule_triggered.split("|")[0].trim()}
                    </td>
                    <td className="py-2.5 px-2">
                      <span
                        className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                          ev.severity
                        )}`}
                      >
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pl-2 text-right font-mono text-slate-500">
                      {formatRelativeTime(ev.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-card p-5 animate-fade-up delay-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Flame className="h-4 w-4 text-red-400" />
              <h3 className="text-sm font-semibold text-white">
                Recent Security Incidents
              </h3>
            </div>
            <Link
              href="/incidents"
              className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 transition-colors"
            >
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {(data?.recent_incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block soc-inset rounded-xl p-3 hover:border-blue-500/40 hover:bg-[#141d2e] transition-all"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[11px] font-mono text-sky-400 shrink-0">
                      {inc.incident_code}
                    </span>
                    <span className="text-xs font-semibold text-slate-100 truncate">
                      {inc.title}
                    </span>
                  </div>
                  <span
                    className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border shrink-0 ${severityBadgeClass(
                      inc.severity
                    )}`}
                  >
                    {inc.severity}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                  <span>Assignee: {inc.assignee_name}</span>
                  <div className="flex items-center gap-2">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        inc.status
                      )}`}
                    >
                      {inc.status}
                    </span>
                    <span className="font-mono">
                      {formatRelativeTime(inc.updated_at)}
                    </span>
                  </div>
                </div>
              </Link>
            ))}
          </div>
        </div>
      </div>

      {/* Geographic Threat Origins */}
      <div className="animate-fade-up delay-6">
        <GeoThreatMap threats={data?.geo_threats || []} compact />
      </div>

      {/* Event Detail Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-2xl border border-[#334155] bg-[#121a2a] p-6 space-y-4 shadow-2xl animate-modal-in">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-sky-400 uppercase">
                  Event #{selectedEvent.id} • Risk {selectedEvent.risk_score}/100
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {selectedEvent.event_type.replace(/_/g, " ").toUpperCase()}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="soc-inset rounded-xl p-3.5 text-xs text-slate-300 space-y-1.5">
              <div>
                <span className="text-slate-500">Source:</span>{" "}
                <span className="font-mono text-sky-400">{selectedEvent.source_ip}</span>{" "}
                ({selectedEvent.city}, {selectedEvent.country})
              </div>
              <div>
                <span className="text-slate-500">Target:</span>{" "}
                <span className="font-mono">{selectedEvent.endpoint}</span> (user:{" "}
                {selectedEvent.username})
              </div>
              <div>
                <span className="text-slate-500">Rule:</span>{" "}
                <span className="text-amber-300">{selectedEvent.rule_triggered}</span>
              </div>
              <p className="text-slate-400 pt-1">{selectedEvent.description}</p>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="rounded-xl border border-[#1e293b] bg-[#0b101b] hover:bg-[#172033] px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Close
              </button>
              <Link
                href={`/intel?ip=${encodeURIComponent(selectedEvent.source_ip)}`}
                className="soc-btn-primary inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold"
              >
                Investigate IP <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
