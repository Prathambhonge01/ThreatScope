"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  Zap,
  RefreshCw,
  ArrowUpRight,
  Flame,
  ShieldCheck,
  X,
  ExternalLink,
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
import { DashboardOverview, SecurityEvent } from "@/lib/types";
import {
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { GeoThreatMap } from "@/components/GeoThreatMap";

export default function DashboardPage() {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [hours, setHours] = useState<number>(24);
  const [loading, setLoading] = useState<boolean>(true);
  const [simulating, setSimulating] = useState<boolean>(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchOverview = useCallback(async () => {
    try {
      const res = await apiFetch<DashboardOverview>(
        `/api/dashboard/overview?hours=${hours}`
      );
      setData(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    fetchOverview();
  }, [fetchOverview]);

  useEffect(() => {
    const onWs = () => {
      fetchOverview();
    };
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [fetchOverview]);

  const handleIngestRealLogs = async () => {
    setSimulating(true);
    try {
      await apiFetch("/api/datasets/ingest-real?dataset=openssh&count=10", {
        method: "POST",
      });
      await fetchOverview();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSimulating(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-5 animate-pulse">
        <div className="h-20 rounded-2xl bg-slate-900/60 border border-slate-800/80" />
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-2xl bg-slate-900/60 border border-slate-800/80" />
          ))}
        </div>
        <div className="h-72 rounded-2xl bg-slate-900/60 border border-slate-800/80" />
      </div>
    );
  }

  const kpis = data?.kpis;
  const envLabel = (data?.environment || "lab").toUpperCase();

  return (
    <div className="space-y-5">
      {/* Header & Environment Bar */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              SOC / Overview
            </span>
            <span className="text-slate-600">•</span>
            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
              DATA: LOGHUB + LIVE FEEDS
            </span>
            <span className="text-slate-500">
              {data?.ingestion_health.enabled_rules}/{data?.ingestion_health.total_rules} detection rules active
            </span>
          </div>
          <h1 className="text-xl font-bold text-white mt-1.5 tracking-tight">
            Security Posture & Telemetry
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2 flex items-center gap-2.5">
            <span className="text-[10px] uppercase font-mono text-slate-400">
              Posture
            </span>
            <span className="text-base font-bold font-mono text-emerald-400">
              {kpis?.posture_score ?? 80}
              <span className="text-xs text-slate-500 font-normal">/100</span>
            </span>
          </div>

          <div className="flex rounded-xl border border-slate-800 bg-slate-950/80 p-1 text-xs">
            {[
              { label: "24H", val: 24 },
              { label: "7D", val: 168 },
            ].map((opt) => (
              <button
                key={opt.val}
                onClick={() => setHours(opt.val)}
                className={`px-3 py-1 rounded-lg font-mono transition-colors cursor-pointer ${
                  hours === opt.val
                    ? "bg-slate-800 text-slate-100"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            onClick={handleIngestRealLogs}
            disabled={simulating}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-white transition-colors cursor-pointer disabled:opacity-60"
          >
            <Zap className="h-3.5 w-3.5" />
            {simulating ? "Ingesting Real Logs..." : "Ingest Real Log Batch"}
          </button>

          <button
            onClick={fetchOverview}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-2 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Refresh telemetry"
          >
            <RefreshCw className="h-4 w-4" />
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Restrained 4-Card KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Events</div>
          <div className="text-2xl font-bold font-mono text-white mt-1.5">
            {kpis?.total_events ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            {kpis?.failed_logins ?? 0} failed logins recorded
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center justify-between">
            <span>Critical</span>
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-rose-400 mt-1.5">
            {kpis?.critical_events ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            {kpis?.critical_high_threats ?? 0} critical &amp; high total
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">
            Open Incidents
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5">
            {kpis?.active_incidents ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            <Link href="/alerts" className="text-cyan-400 hover:underline">
              {kpis?.open_alerts ?? 0} open alerts awaiting triage
            </Link>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400">Blocked</div>
          <div className="text-2xl font-bold font-mono text-slate-100 mt-1.5">
            {kpis?.blocked_events ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            <Link href="/intel" className="text-cyan-400 hover:underline">
              {kpis?.suspicious_ips ?? 0} flagged IPs tracked
            </Link>
          </div>
        </div>
      </div>

      {/* Timeline + Detection Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Event Timeline</h3>
              <p className="text-[11px] text-slate-400">
                Normalized event volume and critical detections
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono">
              <span className="flex items-center gap-1.5 text-cyan-400">
                <span className="h-2 w-2 rounded-full bg-cyan-400" /> Total
              </span>
              <span className="flex items-center gap-1.5 text-rose-400">
                <span className="h-2 w-2 rounded-full bg-rose-400" /> Critical
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.timeline || []}>
                <defs>
                  <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradCrit" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#090f1d",
                    borderColor: "#1e293b",
                    borderRadius: "10px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="total"
                  stroke="#06b6d4"
                  strokeWidth={2}
                  fill="url(#gradTotal)"
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  stroke="#f43f5e"
                  strokeWidth={2}
                  fill="url(#gradCrit)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Detection Summary calculated from DB rules & records */}
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-100">
                Detection Summary
              </h3>
              <Link href="/admin" className="text-[11px] text-cyan-400 hover:underline">
                Rules →
              </Link>
            </div>
            <div className="space-y-2">
              {(data?.detection_summary || []).slice(0, 6).map((rule) => (
                <div
                  key={rule.code}
                  className="rounded-xl border border-slate-800/70 bg-slate-900/40 px-3 py-2 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="text-slate-200 font-medium truncate">{rule.name}</div>
                    <div className="text-[10px] font-mono text-slate-500">
                      {rule.is_enabled ? "Enabled" : "Disabled"} • {rule.severity}
                    </div>
                  </div>
                  <span className="font-mono font-semibold text-slate-200 shrink-0">
                    {rule.hits}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Recent Security Events Table + Clickable Incidents */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">
              Recent Security Events
            </h3>
            <Link
              href="/events"
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase font-mono text-slate-500">
                <tr>
                  <th className="py-2 pr-2">Source IP</th>
                  <th className="py-2 px-2">Detection</th>
                  <th className="py-2 px-2">Severity</th>
                  <th className="py-2 pl-2 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(data?.recent_events || []).slice(0, 7).map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-slate-900/60 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 pr-2 font-mono text-cyan-300">{ev.source_ip}</td>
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

        {/* Clickable Incidents */}
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Flame className="h-4 w-4 text-rose-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Recent Security Incidents
              </h3>
            </div>
            <Link
              href="/incidents"
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {(data?.recent_incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block rounded-xl border border-slate-800/80 bg-slate-900/40 p-3 hover:border-cyan-500/40 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[11px] font-mono text-cyan-400 shrink-0">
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

      {/* Compact Geographic Visualization with Filter */}
      <GeoThreatMap threats={data?.geo_threats || []} compact />

      {/* Event Detail Drawer Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-cyan-400 uppercase">
                  Event #{selectedEvent.id} • Risk {selectedEvent.risk_score}/100
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {selectedEvent.event_type.replace(/_/g, " ").toUpperCase()}
                </h3>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="text-xs text-slate-300 space-y-1.5">
              <div>
                <span className="text-slate-500">Source:</span>{" "}
                <span className="font-mono text-cyan-300">{selectedEvent.source_ip}</span>{" "}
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
              <Link
                href={`/intel?ip=${encodeURIComponent(selectedEvent.source_ip)}`}
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white"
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
