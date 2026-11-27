"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  ShieldAlert, Zap, RefreshCw, ArrowUpRight, Flame, ShieldCheck,
  X, ExternalLink, TrendingUp, AlertTriangle, Shield, Eye,
} from "lucide-react";
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
} from "recharts";
import { apiFetch } from "@/lib/api";
import { DashboardOverview, SecurityEvent } from "@/lib/types";
import { formatRelativeTime, severityBadgeClass, statusBadgeClass } from "@/lib/utils";
import { GeoThreatMap } from "@/components/GeoThreatMap";

/* ── Shared style helpers ──────────────────────────────────────────── */
const surface = {
  background: "rgba(13,18,37,0.85)",
  border: "1px solid rgba(99,102,241,0.14)",
  backdropFilter: "blur(12px)",
} as const;

const cardStyle = { ...surface, borderRadius: "1rem" } as const;

/** Gradient accent strip at the top of a stat card */
const statCards = [
  {
    key: "events",
    label: "Total Events",
    icon: TrendingUp,
    gradient: "linear-gradient(135deg, #6366f1, #818cf8)",
    glow: "rgba(99,102,241,0.3)",
    topBorder: "#6366f1",
    iconBg: "rgba(99,102,241,0.15)",
    iconColor: "text-indigo-400",
    getValue: (k: ReturnType<typeof getKpis>) => k?.total_events ?? 0,
    getSub:   (k: ReturnType<typeof getKpis>) => `${k?.failed_logins ?? 0} failed logins`,
  },
  {
    key: "critical",
    label: "Critical Events",
    icon: AlertTriangle,
    gradient: "linear-gradient(135deg, #fb7185, #f43f5e)",
    glow: "rgba(251,113,133,0.3)",
    topBorder: "#fb7185",
    iconBg: "rgba(251,113,133,0.15)",
    iconColor: "text-rose-400",
    getValue: (k: ReturnType<typeof getKpis>) => k?.critical_events ?? 0,
    getSub:   (k: ReturnType<typeof getKpis>) => `${k?.critical_high_threats ?? 0} critical & high total`,
  },
  {
    key: "incidents",
    label: "Open Incidents",
    icon: Flame,
    gradient: "linear-gradient(135deg, #22d3ee, #06b6d4)",
    glow: "rgba(34,211,238,0.3)",
    topBorder: "#22d3ee",
    iconBg: "rgba(34,211,238,0.12)",
    iconColor: "text-cyan-400",
    getValue: (k: ReturnType<typeof getKpis>) => k?.active_incidents ?? 0,
    getSub:   (k: ReturnType<typeof getKpis>) => `${k?.open_alerts ?? 0} open alerts`,
  },
  {
    key: "blocked",
    label: "Blocked Events",
    icon: Shield,
    gradient: "linear-gradient(135deg, #34d399, #10b981)",
    glow: "rgba(52,211,153,0.3)",
    topBorder: "#34d399",
    iconBg: "rgba(52,211,153,0.12)",
    iconColor: "text-emerald-400",
    getValue: (k: ReturnType<typeof getKpis>) => k?.blocked_events ?? 0,
    getSub:   (k: ReturnType<typeof getKpis>) => `${k?.suspicious_ips ?? 0} flagged IPs`,
  },
] as const;

type Kpis = DashboardOverview["kpis"] | undefined;
function getKpis(k: Kpis) { return k; }

/* ── Component ─────────────────────────────────────────────────────── */
export default function DashboardPage() {
  const [data,          setData]          = useState<DashboardOverview | null>(null);
  const [hours,         setHours]         = useState<number>(24);
  const [loading,       setLoading]       = useState<boolean>(true);
  const [simulating,    setSimulating]    = useState<boolean>(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [error,         setError]         = useState<string | null>(null);

  const fetchOverview = useCallback(async () => {
    try {
      const res = await apiFetch<DashboardOverview>(`/api/dashboard/overview?hours=${hours}`);
      setData(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => { fetchOverview(); }, [fetchOverview]);

  useEffect(() => {
    const onWs = () => fetchOverview();
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [fetchOverview]);

  const handleIngestRealLogs = async () => {
    setSimulating(true);
    try {
      await apiFetch("/api/datasets/ingest-real?dataset=openssh&count=10", { method: "POST" });
      await fetchOverview();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSimulating(false);
    }
  };

  /* Loading skeleton */
  if (loading && !data) {
    return (
      <div className="space-y-5 animate-pulse">
        <div className="h-24 rounded-2xl" style={{ background: "rgba(13,18,37,0.6)", border: "1px solid rgba(99,102,241,0.1)" }} />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1,2,3,4].map((i) => (
            <div key={i} className="h-32 rounded-2xl" style={{ background: "rgba(13,18,37,0.6)", border: "1px solid rgba(99,102,241,0.1)" }} />
          ))}
        </div>
        <div className="h-72 rounded-2xl" style={{ background: "rgba(13,18,37,0.6)", border: "1px solid rgba(99,102,241,0.1)" }} />
      </div>
    );
  }

  const kpis = data?.kpis;

  return (
    <div className="space-y-5">

      {/* ── Header bar ───────────────────────────────────────────── */}
      <div
        className="rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4"
        style={{
          background: "linear-gradient(135deg, rgba(13,18,37,0.95) 0%, rgba(20,15,40,0.95) 100%)",
          border: "1px solid rgba(99,102,241,0.2)",
          boxShadow: "0 4px 24px rgba(99,102,241,0.08)",
        }}
      >
        <div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" />
              SOC / Overview
            </span>
            <span style={{ color: "var(--text-muted)" }}>·</span>
            <span
              className="px-2 py-0.5 rounded-md"
              style={{ background: "rgba(99,102,241,0.12)", color: "#a5b4fc", border: "1px solid rgba(99,102,241,0.2)" }}
            >
              DATA: LOGHUB + LIVE FEEDS
            </span>
            <span style={{ color: "var(--text-muted)" }}>
              {data?.ingestion_health.enabled_rules}/{data?.ingestion_health.total_rules} detection rules active
            </span>
          </div>
          <h1 className="text-xl font-bold text-white mt-1.5 tracking-tight gradient-text">
            Security Posture &amp; Telemetry
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Posture score badge */}
          <div
            className="rounded-xl px-3.5 py-2 flex items-center gap-2.5"
            style={{ background: "rgba(99,102,241,0.1)", border: "1px solid rgba(99,102,241,0.25)" }}
          >
            <span className="text-[10px] uppercase font-mono" style={{ color: "var(--text-muted)" }}>Posture</span>
            <span className="text-lg font-bold font-mono" style={{ color: "#a5b4fc" }}>
              {kpis?.posture_score ?? 80}
              <span className="text-xs font-normal ml-0.5" style={{ color: "var(--text-muted)" }}>/100</span>
            </span>
          </div>

          {/* Time filter */}
          <div
            className="flex rounded-xl p-1 text-xs"
            style={{ background: "rgba(13,18,37,0.8)", border: "1px solid rgba(99,102,241,0.14)" }}
          >
            {[{ label: "24H", val: 24 }, { label: "7D", val: 168 }].map((opt) => (
              <button
                key={opt.val}
                onClick={() => setHours(opt.val)}
                className="px-3 py-1 rounded-lg font-mono transition-all cursor-pointer"
                style={hours === opt.val
                  ? { background: "rgba(99,102,241,0.25)", color: "#c7d2fe" }
                  : { color: "var(--text-secondary)" }
                }
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Ingest button */}
          <button
            onClick={handleIngestRealLogs}
            disabled={simulating}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold text-white transition-all cursor-pointer disabled:opacity-60"
            style={{
              background: "linear-gradient(135deg, #6366f1, #4f46e5)",
              boxShadow: "0 4px 14px rgba(99,102,241,0.4)",
            }}
          >
            <Zap className="h-3.5 w-3.5" />
            {simulating ? "Ingesting Real Logs…" : "Ingest Real Log Batch"}
          </button>

          <button
            onClick={fetchOverview}
            className="rounded-xl p-2 transition-colors cursor-pointer"
            style={{ background: "rgba(99,102,241,0.08)", border: "1px solid rgba(99,102,241,0.18)", color: "var(--text-secondary)" }}
            title="Refresh telemetry"
          >
            <RefreshCw className="h-4 w-4" />
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl px-4 py-2.5 text-xs text-rose-300" style={{ background: "rgba(251,113,133,0.1)", border: "1px solid rgba(251,113,133,0.25)" }}>
          {error}
        </div>
      )}

      {/* ── KPI stat cards ───────────────────────────────────────── */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.key}
              className="rounded-2xl p-4 card-hover"
              style={{
                ...cardStyle,
                borderTop: `2px solid ${card.topBorder}`,
              }}
            >
              <div className="flex items-start justify-between mb-3">
                <div
                  className="h-9 w-9 rounded-xl flex items-center justify-center"
                  style={{ background: card.iconBg }}
                >
                  <Icon className={`h-4 w-4 ${card.iconColor}`} />
                </div>
                <span className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                  {card.label}
                </span>
              </div>
              <div
                className="text-2xl font-bold font-mono"
                style={{ color: card.topBorder }}
              >
                {card.getValue(kpis)}
              </div>
              <div className="text-[11px] mt-1" style={{ color: "var(--text-muted)" }}>
                {card.getSub(kpis)}
              </div>
            </div>
          );
        })}
      </div>

      {/* ── Chart + Detection Summary ─────────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Timeline chart */}
        <div className="lg:col-span-2 rounded-2xl p-5" style={cardStyle}>
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Event Timeline</h3>
              <p className="text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                Normalized event volume and critical detections
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] font-mono">
              <span className="flex items-center gap-1.5" style={{ color: "#818cf8" }}>
                <span className="h-2 w-2 rounded-full bg-indigo-400" /> Total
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
                  <linearGradient id="gTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#6366f1" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#6366f1" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gCrit" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#fb7185" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#fb7185" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(99,102,241,0.1)" />
                <XAxis dataKey="time" stroke="#475569" fontSize={11} tickLine={false} />
                <YAxis stroke="#475569" fontSize={11} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    background: "#0d1225",
                    border: "1px solid rgba(99,102,241,0.3)",
                    borderRadius: "12px",
                    fontSize: "12px",
                    color: "#e2e8f0",
                  }}
                />
                <Area type="monotone" dataKey="total"    stroke="#6366f1" strokeWidth={2} fill="url(#gTotal)" />
                <Area type="monotone" dataKey="critical" stroke="#fb7185" strokeWidth={2} fill="url(#gCrit)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Detection Summary */}
        <div className="rounded-2xl p-5" style={cardStyle}>
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">Detection Summary</h3>
            <Link href="/admin" className="text-[11px] text-indigo-400 hover:text-indigo-300 transition-colors">
              Rules →
            </Link>
          </div>
          <div className="space-y-2">
            {(data?.detection_summary || []).slice(0, 6).map((rule) => (
              <div
                key={rule.code}
                className="rounded-xl px-3 py-2 flex items-center justify-between gap-2 text-xs card-hover"
                style={{ background: "rgba(99,102,241,0.05)", border: "1px solid rgba(99,102,241,0.12)" }}
              >
                <div className="min-w-0">
                  <div className="text-slate-200 font-medium truncate">{rule.name}</div>
                  <div className="text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
                    {rule.is_enabled ? "Enabled" : "Disabled"} · {rule.severity}
                  </div>
                </div>
                <span
                  className="font-mono font-bold shrink-0 text-sm"
                  style={{ color: rule.hits > 0 ? "#fb7185" : "var(--text-muted)" }}
                >
                  {rule.hits}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── Recent Events + Incidents ─────────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Events table */}
        <div className="rounded-2xl p-5" style={cardStyle}>
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Eye className="h-4 w-4 text-indigo-400" />
              <h3 className="text-sm font-semibold text-slate-100">Recent Security Events</h3>
            </div>
            <Link href="/events" className="text-xs text-indigo-400 hover:text-indigo-300 inline-flex items-center gap-1 transition-colors">
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead style={{ borderBottom: "1px solid rgba(99,102,241,0.14)" }}>
                <tr className="text-[10px] uppercase font-mono" style={{ color: "var(--text-muted)" }}>
                  <th className="py-2 pr-2">Source IP</th>
                  <th className="py-2 px-2">Detection</th>
                  <th className="py-2 px-2">Severity</th>
                  <th className="py-2 pl-2 text-right">Time</th>
                </tr>
              </thead>
              <tbody>
                {(data?.recent_events || []).slice(0, 7).map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="cursor-pointer transition-colors"
                    style={{ borderBottom: "1px solid rgba(99,102,241,0.07)" }}
                    onMouseEnter={(e) => (e.currentTarget as HTMLTableRowElement).style.background = "rgba(99,102,241,0.06)"}
                    onMouseLeave={(e) => (e.currentTarget as HTMLTableRowElement).style.background = ""}
                  >
                    <td className="py-2.5 pr-2 font-mono" style={{ color: "#22d3ee" }}>{ev.source_ip}</td>
                    <td className="py-2.5 px-2 text-slate-200 max-w-[180px] truncate">
                      {ev.rule_triggered.split("|")[0].trim()}
                    </td>
                    <td className="py-2.5 px-2">
                      <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(ev.severity)}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pl-2 text-right font-mono" style={{ color: "var(--text-muted)" }}>
                      {formatRelativeTime(ev.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Incidents */}
        <div className="rounded-2xl p-5" style={cardStyle}>
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Flame className="h-4 w-4 text-rose-400" />
              <h3 className="text-sm font-semibold text-slate-100">Recent Security Incidents</h3>
            </div>
            <Link href="/incidents" className="text-xs text-indigo-400 hover:text-indigo-300 inline-flex items-center gap-1 transition-colors">
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {(data?.recent_incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block rounded-xl p-3 transition-all card-hover"
                style={{ background: "rgba(99,102,241,0.05)", border: "1px solid rgba(99,102,241,0.12)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[11px] font-mono shrink-0" style={{ color: "#22d3ee" }}>
                      {inc.incident_code}
                    </span>
                    <span className="text-xs font-semibold text-slate-100 truncate">{inc.title}</span>
                  </div>
                  <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border shrink-0 ${severityBadgeClass(inc.severity)}`}>
                    {inc.severity}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: "var(--text-muted)" }}>
                  <span>Assignee: {inc.assignee_name}</span>
                  <div className="flex items-center gap-2">
                    <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(inc.status)}`}>
                      {inc.status}
                    </span>
                    <span className="font-mono">{formatRelativeTime(inc.updated_at)}</span>
                  </div>
                </div>
              </Link>
            ))}
          </div>
        </div>
      </div>

      {/* ── Geo Map ──────────────────────────────────────────────── */}
      <GeoThreatMap threats={data?.geo_threats || []} compact />

      {/* ── Event Detail Modal ───────────────────────────────────── */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div
            className="w-full max-w-lg rounded-2xl p-6 space-y-4 shadow-2xl"
            style={{
              background: "linear-gradient(135deg, #0d1225 0%, #111827 100%)",
              border: "1px solid rgba(99,102,241,0.3)",
              boxShadow: "0 24px 64px rgba(99,102,241,0.2)",
            }}
          >
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono" style={{ color: "#22d3ee" }}>
                  Event #{selectedEvent.id} · Risk{" "}
                  <span className="text-rose-400">{selectedEvent.risk_score}/100</span>
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {selectedEvent.event_type.replace(/_/g, " ").toUpperCase()}
                </h3>
              </div>
              <button onClick={() => setSelectedEvent(null)} className="text-slate-400 hover:text-white cursor-pointer transition-colors">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="text-xs space-y-2">
              <div
                className="rounded-xl p-3 space-y-1.5"
                style={{ background: "rgba(99,102,241,0.08)", border: "1px solid rgba(99,102,241,0.15)" }}
              >
                <div>
                  <span style={{ color: "var(--text-muted)" }}>Source: </span>
                  <span className="font-mono" style={{ color: "#22d3ee" }}>{selectedEvent.source_ip}</span>{" "}
                  <span className="text-slate-300">({selectedEvent.city}, {selectedEvent.country})</span>
                </div>
                <div>
                  <span style={{ color: "var(--text-muted)" }}>Target: </span>
                  <span className="font-mono text-slate-200">{selectedEvent.endpoint}</span>{" "}
                  <span className="text-slate-400">(user: {selectedEvent.username})</span>
                </div>
                <div>
                  <span style={{ color: "var(--text-muted)" }}>Rule: </span>
                  <span className="text-amber-300">{selectedEvent.rule_triggered}</span>
                </div>
              </div>
              <p className="text-slate-400 text-[11px] leading-relaxed">{selectedEvent.description}</p>
            </div>

            <div className="flex justify-end gap-2">
              <button onClick={() => setSelectedEvent(null)} className="rounded-xl px-4 py-2 text-xs font-medium text-slate-400 hover:text-white transition-colors cursor-pointer" style={{ background: "rgba(99,102,241,0.08)", border: "1px solid rgba(99,102,241,0.15)" }}>
                Dismiss
              </button>
              <Link
                href={`/intel?ip=${encodeURIComponent(selectedEvent.source_ip)}`}
                className="inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white"
                style={{ background: "linear-gradient(135deg, #6366f1, #4f46e5)", boxShadow: "0 4px 14px rgba(99,102,241,0.4)" }}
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
