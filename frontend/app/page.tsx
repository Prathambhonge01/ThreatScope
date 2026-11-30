"use client";

import React, { useEffect, useState, useCallback, useRef } from "react";
import Link from "next/link";
import dynamic from "next/dynamic";
import { motion } from "framer-motion";
import {
  Zap,
  ArrowUpRight,
  Flame,
  ShieldCheck,
  ExternalLink,
  TrendingUp,
  AlertTriangle,
  Shield,
  Eye,
  Radio,
  BarChart3,
  Server,
  Bot,
  Activity,
  Cpu,
  SlidersHorizontal,
  ArrowUp,
  ArrowDown,
  RotateCcw,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  Cell,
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
  originBadgeClass,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AnimatedNumber, AutoSyncBar, PostureGauge } from "@/components/Motion";
import { SocCard, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";

const GeoThreatMap = dynamic(
  () => import("@/components/GeoThreatMap").then((m) => m.GeoThreatMap),
  { ssr: false, loading: () => <SkeletonBlock className="h-72" /> }
);
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ToastProvider";
import { PublicLandingPage } from "@/components/PublicLandingPage";

const SEVERITY_BAR_COLORS: Record<string, string> = {
  critical: "#EF4444",
  high: "#F59E0B",
  medium: "#3B82F6",
  low: "#10B981",
};

type DashboardWidgetId = "kpis" | "visualizations" | "recent_tables" | "geo_map";

interface DashboardPrefs {
  order: DashboardWidgetId[];
  hidden: DashboardWidgetId[];
  density: "comfortable" | "compact";
}

const DEFAULT_DASHBOARD_PREFS: DashboardPrefs = {
  order: ["kpis", "visualizations", "recent_tables", "geo_map"],
  hidden: [],
  density: "comfortable",
};

const WIDGET_LABELS: Record<DashboardWidgetId, string> = {
  kpis: "KPI Metrics Grid",
  visualizations: "Timeline, Severity & AI Queue",
  recent_tables: "Recent Events & Incidents",
  geo_map: "Geographic Threat Map",
};

const DASHBOARD_PREFS_KEY = "threatscope_dashboard_prefs_v1";

export default function DashboardPage() {
  const { user, canMutate } = useAuth();
  const { showToast } = useToast();
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [hours, setHours] = useState<number>(24);
  const [loading, setLoading] = useState<boolean>(true);
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [autoStream, setAutoStream] = useState<boolean>(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [customizing, setCustomizing] = useState<boolean>(false);
  const [prefs, setPrefs] = useState<DashboardPrefs>(() => {
    if (typeof window === "undefined") return DEFAULT_DASHBOARD_PREFS;
    try {
      const raw = localStorage.getItem(DASHBOARD_PREFS_KEY);
      if (!raw) return DEFAULT_DASHBOARD_PREFS;
      const parsed = JSON.parse(raw) as Partial<DashboardPrefs>;
      const validOrder = (parsed.order || DEFAULT_DASHBOARD_PREFS.order).filter(
        (id): id is DashboardWidgetId => id in WIDGET_LABELS
      );
      for (const id of DEFAULT_DASHBOARD_PREFS.order) {
        if (!validOrder.includes(id)) validOrder.push(id);
      }
      return {
        order: validOrder,
        hidden: (parsed.hidden || []).filter((id): id is DashboardWidgetId => id in WIDGET_LABELS),
        density: parsed.density === "compact" ? "compact" : "comfortable",
      };
    } catch {
      return DEFAULT_DASHBOARD_PREFS;
    }
  });
  const prevEventCountRef = useRef<number | null>(null);

  useEffect(() => {
    localStorage.setItem(DASHBOARD_PREFS_KEY, JSON.stringify(prefs));
  }, [prefs]);

  const toggleWidget = (id: DashboardWidgetId) => {
    setPrefs((prev) => ({
      ...prev,
      hidden: prev.hidden.includes(id)
        ? prev.hidden.filter((x) => x !== id)
        : [...prev.hidden, id],
    }));
  };

  const moveWidget = (id: DashboardWidgetId, dir: -1 | 1) => {
    setPrefs((prev) => {
      const idx = prev.order.indexOf(id);
      const nextIdx = idx + dir;
      if (idx < 0 || nextIdx < 0 || nextIdx >= prev.order.length) return prev;
      const next = [...prev.order];
      [next[idx], next[nextIdx]] = [next[nextIdx], next[idx]];
      return { ...prev, order: next };
    });
  };

  const fetchOverview = useCallback(async () => {
    if (!user) return;
    try {
      const res = await apiFetch<DashboardOverview>(`/api/dashboard/overview?hours=${hours}`);
      if (
        prevEventCountRef.current !== null &&
        res.kpis.total_events > prevEventCountRef.current
      ) {
        const diff = res.kpis.total_events - prevEventCountRef.current;
        showToast("Telemetry Synchronized", {
          message: `+${diff} new security event${diff > 1 ? "s" : ""} recorded`,
          tone: "info",
          durationMs: 3200,
        });
      }
      prevEventCountRef.current = res.kpis.total_events;
      setData(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message || "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [hours, showToast, user]);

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
        <SkeletonBlock className="h-24" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4, 5, 6, 7, 8].map((i) => (
            <SkeletonBlock key={i} className="h-28" />
          ))}
        </div>
        <SkeletonBlock className="h-72" />
      </div>
    );
  }

  const kpis = data?.kpis;
  const maxVectorCount = Math.max(1, ...(data?.attack_vectors || []).map((v) => v.count));

  const kpiCards = [
    {
      key: "events",
      label: "Security Events",
      value: kpis?.total_events ?? 0,
      sub: `${kpis?.failed_logins ?? 0} failed auth attempts`,
      icon: TrendingUp,
      accent: "cyan" as const,
      iconCls: "text-[#00D9FF] bg-[#00D9FF]/12 border-[#00D9FF]/30",
      valCls: "text-[var(--text-primary)]",
      hint: "Normalized records in active SOC store",
    },
    {
      key: "alerts",
      label: "Active Alerts",
      value: kpis?.open_alerts ?? 0,
      sub: `${kpis?.critical_events ?? 0} critical severity`,
      icon: AlertTriangle,
      accent: "critical" as const,
      iconCls: "text-[#EF4444] bg-[#EF4444]/15 border-[#EF4444]/35",
      valCls: "text-red-400",
      hint: "Open deduplicated alerts awaiting triage",
    },
    {
      key: "incidents",
      label: "Open Incidents",
      value: kpis?.active_incidents ?? 0,
      sub: "Correlated escalation cases",
      icon: Flame,
      accent: "amber" as const,
      iconCls: "text-[#F59E0B] bg-[#F59E0B]/15 border-[#F59E0B]/35",
      valCls: "text-amber-300",
      hint: "Active open or investigating incidents",
    },
    {
      key: "suspicious",
      label: "Suspicious Activity",
      value: kpis?.suspicious_activity ?? kpis?.critical_high_threats ?? 0,
      sub: `${kpis?.suspicious_ips ?? 0} malicious IOCs`,
      icon: Activity,
      accent: "blue" as const,
      iconCls: "text-[#3B82F6] bg-[#3B82F6]/15 border-[#3B82F6]/35",
      valCls: "text-[var(--text-primary)]",
      hint: "Events flagged by rules or reputation feeds",
    },
    {
      key: "assets",
      label: "Monitored Assets",
      value: kpis?.monitored_assets ?? 0,
      sub: "Hosts, endpoints & IPs",
      icon: Server,
      accent: "cyan" as const,
      iconCls: "text-[#00D9FF] bg-[#00D9FF]/12 border-[#00D9FF]/30",
      valCls: "text-[var(--text-primary)]",
      hint: "Distinct hosts and target assets observed",
    },
    {
      key: "collectors",
      label: "Active Collectors",
      value: kpis?.active_collectors ?? 0,
      sub: `${data?.ingestion_health.enabled_rules ?? 0}/${data?.ingestion_health.total_rules ?? 0} rules active`,
      icon: Cpu,
      accent: "emerald" as const,
      iconCls: "text-[#10B981] bg-[#10B981]/15 border-[#10B981]/35",
      valCls: "text-emerald-400",
      hint: "Active telemetry sources streaming logs",
    },
    {
      key: "ai",
      label: "AI Investigations",
      value: kpis?.ai_investigations ?? 0,
      sub: `${kpis?.ai_pending_review ?? 0} awaiting analyst review`,
      icon: Bot,
      accent: "ai" as const,
      iconCls: "text-[#C084FC] bg-[#8B5CF6]/15 border-[#8B5CF6]/40",
      valCls: "text-[#C084FC]",
      hint: "Evidence-grounded AI Security Analyst runs",
    },
    {
      key: "blocked",
      label: "Verified Blocks",
      value: kpis?.blocked_events ?? 0,
      sub: "Authorized containment only",
      icon: Shield,
      accent: "emerald" as const,
      iconCls: "text-[#10B981] bg-[#10B981]/15 border-[#10B981]/35",
      valCls: "text-[var(--text-primary)]",
      hint: "Verified containment blocks confirmed by responder",
    },
  ];

  // Clear stale error/loading when unauthenticated so public landing renders cleanly
  if (!user) {
    return <PublicLandingPage />;
  }

  return (
    <div className="space-y-5">
      {/* Command Header */}
      <SocCard className="p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4 animate-fade-up">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="inline-flex items-center gap-1.5 text-[#10B981]">
              <ShieldCheck className="h-3.5 w-3.5" />
              SOC / COMMAND OVERVIEW
            </span>
            <span className="text-[var(--text-muted)]">•</span>
            <span className="px-2 py-0.5 rounded bg-[var(--bg-inset)] text-[var(--text-secondary)] border border-[var(--border-default)]">
              ENV: {(data?.environment || "development").toUpperCase()}
            </span>
            <span className="px-2 py-0.5 rounded bg-[var(--bg-inset)] text-[#00D9FF] border border-[var(--border-default)]">
              LOGHUB + LIVE FEEDS
            </span>
          </div>
          <h1 className="font-display text-xl font-bold text-[var(--text-primary)] mt-1.5 tracking-tight">
            Security Posture &amp; Real-Time Operations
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

          <div className="flex rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] p-1 text-xs">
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
                    ? "bg-[#3B82F6] text-white font-semibold"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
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
                    ? "bg-[#10B981]/15 text-emerald-300 border-[#10B981]/40"
                    : "bg-[var(--bg-inset)] text-[var(--text-secondary)] border-[var(--border-default)] hover:border-[var(--border-strong)]"
                )}
                title="Automatically stream real Loghub logs every 15s"
              >
                <Radio className={cn("h-3.5 w-3.5", autoStream && "animate-pulse text-[#10B981]")} />
                {autoStream ? "Streaming On" : "Auto-Stream"}
              </button>

              <button
                type="button"
                onClick={() => handleIngestRealLogs(10)}
                disabled={ingesting}
                className="ts-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer disabled:opacity-60"
              >
                <Zap className="h-3.5 w-3.5" />
                {ingesting ? "Ingesting..." : "Ingest Real Batch"}
              </button>
            </>
          )}

          <button
            type="button"
            onClick={() => setCustomizing((v) => !v)}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium transition-colors cursor-pointer",
              customizing
                ? "border-[#00D9FF]/50 bg-[#00D9FF]/12 text-[#00D9FF]"
                : "border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            )}
            title="Customize dashboard widget visibility, order, and density"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            Customize
          </button>
        </div>
      </SocCard>

      {customizing && (
        <SocCard glass className="p-4 space-y-3 text-xs animate-fade-up">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="font-display font-semibold text-[var(--text-primary)]">
                Workspace Layout &amp; Widget Customizer
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                Toggle widget visibility, reorder sections, or switch card density. Saved locally.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <div className="flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] p-0.5">
                {(["comfortable", "compact"] as const).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setPrefs((p) => ({ ...p, density: d }))}
                    className={cn(
                      "px-2.5 py-1 rounded-md font-mono text-[11px] capitalize cursor-pointer transition-colors",
                      prefs.density === d
                        ? "bg-[#3B82F6] text-white font-semibold"
                        : "text-[var(--text-secondary)]"
                    )}
                  >
                    {d}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setPrefs(DEFAULT_DASHBOARD_PREFS)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                <RotateCcw className="h-3 w-3" /> Reset
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            {prefs.order.map((id, idx) => {
              const visible = !prefs.hidden.includes(id);
              return (
                <div
                  key={id}
                  className="ts-inset rounded-xl px-3 py-2 flex items-center justify-between gap-2"
                >
                  <label className="flex items-center gap-2 cursor-pointer min-w-0">
                    <input
                      type="checkbox"
                      checked={visible}
                      onChange={() => toggleWidget(id)}
                      className="accent-[#00D9FF] cursor-pointer"
                    />
                    <span className={cn("truncate", visible ? "text-[var(--text-primary)]" : "text-[var(--text-muted)] line-through")}>
                      {WIDGET_LABELS[id]}
                    </span>
                  </label>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      disabled={idx === 0}
                      onClick={() => moveWidget(id, -1)}
                      aria-label={`Move ${WIDGET_LABELS[id]} up`}
                      className="p-1 rounded hover:bg-[var(--bg-elevated)] disabled:opacity-30 cursor-pointer"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === prefs.order.length - 1}
                      onClick={() => moveWidget(id, 1)}
                      aria-label={`Move ${WIDGET_LABELS[id]} down`}
                      className="p-1 rounded hover:bg-[var(--bg-elevated)] disabled:opacity-30 cursor-pointer"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </SocCard>
      )}

      {error && <ErrorBanner message={error} />}

      {prefs.order
        .filter((id) => !prefs.hidden.includes(id))
        .map((widgetId) => {
          if (widgetId === "kpis") {
            return (
              <div key="kpis" className={cn("grid grid-cols-2 lg:grid-cols-4", prefs.density === "compact" ? "gap-3" : "gap-4")}>
        {kpiCards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <motion.div
              key={card.key}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.28, delay: idx * 0.03 }}
            >
              <SocCard
                interactive
                accent={card.accent}
                title={card.hint}
                className="p-4 h-full"
              >
                <div className="flex items-center justify-between mb-2.5">
                  <span className="text-[11px] font-mono uppercase text-[var(--text-secondary)]">
                    {card.label}
                  </span>
                  <div className={cn("h-8 w-8 rounded-lg border flex items-center justify-center", card.iconCls)}>
                    <Icon className="h-4 w-4" />
                  </div>
                </div>
                <div className={cn("font-display text-2xl font-bold font-mono", card.valCls)}>
                  <AnimatedNumber value={card.value} />
                </div>
                <div className="text-[11px] text-[var(--text-muted)] mt-1 truncate">
                  {card.sub}
                </div>
              </SocCard>
            </motion.div>
          );
        })}
              </div>
            );
          }

          if (widgetId === "visualizations") {
            return (
              <div key="visualizations" className={cn("grid grid-cols-1 lg:grid-cols-12", prefs.density === "compact" ? "gap-3" : "gap-4")}>
        <SocCard className="lg:col-span-6 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Event Activity Timeline
              </h3>
              <p className="text-[11px] text-[var(--text-secondary)]">
                Normalized event volume vs critical detections ({hours === 24 ? "24h" : "7d"})
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono">
              <span className="flex items-center gap-1.5 text-[#00D9FF]">
                <span className="h-2 w-2 rounded-full bg-[#00D9FF]" /> Total
              </span>
              <span className="flex items-center gap-1.5 text-[#EF4444]">
                <span className="h-2 w-2 rounded-full bg-[#EF4444]" /> Critical
              </span>
            </div>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.timeline || []}>
                <defs>
                  <linearGradient id="tsCyanFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00D9FF" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#00D9FF" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="tsCritFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--bg-secondary)",
                    borderColor: "var(--border-default)",
                    borderRadius: "10px",
                    fontSize: "12px",
                    color: "var(--text-primary)",
                  }}
                />
                <Area type="monotone" dataKey="total" stroke="#00D9FF" strokeWidth={2} fill="url(#tsCyanFill)" animationDuration={600} />
                <Area type="monotone" dataKey="critical" stroke="#EF4444" strokeWidth={2} fill="url(#tsCritFill)" animationDuration={600} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </SocCard>

        {/* Threat Severity & Attack Vector Distribution */}
        <SocCard className="lg:col-span-3 p-5 flex flex-col justify-between gap-4">
          <div>
            <h3 className="font-display text-sm font-semibold text-[var(--text-primary)] mb-1">
              Severity Distribution
            </h3>
            <p className="text-[11px] text-[var(--text-secondary)] mb-3">
              Backend telemetry breakdown
            </p>
            <div className="h-32 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data?.severity_breakdown || []}>
                  <XAxis dataKey="severity" stroke="#64748b" fontSize={10} tickLine={false} />
                  <YAxis hide allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-secondary)",
                      borderColor: "var(--border-default)",
                      borderRadius: "10px",
                      fontSize: "11px",
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} animationDuration={550}>
                    {(data?.severity_breakdown || []).map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_BAR_COLORS[entry.severity] || "#3B82F6"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="pt-3 border-t border-[var(--border-default)]">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-secondary)] mb-2">
              <BarChart3 className="h-3.5 w-3.5 text-[#00D9FF]" />
              Top Detection Categories
            </div>
            <div className="space-y-1.5">
              {(data?.attack_vectors || []).slice(0, 3).map((vec) => {
                const pct = Math.round((vec.count / maxVectorCount) * 100);
                return (
                  <div key={vec.raw_type} className="space-y-1">
                    <div className="flex justify-between text-[11px]">
                      <span className="text-[var(--text-primary)] truncate">{vec.type}</span>
                      <span className="font-mono text-[var(--text-muted)]">{vec.count}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-[var(--bg-inset)] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[#3B82F6] transition-all duration-700 ease-out"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </SocCard>

        {/* AI Investigation Queue Widget */}
        <SocCard accent="ai" className="lg:col-span-3 p-5 flex flex-col justify-between gap-3">
          <div>
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-[#8B5CF6] ai-breathe" />
                <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  AI Investigation Queue
                </h3>
              </div>
              <Link href="/analyst" className="text-[11px] text-[#C084FC] hover:underline">
                Open Copilot →
              </Link>
            </div>

            <div className="space-y-2">
              {(data?.recent_agent_runs || []).length === 0 ? (
                <div className="ts-inset rounded-xl p-4 text-xs text-[var(--text-muted)] text-center">
                  No AI runs recorded yet. Launch an investigation from Alerts or AI SOC Analyst.
                </div>
              ) : (
                (data?.recent_agent_runs || []).slice(0, 4).map((run) => (
                  <Link
                    key={run.id}
                    href="/analyst"
                    className="block ts-inset rounded-xl p-2.5 hover:border-[#8B5CF6]/50 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-mono text-[#C084FC]">
                        Run #{run.id} • {run.target_type}
                      </span>
                      <span className={`text-[9px] font-mono uppercase px-1.5 py-0.5 rounded border ${statusBadgeClass(run.status)}`}>
                        {run.status.replace("_", " ")}
                      </span>
                    </div>
                    <div className="text-[11px] text-[var(--text-primary)] font-medium truncate mt-1">
                      {run.draft_incident?.title || run.summary}
                    </div>
                  </Link>
                ))
              )}
            </div>
          </div>

          <div className="pt-2.5 border-t border-[var(--border-default)] flex items-center justify-between text-[11px]">
            <span className="text-[var(--text-secondary)]">Incident Statuses</span>
            <div className="flex items-center gap-1.5 font-mono">
              {(data?.incident_status_breakdown || []).slice(0, 3).map((s) => (
                <span key={s.status} className="px-1.5 py-0.5 rounded bg-[var(--bg-inset)] border border-[var(--border-default)] text-[10px] text-[var(--text-secondary)]">
                  {s.status}:{s.count}
                </span>
              ))}
            </div>
          </div>
        </SocCard>
              </div>
            );
          }

          if (widgetId === "recent_tables") {
            return (
              <div key="recent_tables" className={cn("grid grid-cols-1 lg:grid-cols-2", prefs.density === "compact" ? "gap-3" : "gap-4")}>
        <SocCard className="p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Eye className="h-4 w-4 text-[#00D9FF]" />
              <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Recent Security Events
              </h3>
            </div>
            <div className="flex items-center gap-3">
              <Link href="/live" className="text-xs text-[#00D9FF] hover:underline">
                Live Stream
              </Link>
              <Link
                href="/events"
                className="text-xs text-[#3B82F6] hover:underline inline-flex items-center gap-1"
              >
                Explore <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-default)] text-[10px] uppercase font-mono text-[var(--text-muted)]">
                <tr>
                  <th className="py-2 pr-2">Source IP</th>
                  <th className="py-2 px-2">Detection</th>
                  <th className="py-2 px-2">Origin</th>
                  <th className="py-2 px-2">Severity</th>
                  <th className="py-2 pl-2 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                {(data?.recent_events || []).slice(0, 7).map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-[var(--bg-elevated)] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 pr-2 font-mono text-[#00D9FF]">{ev.source_ip}</td>
                    <td className="py-2.5 px-2 text-[var(--text-primary)] max-w-[180px] truncate">
                      {ev.rule_triggered.split("|")[0].trim()}
                    </td>
                    <td className="py-2.5 px-2">
                      <span className={`text-[9px] uppercase font-mono px-1.5 py-0.5 rounded border ${originBadgeClass(ev.data_origin || "imported")}`}>
                        {ev.data_origin || "imported"}
                      </span>
                    </td>
                    <td className="py-2.5 px-2">
                      <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(ev.severity)}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pl-2 text-right font-mono text-[var(--text-muted)]">
                      {formatRelativeTime(ev.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </SocCard>

        <SocCard className="p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Flame className="h-4 w-4 text-[#EF4444]" />
              <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Recent Security Incidents
              </h3>
            </div>
            <Link
              href="/incidents"
              className="text-xs text-[#3B82F6] hover:underline inline-flex items-center gap-1"
            >
              View all <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="space-y-2.5">
            {(data?.recent_incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block ts-inset rounded-xl p-3 hover:border-[#00D9FF]/45 hover:bg-[var(--bg-elevated)] transition-all"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[11px] font-mono text-[#00D9FF] shrink-0">
                      {inc.incident_code}
                    </span>
                    <span className="text-xs font-semibold text-[var(--text-primary)] truncate">
                      {inc.title}
                    </span>
                  </div>
                  <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border shrink-0 ${severityBadgeClass(inc.severity)}`}>
                    {inc.severity}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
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
        </SocCard>
              </div>
            );
          }

          return <GeoThreatMap key="geo_map" threats={data?.geo_threats || []} compact />;
        })}

      {/* Event Detail Modal with Explainable Detection Evidence */}
      <Modal
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        subtitle={
          selectedEvent
            ? `Event #${selectedEvent.id} • Risk ${selectedEvent.risk_score}/100 • ${(selectedEvent.data_origin || "imported").toUpperCase()}`
            : undefined
        }
        title={selectedEvent ? selectedEvent.event_type.replace(/_/g, " ").toUpperCase() : ""}
      >
        {selectedEvent && (
          <div className="space-y-3 text-xs">
            <div className="ts-inset rounded-xl p-3.5 text-[var(--text-secondary)] space-y-1.5">
              <div>
                <span className="text-[var(--text-muted)]">Source:</span>{" "}
                <span className="font-mono text-[#00D9FF]">{selectedEvent.source_ip}</span>{" "}
                ({selectedEvent.city}, {selectedEvent.country})
              </div>
              <div>
                <span className="text-[var(--text-muted)]">Target:</span>{" "}
                <span className="font-mono text-[var(--text-primary)]">{selectedEvent.endpoint}</span>{" "}
                (user: {selectedEvent.username})
              </div>
              <div>
                <span className="text-[var(--text-muted)]">Detection / Response:</span>{" "}
                <span className="font-mono text-[var(--text-primary)]">
                  {selectedEvent.detection_status || selectedEvent.status} / {selectedEvent.response_status || "none"}
                </span>
              </div>
              <div>
                <span className="text-[var(--text-muted)]">Rule:</span>{" "}
                <span className="text-amber-300">{selectedEvent.rule_triggered}</span>
              </div>
              <p className="pt-1">{selectedEvent.description}</p>
            </div>

            {selectedEvent.detection_evidence?.score_breakdown && (
              <div className="ts-inset rounded-xl p-3 space-y-1.5">
                <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                  Explainable Risk Breakdown
                </div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                  {Object.entries(selectedEvent.detection_evidence.score_breakdown).map(([k, v]) => (
                    <div key={k} className="flex justify-between">
                      <span className="text-[var(--text-secondary)]">{k.replace(/_/g, " ")}</span>
                      <span className="text-[#00D9FF]">+{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] px-4 py-2 text-xs text-[var(--text-secondary)] cursor-pointer"
              >
                Close
              </button>
              <Link
                href={`/intel?ip=${encodeURIComponent(selectedEvent.source_ip)}`}
                className="ts-btn-primary inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold"
              >
                Investigate IP <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
