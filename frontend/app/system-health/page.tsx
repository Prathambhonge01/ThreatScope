"use client";

import React, { useState, useCallback } from "react";
import { HeartPulse, Database, Server, ShieldCheck, Layers, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar, AnimatedNumber } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { useToast } from "@/components/ToastProvider";

interface SystemHealthResponse {
  status: string;
  database_driver: string;
  redis_status: string;
  websocket_clients: number;
  components?: Record<string, { status: string; detail: string }>;
  job_queues?: Record<string, number>;
  totals: {
    events: number;
    alerts: number;
    incidents: number;
    ip_intel: number;
  };
  rules: { enabled: number; total: number };
  origins: Record<string, number>;
  parse_status: Record<string, number>;
  retention_policies: Array<{
    resource_type: string;
    retain_days: number;
    is_enabled: boolean;
    last_applied_at: string | null;
  }>;
}

export default function SystemHealthPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    try {
      const res = await apiFetch<SystemHealthResponse>("/api/system/health");
      setHealth(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadHealth, { defaultIntervalMs: 10000 });

  const handleApplyRetention = async () => {
    if (!isAdmin) return;
    setApplying(true);
    try {
      const res = await apiFetch<{ status: string; deleted: Record<string, number> }>(
        "/api/admin/retention/apply",
        { method: "POST" }
      );
      showToast("Data retention policies applied", {
        message: `Pruned events=${res.deleted.security_events}, alerts=${res.deleted.alerts}, audit_logs=${res.deleted.audit_logs}`,
        tone: "success",
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="OVERVIEW • INFRASTRUCTURE & PIPELINE"
        title="System Health & Telemetry Pipeline"
        description="Real-time database driver status, Redis queue health, ingestion origin mix, normalization quality, and retention policies."
        icon={<HeartPulse className="h-5 w-5 text-[#10B981]" />}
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

      {health && (
        <>
          {health.components && (
            <SocCard className="p-5 space-y-3 animate-fade-up">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                  Platform Component Health Matrix
                </h2>
                {health.job_queues && Object.keys(health.job_queues).length > 0 && (
                  <span className="text-[11px] font-mono text-[var(--text-muted)]">
                    Jobs:{" "}
                    {Object.entries(health.job_queues)
                      .map(([k, v]) => `${k}=${v}`)
                      .join(" · ")}
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5 text-xs">
                {Object.entries(health.components).map(([key, comp]) => {
                  const badge =
                    comp.status === "healthy"
                      ? "text-emerald-300 border-emerald-500/35 bg-emerald-500/10"
                      : comp.status === "degraded"
                      ? "text-amber-300 border-amber-500/35 bg-amber-500/10"
                      : comp.status === "unavailable"
                      ? "text-red-300 border-red-500/35 bg-red-500/10"
                      : "text-slate-300 border-slate-600 bg-slate-800/40";
                  return (
                    <div
                      key={key}
                      className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] p-3 space-y-1"
                    >
                      <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                        {key.replace("_", " ")}
                      </div>
                      <div className={`inline-block px-2 py-0.5 rounded text-[10px] font-mono uppercase border ${badge}`}>
                        {comp.status}
                      </div>
                      <div className="text-[10px] font-mono text-[var(--text-secondary)] truncate" title={comp.detail}>
                        {comp.detail}
                      </div>
                    </div>
                  );
                })}
              </div>
            </SocCard>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 animate-fade-up">
            <SocCard accent="emerald" className="p-4">
              <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
                <span>Pipeline Status</span>
                <ShieldCheck className="h-4 w-4 text-[#10B981]" />
              </div>
              <div className="font-display text-xl font-bold text-emerald-400 mt-2 uppercase">
                {health.status}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
                WebSocket clients: {health.websocket_clients}
              </div>
            </SocCard>

            <SocCard accent="cyan" className="p-4">
              <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
                <span>Database Engine</span>
                <Database className="h-4 w-4 text-[#00D9FF]" />
              </div>
              <div className="font-display text-xl font-bold text-[var(--text-primary)] mt-2 uppercase">
                {health.database_driver}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
                <AnimatedNumber value={health.totals.events} /> events •{" "}
                <AnimatedNumber value={health.totals.ip_intel} /> IOCs
              </div>
            </SocCard>

            <SocCard accent="blue" className="p-4">
              <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
                <span>Celery / Redis Broker</span>
                <Server className="h-4 w-4 text-[#3B82F6]" />
              </div>
              <div className="font-display text-xl font-bold text-[var(--text-primary)] mt-2 uppercase">
                {health.redis_status.replace("_", " ")}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
                Sync inline fallback active
              </div>
            </SocCard>

            <SocCard accent="ai" className="p-4">
              <div className="flex items-center justify-between text-xs text-[var(--text-secondary)]">
                <span>Detection Rule Engine</span>
                <Layers className="h-4 w-4 text-[#8B5CF6]" />
              </div>
              <div className="font-display text-xl font-bold text-[var(--text-primary)] mt-2">
                {health.rules.enabled} / {health.rules.total} Active
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
                {health.totals.alerts} alerts • {health.totals.incidents} incidents
              </div>
            </SocCard>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-fade-up delay-1">
            <SocCard className="p-5 space-y-3">
              <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Telemetry Origin &amp; Normalization Quality
              </h3>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="ts-inset rounded-xl p-3 space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                    By Data Origin
                  </div>
                  {Object.entries(health.origins).map(([origin, count]) => (
                    <div key={origin} className="flex justify-between font-mono">
                      <span className="text-[var(--text-secondary)] capitalize">{origin}</span>
                      <span className="text-[#00D9FF] font-semibold">{count}</span>
                    </div>
                  ))}
                </div>

                <div className="ts-inset rounded-xl p-3 space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                    Parser Integrity
                  </div>
                  {Object.entries(health.parse_status).map(([st, count]) => (
                    <div key={st} className="flex justify-between font-mono">
                      <span className="text-[var(--text-secondary)] capitalize">{st}</span>
                      <span
                        className={
                          st === "parsed"
                            ? "text-emerald-400 font-semibold"
                            : "text-amber-300 font-semibold"
                        }
                      >
                        {count}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </SocCard>

            <SocCard className="p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  Data Retention Policies
                </h3>
                {isAdmin && (
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={applying}
                    onClick={handleApplyRetention}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Apply Retention Now
                  </Button>
                )}
              </div>
              <div className="space-y-2 text-xs">
                {health.retention_policies.map((pol) => (
                  <div
                    key={pol.resource_type}
                    className="ts-inset rounded-xl px-3.5 py-2.5 flex items-center justify-between"
                  >
                    <div>
                      <div className="font-mono text-[var(--text-primary)]">
                        {pol.resource_type}
                      </div>
                      <div className="text-[10px] text-[var(--text-muted)]">
                        Last applied:{" "}
                        {pol.last_applied_at
                          ? new Date(pol.last_applied_at).toLocaleString()
                          : "Never"}
                      </div>
                    </div>
                    <span className="font-mono text-xs px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-default)] text-[#00D9FF]">
                      {pol.retain_days} days ({pol.is_enabled ? "ON" : "OFF"})
                    </span>
                  </div>
                ))}
              </div>
            </SocCard>
          </div>
        </>
      )}
    </div>
  );
}

