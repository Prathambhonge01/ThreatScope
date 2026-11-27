"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import { Bell, CheckCircle2, Eye, Flame, ExternalLink, Bot, X, Lock } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AlertItem } from "@/lib/types";
import {
  cn,
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { AnalystAgentPanel } from "@/components/AnalystAgentPanel";

export default function AlertsPage() {
  const { canMutate } = useAuth();
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("all");
  const [investigatingAlert, setInvestigatingAlert] = useState<AlertItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (statusFilter !== "all") params.set("status", statusFilter);
      const data = await apiFetch<AlertItem[]>(`/api/alerts?${params.toString()}`);
      setAlerts(data);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [statusFilter]);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadAlerts, {
    defaultIntervalMs: 10000,
    wsTypes: ["alert", "alert_update"],
  });

  const updateAlert = async (
    id: number,
    patch: { status?: "open" | "acknowledged" | "resolved"; assigned_to?: string }
  ) => {
    if (!canMutate) return;
    try {
      await apiFetch(`/api/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const escalateToIncident = async (alert: AlertItem) => {
    if (!canMutate) return;
    try {
      await apiFetch("/api/incidents", {
        method: "POST",
        body: JSON.stringify({
          title: alert.title,
          description: alert.description,
          severity: alert.severity,
          source_ip: alert.source_ip,
          assignee_name: alert.assigned_to || "Alex Rivera",
          affected_assets: [alert.rule_name],
        }),
      });
      await updateAlert(alert.id, { status: "acknowledged" });
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-5">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 animate-fade-up">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Bell className="h-5 w-5 text-red-400" />
            Alert Center
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Prioritize detections, assign responders, run AI investigation, and escalate incidents.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />

          <div className="flex rounded-xl border border-[#1e293b] bg-[#0b101b] p-1 text-xs">
            {["all", "open", "acknowledged", "resolved"].map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={cn(
                  "px-3 py-1 rounded-lg capitalize transition-colors cursor-pointer",
                  statusFilter === st
                    ? "bg-blue-600 text-white font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                {st}
              </button>
            ))}
          </div>
        </div>
      </div>

      {!canMutate && (
        <div className="rounded-xl border border-[#1e293b] bg-[#121a2a] px-4 py-2.5 text-xs text-slate-300 flex items-center gap-2">
          <Lock className="h-3.5 w-3.5 text-emerald-400" />
          Signed in as <strong className="uppercase font-mono text-emerald-300">Viewer</strong> — alert triage, assignment, and escalation require Analyst or Admin privileges.
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="space-y-3">
        {alerts.map((alert, idx) => (
          <div
            key={alert.id}
            className="soc-card soc-card-interactive p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4 animate-fade-up"
            style={{ animationDelay: `${Math.min(idx * 35, 240)}ms` }}
          >
            <div className="space-y-1.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                    alert.severity
                  )}`}
                >
                  {alert.severity}
                </span>
                <span
                  className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                    alert.status
                  )}`}
                >
                  {alert.status}
                </span>
                <span className="text-[11px] font-mono text-sky-400">
                  IP: {alert.source_ip}
                </span>
                <span className="text-[11px] font-mono text-slate-400">
                  Risk {alert.risk_score}/100
                </span>
                <span className="text-[11px] font-mono text-slate-500">
                  • {formatRelativeTime(alert.created_at)}
                </span>
              </div>

              <h3 className="text-sm font-semibold text-white">{alert.title}</h3>
              <p className="text-xs text-slate-400">{alert.description}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <select
                value={alert.assigned_to || ""}
                disabled={!canMutate}
                onChange={(e) =>
                  updateAlert(alert.id, { assigned_to: e.target.value })
                }
                className="rounded-xl border border-[#1e293b] bg-[#0b101b] px-2.5 py-1.5 text-xs text-slate-200 disabled:opacity-50"
                title="Assign analyst"
              >
                <option value="">Unassigned</option>
                <option value="Alex Rivera">Alex Rivera</option>
                <option value="Elena Vance">Elena Vance</option>
              </select>

              <button
                type="button"
                onClick={() => setInvestigatingAlert(alert)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-500/35 bg-[#1c1a3a] hover:bg-[#24214a] px-3 py-1.5 text-xs font-medium text-indigo-300 cursor-pointer transition-colors"
              >
                <Bot className="h-3.5 w-3.5" />
                AI Inspect
              </button>

              <Link
                href={`/intel?ip=${encodeURIComponent(alert.source_ip)}`}
                className="inline-flex items-center gap-1 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:border-[#334155] px-3 py-1.5 text-xs text-slate-300 hover:text-white transition-colors"
              >
                IP Intel <ExternalLink className="h-3 w-3" />
              </Link>

              {canMutate && alert.status === "open" && (
                <button
                  type="button"
                  onClick={() => updateAlert(alert.id, { status: "acknowledged" })}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:bg-[#172033] px-3 py-1.5 text-xs font-medium text-slate-200 cursor-pointer transition-colors"
                >
                  <Eye className="h-3.5 w-3.5" />
                  Acknowledge
                </button>
              )}

              {canMutate && alert.status !== "resolved" && (
                <>
                  <button
                    type="button"
                    onClick={() => escalateToIncident(alert)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-amber-500/35 bg-[#271d0f] hover:bg-[#332613] px-3 py-1.5 text-xs font-medium text-amber-300 cursor-pointer transition-colors"
                  >
                    <Flame className="h-3.5 w-3.5" />
                    Escalate
                  </button>

                  <button
                    type="button"
                    onClick={() => updateAlert(alert.id, { status: "resolved" })}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/35 bg-[#0e2620] hover:bg-[#12332a] px-3 py-1.5 text-xs font-medium text-emerald-300 cursor-pointer transition-colors"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Resolve
                  </button>
                </>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* AI Analyst Investigation Modal */}
      {investigatingAlert && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4 overflow-y-auto">
          <div className="w-full max-w-2xl rounded-2xl border border-[#334155] bg-[#121a2a] p-6 space-y-4 shadow-2xl my-8 animate-modal-in">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-sky-400 uppercase">
                  Alert #{investigatingAlert.id} • {investigatingAlert.source_ip}
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {investigatingAlert.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setInvestigatingAlert(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <AnalystAgentPanel
              targetType="alert"
              targetId={investigatingAlert.id}
              onApproved={() => triggerSync()}
            />
          </div>
        </div>
      )}
    </div>
  );
}
