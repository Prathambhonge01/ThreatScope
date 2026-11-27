"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { Bell, CheckCircle2, Eye, Flame, ExternalLink, Bot, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { AlertItem } from "@/lib/types";
import {
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { AnalystAgentPanel } from "@/components/AnalystAgentPanel";

export default function AlertsPage() {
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

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  useEffect(() => {
    const onWs = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (detail?.type === "alert" || detail?.type === "alert_update") {
        loadAlerts();
      }
    };
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [loadAlerts]);

  const updateAlert = async (
    id: number,
    patch: { status?: "open" | "acknowledged" | "resolved"; assigned_to?: string }
  ) => {
    try {
      await apiFetch(`/api/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      await loadAlerts();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const escalateToIncident = async (alert: AlertItem) => {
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
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Bell className="h-5 w-5 text-rose-400" />
            Alert Center
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Prioritize detections, assign responders, run AI investigation, and escalate incidents.
          </p>
        </div>

        <div className="flex rounded-xl border border-slate-800 bg-[#0b1120] p-1 text-xs">
          {["all", "open", "acknowledged", "resolved"].map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 rounded-lg capitalize transition-colors cursor-pointer ${
                statusFilter === st
                  ? "bg-slate-800 text-slate-100"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="space-y-3">
        {alerts.map((alert) => (
          <div
            key={alert.id}
            className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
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
                <span className="text-[11px] font-mono text-cyan-400">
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
                onChange={(e) =>
                  updateAlert(alert.id, { assigned_to: e.target.value })
                }
                className="rounded-xl border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                title="Assign analyst"
              >
                <option value="">Unassigned</option>
                <option value="Alex Rivera">Alex Rivera</option>
                <option value="Elena Vance">Elena Vance</option>
              </select>

              <button
                onClick={() => setInvestigatingAlert(alert)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
              >
                <Bot className="h-3.5 w-3.5" />
                AI Investigate
              </button>

              <Link
                href={`/intel?ip=${encodeURIComponent(alert.source_ip)}`}
                className="inline-flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs text-slate-300 hover:text-white"
              >
                IP Intel <ExternalLink className="h-3 w-3" />
              </Link>

              {alert.status === "open" && (
                <button
                  onClick={() => updateAlert(alert.id, { status: "acknowledged" })}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                >
                  <Eye className="h-3.5 w-3.5" />
                  Acknowledge
                </button>
              )}

              {alert.status !== "resolved" && (
                <>
                  <button
                    onClick={() => escalateToIncident(alert)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                  >
                    <Flame className="h-3.5 w-3.5" />
                    Escalate
                  </button>

                  <button
                    onClick={() => updateAlert(alert.id, { status: "resolved" })}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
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
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl my-8">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-cyan-400 uppercase">
                  Alert #{investigatingAlert.id} • {investigatingAlert.source_ip}
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  {investigatingAlert.title}
                </h3>
              </div>
              <button
                onClick={() => setInvestigatingAlert(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <AnalystAgentPanel
              targetType="alert"
              targetId={investigatingAlert.id}
              onApproved={() => loadAlerts()}
            />
          </div>
        </div>
      )}
    </div>
  );
}
