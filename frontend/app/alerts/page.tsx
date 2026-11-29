"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import {
  Bell,
  CheckCircle2,
  Eye,
  Flame,
  ExternalLink,
  Bot,
  Lock,
  ShieldBan,
  FlagOff,
} from "lucide-react";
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
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner, EmptyState } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ToastProvider";

export default function AlertsPage() {
  const { canMutate } = useAuth();
  const { showToast } = useToast();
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
    patch: { status?: "open" | "acknowledged" | "resolved"; assigned_to?: string; false_positive?: boolean }
  ) => {
    if (!canMutate) return;
    try {
      await apiFetch(`/api/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      if (patch.false_positive) {
        showToast("Alert marked as False Positive", {
          message: "Rule precision metrics and detection status updated.",
          tone: "info",
        });
      }
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const verifyContainmentBlock = async (alert: AlertItem) => {
    if (!canMutate) return;
    try {
      const res = await apiFetch<{ response_status: string; updated_events: number }>(
        `/api/alerts/${alert.id}/contain`,
        {
          method: "POST",
          body: JSON.stringify({
            action: "verified_blocked",
            notes: "Authorized perimeter block verified via Alert Center.",
          }),
        }
      );
      showToast("Containment Verified", {
        message: `${alert.source_ip} marked ${res.response_status} (${res.updated_events} event(s))`,
        tone: "success",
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
      showToast("Escalated to Incident", { message: alert.title, tone: "warning" });
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="SECURITY OPERATIONS • TRIAGE & CONTAINMENT"
        title="Alert Center"
        description="Deduplicated alert queue with analyst assignment, verified containment blocks, false-positive feedback, and AI correlation."
        icon={<Bell className="h-5 w-5 text-[#EF4444]" />}
        actions={
          <>
            <AutoSyncBar
              intervalMs={intervalMs}
              setIntervalMs={setIntervalMs}
              isSyncing={isSyncing}
              lastSyncedAt={lastSyncedAt}
              countdownSec={countdownSec}
              onSyncNow={triggerSync}
            />
            <div className="flex rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] p-1 text-xs">
              {["all", "open", "acknowledged", "resolved"].map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={cn(
                    "px-3 py-1 rounded-lg capitalize transition-colors cursor-pointer",
                    statusFilter === st
                      ? "bg-[#3B82F6] text-white font-semibold"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  )}
                >
                  {st}
                </button>
              ))}
            </div>
          </>
        }
      />

      {!canMutate && (
        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-card)] px-4 py-2.5 text-xs text-[var(--text-secondary)] flex items-center gap-2">
          <Lock className="h-3.5 w-3.5 text-[#10B981]" />
          Signed in as <strong className="uppercase font-mono text-emerald-400">Viewer</strong> — alert triage, containment verification, and escalation require Analyst or Admin privileges.
        </div>
      )}

      {error && <ErrorBanner message={error} />}

      {alerts.length === 0 ? (
        <SocCard>
          <EmptyState
            title="No alerts in this queue"
            description="No alerts match the selected status filter."
          />
        </SocCard>
      ) : (
        <div className="space-y-3">
          {alerts.map((alert, idx) => (
            <SocCard
              key={alert.id}
              interactive
              className="p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4 animate-fade-up"
              style={{ animationDelay: `${Math.min(idx * 30, 200)}ms` }}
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
                  {(alert.occurrence_count ?? 1) > 1 && (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#00D9FF]/12 text-[#00D9FF] border border-[#00D9FF]/35">
                      x{alert.occurrence_count} grouped
                    </span>
                  )}
                  {alert.false_positive && (
                    <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded border bg-[#EF4444]/15 text-red-400 border-[#EF4444]/35">
                      False Positive
                    </span>
                  )}
                  <span className="text-[11px] font-mono text-[#00D9FF]">
                    IP: {alert.source_ip}
                  </span>
                  <span className="text-[11px] font-mono text-[var(--text-secondary)]">
                    Risk {alert.risk_score}/100
                  </span>
                  <span className="text-[11px] font-mono text-[var(--text-muted)]">
                    • {formatRelativeTime(alert.last_seen_at || alert.created_at)}
                  </span>
                </div>

                <h3 className="text-sm font-semibold text-[var(--text-primary)]">{alert.title}</h3>
                <p className="text-xs text-[var(--text-secondary)]">{alert.description}</p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <select
                  value={alert.assigned_to || ""}
                  disabled={!canMutate}
                  onChange={(e) =>
                    updateAlert(alert.id, { assigned_to: e.target.value })
                  }
                  className="ts-input rounded-xl px-2.5 py-1.5 text-xs disabled:opacity-50"
                  title="Assign analyst"
                >
                  <option value="">Unassigned</option>
                  <option value="Alex Rivera">Alex Rivera</option>
                  <option value="Elena Vance">Elena Vance</option>
                </select>

                <button
                  type="button"
                  onClick={() => setInvestigatingAlert(alert)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 hover:bg-[#8B5CF6]/25 px-3 py-1.5 text-xs font-medium text-[#C084FC] cursor-pointer transition-colors"
                >
                  <Bot className="h-3.5 w-3.5" />
                  AI Inspect
                </button>

                <Link
                  href={`/intel?ip=${encodeURIComponent(alert.source_ip)}`}
                  className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)] px-3 py-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
                >
                  IP Intel <ExternalLink className="h-3 w-3" />
                </Link>

                {canMutate && alert.status === "open" && (
                  <button
                    type="button"
                    onClick={() => updateAlert(alert.id, { status: "acknowledged" })}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] hover:bg-[var(--bg-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] cursor-pointer transition-colors"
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
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/15 hover:bg-[#F59E0B]/25 px-3 py-1.5 text-xs font-medium text-amber-300 cursor-pointer transition-colors"
                    >
                      <Flame className="h-3.5 w-3.5" />
                      Escalate
                    </button>

                    <button
                      type="button"
                      onClick={() => verifyContainmentBlock(alert)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[#00D9FF]/40 bg-[#00D9FF]/12 hover:bg-[#00D9FF]/20 px-3 py-1.5 text-xs font-medium text-[#00D9FF] cursor-pointer transition-colors"
                      title="Verify authorized IP block / containment"
                    >
                      <ShieldBan className="h-3.5 w-3.5" />
                      Verify Block
                    </button>

                    <button
                      type="button"
                      onClick={() => updateAlert(alert.id, { status: "resolved", false_positive: true })}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 hover:bg-[#EF4444]/20 px-3 py-1.5 text-xs font-medium text-red-300 cursor-pointer transition-colors"
                      title="Mark alert as false positive"
                    >
                      <FlagOff className="h-3.5 w-3.5" />
                      False Positive
                    </button>

                    <button
                      type="button"
                      onClick={() => updateAlert(alert.id, { status: "resolved" })}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-[#10B981]/40 bg-[#10B981]/15 hover:bg-[#10B981]/25 px-3 py-1.5 text-xs font-medium text-emerald-300 cursor-pointer transition-colors"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Resolve
                    </button>
                  </>
                )}
              </div>
            </SocCard>
          ))}
        </div>
      )}

      <Modal
        open={Boolean(investigatingAlert)}
        onClose={() => setInvestigatingAlert(null)}
        maxWidth="max-w-2xl"
        subtitle={
          investigatingAlert
            ? `Alert #${investigatingAlert.id} • ${investigatingAlert.source_ip}`
            : undefined
        }
        title={investigatingAlert ? investigatingAlert.title : ""}
      >
        {investigatingAlert && (
          <AnalystAgentPanel
            targetType="alert"
            targetId={investigatingAlert.id}
            onApproved={() => triggerSync()}
          />
        )}
      </Modal>
    </div>
  );
}
