"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  Flame,
  Send,
  Download,
  Printer,
  Activity,
  ExternalLink,
  Save,
} from "lucide-react";
import { apiFetch, downloadWithAuth } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AgentRun, AlertItem, Incident, SecurityEvent } from "@/lib/types";
import {
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { AnalystAgentPanel } from "@/components/AnalystAgentPanel";

interface IncidentDetailResponse {
  incident: Incident;
  linked_events: SecurityEvent[];
  related_alerts: AlertItem[];
  agent_runs: AgentRun[];
}

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = Number(params.id);
  const { canMutate } = useAuth();

  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [noteInput, setNoteInput] = useState("");
  const [resolutionDraft, setResolutionDraft] = useState("");
  const [draftDirty, setDraftDirty] = useState(false);
  const [savingNotes, setSavingNotes] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    if (!incidentId) return;
    try {
      const res = await apiFetch<IncidentDetailResponse>(`/api/incidents/${incidentId}`);
      setDetail(res);
      if (!draftDirty) {
        setResolutionDraft(res.incident.resolution_notes || "");
      }
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [incidentId, draftDirty]);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadDetail, {
    defaultIntervalMs: 10000,
    wsTypes: ["incident", "incident_update"],
  });

  const updateIncident = async (patch: {
    status?: string;
    assignee_name?: string;
    resolution_notes?: string;
  }) => {
    if (!canMutate) return;
    try {
      await apiFetch(`/api/incidents/${incidentId}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const saveResolutionNotes = async () => {
    if (!canMutate) return;
    setSavingNotes(true);
    await updateIncident({ resolution_notes: resolutionDraft });
    setDraftDirty(false);
    setSavingNotes(false);
  };

  const addNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canMutate || !noteInput.trim()) return;
    try {
      await apiFetch(`/api/incidents/${incidentId}/notes`, {
        method: "POST",
        body: JSON.stringify({ note: noteInput.trim() }),
      });
      setNoteInput("");
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (!detail && !error) {
    return (
      <div className="space-y-4">
        <div className="h-24 rounded-2xl skeleton-shimmer border border-[#1e293b]" />
        <div className="h-56 rounded-2xl skeleton-shimmer border border-[#1e293b]" />
      </div>
    );
  }

  const inc = detail?.incident;

  return (
    <div className="space-y-6">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 animate-fade-up">
        <div className="space-y-1">
          <Link
            href="/incidents"
            className="inline-flex items-center gap-1.5 text-xs text-blue-400 hover:text-blue-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Incidents
          </Link>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Flame className="h-5 w-5 text-red-400" />
            <span className="font-mono text-sm text-sky-400">
              {inc?.incident_code}
            </span>
            <h1 className="text-xl font-bold text-white">{inc?.title}</h1>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />
          <button
            type="button"
            onClick={() => downloadWithAuth(`/api/incidents/${incidentId}/report`, `${(inc?.incident_code || `inc-${incidentId}`).toLowerCase()}-report.md`).catch((err) => setError((err as Error).message))}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:border-[#334155] px-3.5 py-2 text-xs font-medium text-slate-200 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" />
            Export Report (.md)
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="soc-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / Save PDF
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      {inc && (
        <>
          <div className="soc-card p-5 space-y-4 animate-fade-up delay-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-[10px] uppercase font-mono px-2.5 py-0.5 rounded border ${severityBadgeClass(
                  inc.severity
                )}`}
              >
                {inc.severity}
              </span>
              <span
                className={`text-[10px] uppercase font-mono px-2.5 py-0.5 rounded border ${statusBadgeClass(
                  inc.status
                )}`}
              >
                {inc.status}
              </span>
              <span className="text-xs text-slate-400 font-mono">
                Updated {formatRelativeTime(inc.updated_at)}
              </span>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">{inc.description}</p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs pt-2 border-t border-[#1e293b]">
              <div>
                <label className="text-slate-400 block mb-1">Status</label>
                <select
                  value={inc.status}
                  disabled={!canMutate}
                  onChange={(e) => updateIncident({ status: e.target.value })}
                  className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-slate-100 disabled:opacity-60"
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="contained">Contained</option>
                  <option value="resolved">Resolved</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Assigned Analyst</label>
                <select
                  value={inc.assignee_name}
                  disabled={!canMutate}
                  onChange={(e) => updateIncident({ assignee_name: e.target.value })}
                  className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-slate-100 disabled:opacity-60"
                >
                  <option value="Alex Rivera">Alex Rivera</option>
                  <option value="Elena Vance">Elena Vance</option>
                  <option value="Unassigned">Unassigned</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Source Indicator</label>
                <div className="flex items-center justify-between rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 font-mono text-sky-400">
                  <span>{inc.source_ip || "N/A"}</span>
                  {inc.source_ip && (
                    <Link
                      href={`/intel?ip=${encodeURIComponent(inc.source_ip)}`}
                      className="text-slate-400 hover:text-white"
                      title="Inspect IP Reputation"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                    </Link>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="animate-fade-up delay-2">
            <AnalystAgentPanel
              targetType="incident"
              targetId={inc.id}
              initialRuns={detail?.agent_runs || []}
              onApproved={() => triggerSync()}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-fade-up delay-3">
            <div className="soc-card p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-blue-400" />
                <h3 className="text-sm font-semibold text-white">
                  Correlated Evidence Events ({detail?.linked_events.length || 0})
                </h3>
              </div>
              <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
                {(detail?.linked_events || []).map((ev) => (
                  <div
                    key={ev.id}
                    className="soc-inset rounded-xl p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-sky-400">
                        Event #{ev.id} • {ev.event_type}
                      </span>
                      <span className="font-mono font-semibold text-slate-200">
                        Risk {ev.risk_score}/100
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {ev.endpoint} (user: {ev.username}) • {ev.rule_triggered}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="soc-card p-5 space-y-4">
              <h3 className="text-sm font-semibold text-white">Investigation Timeline</h3>
              <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                {(inc.timeline || []).map((entry, idx) => (
                  <div
                    key={idx}
                    className="soc-inset rounded-xl p-3 text-xs"
                  >
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span className="font-semibold text-sky-400">{entry.actor}</span>
                      <span className="font-mono">
                        {new Date(entry.ts).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-slate-200 mt-1">{entry.message}</p>
                  </div>
                ))}
              </div>

              {canMutate && (
                <form onSubmit={addNote} className="flex gap-2">
                  <input
                    value={noteInput}
                    onChange={(e) => setNoteInput(e.target.value)}
                    placeholder="Append timeline evidence or action note..."
                    className="flex-1 rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="soc-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer"
                  >
                    <Send className="h-3.5 w-3.5" />
                    Add
                  </button>
                </form>
              )}

              <div className="pt-2 border-t border-[#1e293b] space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-300">
                    Resolution &amp; Containment Summary
                  </label>
                  {canMutate && (
                    <button
                      type="button"
                      onClick={saveResolutionNotes}
                      disabled={savingNotes}
                      className="inline-flex items-center gap-1 text-[11px] text-blue-400 hover:text-blue-300 cursor-pointer"
                    >
                      <Save className="h-3 w-3" />
                      {savingNotes ? "Saving..." : "Save Notes"}
                    </button>
                  )}
                </div>
                <textarea
                  rows={3}
                  disabled={!canMutate}
                  value={resolutionDraft}
                  onChange={(e) => {
                    setDraftDirty(true);
                    setResolutionDraft(e.target.value);
                  }}
                  placeholder="Document containment actions, root cause, and evidence verification..."
                  className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] p-2.5 text-xs text-slate-200 resize-none disabled:opacity-60"
                />
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
