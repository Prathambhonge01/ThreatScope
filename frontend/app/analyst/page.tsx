"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Bot,
  Cpu,
  Wrench,
  Sparkles,
  CheckCircle2,
  XCircle,
  Download,
  ShieldCheck,
  ExternalLink,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { AgentRun, AlertItem, Incident, SecurityEvent } from "@/lib/types";
import { formatRelativeTime, severityBadgeClass, statusBadgeClass } from "@/lib/utils";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

interface AgentStatusResponse {
  active_engine: string;
  ollama_configured: boolean;
  ollama_online: boolean;
  ollama_models: string[];
  total_runs: number;
  approved_runs: number;
  tools: Array<{ name: string; purpose: string }>;
}

export default function AnalystWorkspacePage() {
  const [statusInfo, setStatusInfo] = useState<AgentStatusResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [selectedRun, setSelectedRun] = useState<AgentRun | null>(null);

  const [targetType, setTargetType] = useState<"alert" | "incident" | "event" | "ip">("alert");
  const [targetId, setTargetId] = useState<number>(0);
  const [targetIp, setTargetIp] = useState<string>("183.62.140.253");
  const [question, setQuestion] = useState<string>("");
  const [running, setRunning] = useState(false);
  const [createdIncident, setCreatedIncident] = useState<Incident | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadWorkspace = useCallback(async () => {
    try {
      const [st, al, inc, ev, r] = await Promise.all([
        apiFetch<AgentStatusResponse>("/api/agent/status"),
        apiFetch<AlertItem[]>("/api/alerts?limit=25"),
        apiFetch<Incident[]>("/api/incidents"),
        apiFetch<SecurityEvent[]>("/api/events?limit=25"),
        apiFetch<AgentRun[]>("/api/agent/runs?limit=30"),
      ]);
      setStatusInfo(st);
      setAlerts(al);
      setIncidents(inc);
      setEvents(ev);
      setRuns(r);
      if (al.length > 0 && targetId === 0) setTargetId(al[0].id);
      if (r.length > 0) setSelectedRun((prev) => prev || r[0]);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [targetId]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  const handleTargetTypeChange = (next: "alert" | "incident" | "event" | "ip") => {
    setTargetType(next);
    if (next === "alert" && alerts[0]) setTargetId(alerts[0].id);
    else if (next === "incident" && incidents[0]) setTargetId(incidents[0].id);
    else if (next === "event" && events[0]) setTargetId(events[0].id);
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setCreatedIncident(null);
    try {
      const newRun = await apiFetch<AgentRun>("/api/agent/investigate", {
        method: "POST",
        body: JSON.stringify({
          target_type: targetType,
          target_id: targetType === "ip" ? 0 : targetId,
          target_ip: targetType === "ip" ? targetIp : undefined,
          analyst_question: question.trim(),
        }),
      });
      setRuns((prev) => [newRun, ...prev]);
      setSelectedRun(newRun);
      setQuestion("");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunning(false);
    }
  };

  const handleApprove = async (runId: number) => {
    setError(null);
    try {
      const res = await apiFetch<{ agent_run: AgentRun; incident?: Incident | null }>(
        `/api/agent/runs/${runId}/approve`,
        { method: "POST" }
      );
      setRuns((prev) => prev.map((r) => (r.id === runId ? res.agent_run : r)));
      setSelectedRun(res.agent_run);
      if (res.incident) setCreatedIncident(res.incident);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleDismiss = async (runId: number) => {
    try {
      const updated = await apiFetch<AgentRun>(`/api/agent/runs/${runId}/dismiss`, {
        method: "POST",
      });
      setRuns((prev) => prev.map((r) => (r.id === runId ? updated : r)));
      setSelectedRun(updated);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const risk = selectedRun?.draft_incident?.risk_assessment;

  return (
    <div className="space-y-6">
      {/* Top Status Banner */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 uppercase">
            <Bot className="h-4 w-4" />
            AI Security Analyst Agent
          </div>
          <h1 className="text-xl font-bold text-white mt-1">
            Controlled SOC Investigation Copilot
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Correlates alerts, inspects IP reputation, checks post-failure logins, assesses risk, and drafts incident reports for human approval.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2 flex items-center gap-2">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" />
            <span className="text-slate-400">Engine:</span>
            <span className="font-mono text-slate-200">
              {statusInfo?.active_engine || "Loading..."}
            </span>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2 font-mono text-slate-300">
            {statusInfo?.tools.length || 11} allowlisted tools
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2 font-mono text-slate-300">
            {statusInfo?.total_runs ?? runs.length} audited runs
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Left Column: Launchpad & Allowlisted Tool Registry */}
        <div className="space-y-4">
          <form
            onSubmit={handleRun}
            className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 space-y-4"
          >
            <h2 className="text-sm font-semibold text-white">Launch Investigation</h2>

            <div className="grid grid-cols-2 gap-2 text-xs">
              {(
                [
                  { id: "alert", label: "Alert Triage" },
                  { id: "incident", label: "Incident Case" },
                  { id: "event", label: "Security Event" },
                  { id: "ip", label: "IP / Log Pattern" },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => handleTargetTypeChange(opt.id)}
                  className={`py-2 px-2.5 rounded-xl border font-medium transition-colors cursor-pointer ${
                    targetType === opt.id
                      ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
                      : "bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200"
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="text-xs space-y-1.5">
              {targetType === "alert" && (
                <>
                  <label className="text-slate-300 block">Select Alert</label>
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(Number(e.target.value))}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    {alerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        #{a.id} [{a.severity.toUpperCase()}] {a.title.slice(0, 48)}
                      </option>
                    ))}
                  </select>
                </>
              )}

              {targetType === "incident" && (
                <>
                  <label className="text-slate-300 block">Select Incident</label>
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(Number(e.target.value))}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    {incidents.map((inc) => (
                      <option key={inc.id} value={inc.id}>
                        {inc.incident_code} — {inc.title.slice(0, 46)}
                      </option>
                    ))}
                  </select>
                </>
              )}

              {targetType === "event" && (
                <>
                  <label className="text-slate-300 block">Select Security Event</label>
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(Number(e.target.value))}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    {events.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        #{ev.id} {ev.source_ip} ({ev.event_type})
                      </option>
                    ))}
                  </select>
                </>
              )}

              {targetType === "ip" && (
                <>
                  <label className="text-slate-300 block">Target IP Address</label>
                  <input
                    required
                    value={targetIp}
                    onChange={(e) => setTargetIp(e.target.value)}
                    placeholder="e.g. 203.0.113.25"
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                  />
                </>
              )}
            </div>

            <div className="text-xs space-y-1.5">
              <label className="text-slate-300 block">Investigation Prompt (Optional)</label>
              <textarea
                rows={3}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="e.g. Check whether any successful login followed repeated failures and summarize containment steps..."
                className="w-full rounded-xl border border-slate-800 bg-slate-950 p-2.5 text-slate-100 resize-none"
              />
            </div>

            <button
              type="submit"
              disabled={running}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 py-2.5 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {running ? "Executing Controlled Tools..." : "Run AI Security Analyst"}
            </button>
          </form>

          {/* Allowlisted Python Tools */}
          <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <Wrench className="h-4 w-4 text-cyan-400" />
              Controlled Python Tool Allowlist
            </div>
            <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
              {(statusInfo?.tools || []).map((t) => (
                <div
                  key={t.name}
                  className="rounded-lg border border-slate-800/70 bg-slate-950/70 px-2.5 py-1.5 text-[11px]"
                >
                  <span className="font-mono text-cyan-400">{t.name}</span>
                  <div className="text-slate-400">{t.purpose}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right 2 Columns: Investigation Briefing & Audit History */}
        <div className="lg:col-span-2 space-y-4">
          {createdIncident && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300 flex items-center justify-between">
              <span>
                Analyst approved recommendation: Incident{" "}
                <strong className="font-mono">{createdIncident.incident_code}</strong> is now open.
              </span>
              <Link
                href={`/incidents/${createdIncident.id}`}
                className="inline-flex items-center gap-1 font-semibold underline"
              >
                Open Incident Detail <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          )}

          {selectedRun ? (
            <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
                <div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono text-cyan-400">Run #{selectedRun.id}</span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        selectedRun.status
                      )}`}
                    >
                      {selectedRun.status.replace("_", " ")}
                    </span>
                    <span className="text-slate-400 font-mono">
                      {selectedRun.model_used} • {selectedRun.latency_ms}ms
                    </span>
                  </div>
                  <h2 className="text-base font-bold text-white mt-1">
                    {selectedRun.draft_incident?.title ||
                      `Investigation (${selectedRun.target_type}:${selectedRun.target_id})`}
                  </h2>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={`${API_BASE}/api/agent/runs/${selectedRun.id}/report`}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export Report (.md)
                  </a>

                  {selectedRun.status === "needs_review" && (
                    <>
                      <button
                        onClick={() => handleApprove(selectedRun.id)}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve &amp; Open Incident
                      </button>
                      <button
                        onClick={() => handleDismiss(selectedRun.id)}
                        className="inline-flex items-center gap-1 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 cursor-pointer"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        Dismiss
                      </button>
                    </>
                  )}
                </div>
              </div>

              {risk && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400">Evidence-Based Risk:</span>
                    <span className="font-mono font-bold text-white">{risk.score}/100</span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        risk.level
                      )}`}
                    >
                      {risk.level}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {risk.factors.map((f, i) => (
                      <span
                        key={i}
                        className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700"
                      >
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs text-slate-200 whitespace-pre-line leading-relaxed">
                {selectedRun.summary}
              </div>

              {selectedRun.recommendations && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    Recommended Response Actions
                  </div>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {selectedRun.recommendations.map((rec, i) => (
                      <li
                        key={i}
                        className="rounded-xl border border-slate-800/70 bg-slate-900/40 px-3.5 py-2.5"
                      >
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedRun.tool_calls && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Wrench className="h-4 w-4 text-cyan-400" />
                    Tool Execution Audit Trace ({selectedRun.tool_calls.length} calls)
                  </div>
                  <div className="space-y-1.5 max-h-60 overflow-y-auto pr-1">
                    {selectedRun.tool_calls.map((tc, i) => (
                      <div
                        key={i}
                        className="rounded-xl border border-slate-800/70 bg-slate-950 px-3 py-2 text-[11px] font-mono"
                      >
                        <span className="text-cyan-400">{tc.tool}</span>
                        <span className="text-slate-500">({JSON.stringify(tc.args)})</span>
                        <div className="text-slate-300 font-sans mt-0.5">{tc.result_summary}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-10 text-center text-xs text-slate-500">
              Select a target on the left and click <strong className="text-slate-300">Run AI Security Analyst</strong> to begin.
            </div>
          )}

          {/* Investigation Run History */}
          <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Agent Investigation Audit History ({runs.length})
            </h3>
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {runs.map((r) => (
                <button
                  key={r.id}
                  onClick={() => setSelectedRun(r)}
                  className={`w-full text-left rounded-xl border px-3.5 py-2.5 text-xs flex items-center justify-between gap-3 cursor-pointer ${
                    selectedRun?.id === r.id
                      ? "border-cyan-500/40 bg-cyan-500/10"
                      : "border-slate-800/70 bg-slate-900/40 hover:border-slate-700"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-100 truncate">
                      Run #{r.id} — {r.draft_incident?.title || `${r.target_type}:${r.target_id}`}
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono">
                      {r.model_used} • {r.actor_email}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        r.status
                      )}`}
                    >
                      {r.status.replace("_", " ")}
                    </span>
                    <div className="text-[10px] font-mono text-slate-500 mt-1">
                      {formatRelativeTime(r.created_at)}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

