"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  XCircle,
  Wrench,
  Sparkles,
  ShieldCheck,
  ExternalLink,
  Download,
  Lock,
} from "lucide-react";
import { apiFetch, downloadWithAuth } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AgentRun, Incident } from "@/lib/types";
import { severityBadgeClass, statusBadgeClass } from "@/lib/utils";
import { AiIntelligenceOrb } from "@/components/Motion";

interface AnalystAgentPanelProps {
  targetType: "alert" | "incident" | "event" | "ip";
  targetId: number;
  targetIp?: string;
  initialRuns?: AgentRun[];
  onApproved?: (incident?: Incident | null) => void;
}

export const AnalystAgentPanel: React.FC<AnalystAgentPanelProps> = ({
  targetType,
  targetId,
  targetIp,
  initialRuns = [],
  onApproved,
}) => {
  const { canMutate } = useAuth();
  const [runs, setRuns] = useState<AgentRun[]>(initialRuns);
  const [question, setQuestion] = useState("");
  const [running, setRunning] = useState(false);
  const [approvingId, setApprovingId] = useState<number | null>(null);
  const [createdIncident, setCreatedIncident] = useState<Incident | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleInvestigate = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!canMutate) return;
    setRunning(true);
    setError(null);
    try {
      const run = await apiFetch<AgentRun>("/api/agent/investigate", {
        method: "POST",
        body: JSON.stringify({
          target_type: targetType,
          target_id: targetId,
          target_ip: targetIp,
          analyst_question: question.trim(),
        }),
      });
      setRuns((prev) => [run, ...prev]);
      setQuestion("");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunning(false);
    }
  };

  const handleApprove = async (runId: number) => {
    if (!canMutate) return;
    setApprovingId(runId);
    setError(null);
    try {
      const res = await apiFetch<{ agent_run: AgentRun; incident?: Incident | null }>(
        `/api/agent/runs/${runId}/approve`,
        { method: "POST" }
      );
      setRuns((prev) => prev.map((r) => (r.id === runId ? res.agent_run : r)));
      if (res.incident) setCreatedIncident(res.incident);
      onApproved?.(res.incident);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setApprovingId(null);
    }
  };

  const handleDismiss = async (runId: number) => {
    if (!canMutate) return;
    setError(null);
    try {
      const updated = await apiFetch<AgentRun>(`/api/agent/runs/${runId}/dismiss`, {
        method: "POST",
      });
      setRuns((prev) => prev.map((r) => (r.id === runId ? updated : r)));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const latest = runs[0];
  const risk = latest?.draft_incident?.risk_assessment;

  return (
    <div className="soc-inset rounded-2xl p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <AiIntelligenceOrb
            size="sm"
            state={
              running
                ? "analyzing"
                : error
                ? "error"
                : latest?.status === "approved"
                ? "verified"
                : "idle"
            }
          />
          <div>
            <h3 className="text-sm font-semibold text-white">
              ThreatScope AI Security Analyst
            </h3>
            <p className="text-[11px] text-slate-400">
              Evidence-grounded correlation via allowlisted backend tools • Human approval required
            </p>
          </div>
        </div>

        {canMutate ? (
          <button
            type="button"
            onClick={() => handleInvestigate()}
            disabled={running}
            className="soc-btn-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold cursor-pointer disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {running ? "Investigating Evidence..." : "Run AI Investigation"}
          </button>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1.5 rounded-lg bg-[#151e2e] text-slate-400 border border-[#1e293b]">
            <Lock className="h-3 w-3" /> Read-Only Viewer
          </span>
        )}
      </div>

      {canMutate && (
        <form onSubmit={handleInvestigate} className="flex gap-2">
          <input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Optional analyst question (e.g., 'Did any login succeed after brute force?')"
            className="flex-1 rounded-xl border border-[#1e293b] bg-[#090d16] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          />
        </form>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-3 py-2 text-xs text-red-300">
          {error}
        </div>
      )}

      {createdIncident && (
        <div className="rounded-xl border border-emerald-500/35 bg-[#0e2620] px-3.5 py-2.5 text-xs text-emerald-300 flex items-center justify-between animate-fade-up">
          <span>
            Analyst approved: Incident{" "}
            <strong className="font-mono">{createdIncident.incident_code}</strong> is active.
          </span>
          <Link
            href={`/incidents/${createdIncident.id}`}
            className="inline-flex items-center gap-1 font-semibold underline"
          >
            Open Incident <ExternalLink className="h-3 w-3" />
          </Link>
        </div>
      )}

      {latest ? (
        <div className="space-y-4 border-t border-[#1e293b] pt-4 animate-fade-up">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                  latest.status
                )}`}
              >
                {latest.status.replace("_", " ")}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                {latest.model_used} • {latest.latency_ms}ms
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => downloadWithAuth(`/api/agent/runs/${latest.id}/report`, `threatscope-analyst-run-${latest.id}.md`).catch((err) => setError((err as Error).message))}
                className="inline-flex items-center gap-1 rounded-lg border border-[#1e293b] bg-[#121a2a] hover:bg-[#172033] px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                Report (.md)
              </button>

              {canMutate && latest.status === "needs_review" && (
                <>
                  <button
                    type="button"
                    onClick={() => handleApprove(latest.id)}
                    disabled={approvingId === latest.id}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {targetType === "incident" ? "Approve Findings" : "Approve & Open Incident"}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDismiss(latest.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-[#1e293b] bg-[#121a2a] hover:bg-[#172033] px-3 py-1.5 text-xs text-slate-300 hover:text-white cursor-pointer"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    Dismiss
                  </button>
                </>
              )}
            </div>
          </div>

          {risk && (
            <div className="rounded-xl border border-[#1e293b] bg-[#121a2a] p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Risk Assessment:</span>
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
                {risk.factors.map((f, idx) => (
                  <span
                    key={idx}
                    className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#0b101b] text-slate-300 border border-[#1e293b]"
                  >
                    {f}
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-xl border border-[#1e293b] bg-[#090d16] p-3.5 text-xs text-slate-200 whitespace-pre-line leading-relaxed">
            {latest.summary}
          </div>

          {latest.recommendations && latest.recommendations.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                Recommended Next Steps
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {latest.recommendations.map((rec, i) => (
                  <li
                    key={i}
                    className="rounded-lg border border-[#1e293b] bg-[#121a2a] px-3 py-2"
                  >
                    {rec}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {latest.tool_calls && latest.tool_calls.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <Wrench className="h-3.5 w-3.5 text-blue-400" />
                Executed Investigation Tools ({latest.tool_calls.length})
              </div>
              <div className="space-y-1.5">
                {latest.tool_calls.map((tc, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-[#1e293b] bg-[#090d16] px-3 py-2 text-[11px] font-mono"
                  >
                    <span className="text-sky-400">{tc.tool}</span>
                    <span className="text-slate-500">({JSON.stringify(tc.args)})</span>
                    <div className="text-slate-300 font-sans mt-0.5">{tc.result_summary}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="text-xs text-slate-500 border-t border-[#1e293b] pt-3">
          {canMutate
            ? "Click Run AI Investigation to correlate related events, verify post-failure authentication, and draft an action plan."
            : "No AI investigations recorded for this record yet."}
        </div>
      )}
    </div>
  );
};
