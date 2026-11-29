"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import {
  Cpu,
  Wrench,
  Sparkles,
  CheckCircle2,
  XCircle,
  Download,
  ShieldCheck,
  ExternalLink,
  Lock,
  ShieldAlert,
  BookOpen,
  Radar,
  BrainCircuit,
  ThumbsUp,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import { API_BASE, apiFetch, downloadWithAuth, getStoredToken } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AgentRun, AlertItem, Incident, SecurityEvent } from "@/lib/types";
import { cn, formatRelativeTime, severityBadgeClass, statusBadgeClass } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar, AiIntelligenceOrb, AiOrbState } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, EmptyState, ErrorBanner } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { useToast } from "@/components/ToastProvider";

interface AgentStatusResponse {
  active_engine: string;
  ollama_configured: boolean;
  ollama_online: boolean;
  ollama_models: string[];
  total_runs: number;
  approved_runs: number;
  tools: Array<{ name: string; purpose: string }>;
}

interface StreamToolStep {
  tool: string;
  args: Record<string, unknown>;
  result_summary: string;
  ts?: string;
}

export default function AnalystWorkspacePage() {
  const { canMutate } = useAuth();
  const { showToast } = useToast();

  const [statusInfo, setStatusInfo] = useState<AgentStatusResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [splitLayout, setSplitLayout] = useState<boolean>(() => {
    if (typeof window === "undefined") return false;
    return localStorage.getItem("threatscope_analyst_split") === "1";
  });
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [selectedRun, setSelectedRun] = useState<AgentRun | null>(null);

  const [targetType, setTargetType] = useState<"alert" | "incident" | "event" | "ip">("alert");
  const [targetId, setTargetId] = useState<number>(0);
  const [targetIp, setTargetIp] = useState<string>("183.62.140.253");
  const [question, setQuestion] = useState<string>("");

  const [running, setRunning] = useState(false);
  const [streamPhase, setStreamPhase] = useState<string>("");
  const [liveSteps, setLiveSteps] = useState<StreamToolStep[]>([]);
  const [expandedRunbook, setExpandedRunbook] = useState<string | null>(null);
  const [createdIncident, setCreatedIncident] = useState<Incident | null>(null);
  const [submittingRating, setSubmittingRating] = useState<string | null>(null);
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
      setTargetId((prev) => (prev === 0 && al[0] ? al[0].id : prev));
      setSelectedRun((prev) => prev || r[0] || null);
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
  } = useAutoRefresh(loadWorkspace, {
    defaultIntervalMs: 15000,
    wsTypes: ["alert", "incident"],
  });

  const handleTargetTypeChange = (next: "alert" | "incident" | "event" | "ip") => {
    setTargetType(next);
    if (next === "alert" && alerts[0]) setTargetId(alerts[0].id);
    else if (next === "incident" && incidents[0]) setTargetId(incidents[0].id);
    else if (next === "event" && events[0]) setTargetId(events[0].id);
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canMutate) return;
    setRunning(true);
    setError(null);
    setCreatedIncident(null);
    setLiveSteps([]);
    setStreamPhase("Initializing isolated guardrail check...");

    const payload = {
      target_type: targetType,
      target_id: targetType === "ip" ? 0 : targetId,
      target_ip: targetType === "ip" ? targetIp : undefined,
      analyst_question: question.trim(),
    };

    try {
      const token = getStoredToken();
      const res = await fetch(`${API_BASE}/api/agent/investigate/stream`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `Investigation failed (${res.status})`);
      }

      if (!res.body) {
        const fallbackRun = await apiFetch<AgentRun>("/api/agent/investigate", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        setRuns((prev) => [fallbackRun, ...prev]);
        setSelectedRun(fallbackRun);
        setQuestion("");
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let completedRun: AgentRun | null = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const eventsChunk = buffer.split("\n\n");
        buffer = eventsChunk.pop() || "";

        for (const chunk of eventsChunk) {
          const line = chunk
            .split("\n")
            .find((l) => l.startsWith("data: "));
          if (!line) continue;
          const parsed = JSON.parse(line.slice(6)) as {
            type: string;
            message?: string;
            step?: StreamToolStep;
            run?: AgentRun;
            detail?: string;
          };

          if (parsed.type === "status" && parsed.message) {
            setStreamPhase(parsed.message);
          } else if (parsed.type === "tool_result" && parsed.step) {
            setStreamPhase(`Executing ${parsed.step.tool}...`);
            setLiveSteps((prev) => [...prev, parsed.step!]);
          } else if (parsed.type === "error") {
            throw new Error(parsed.detail || "AI Analyst stream reported an error");
          } else if (parsed.type === "complete" && parsed.run) {
            completedRun = parsed.run;
          }
        }
      }

      if (completedRun) {
        setRuns((prev) => [completedRun!, ...prev.filter((r) => r.id !== completedRun!.id)]);
        setSelectedRun(completedRun);
        setQuestion("");
        showToast("AI Investigation Complete", {
          message: `Run #${completedRun.id} ready for human analyst review.`,
          tone: "success",
        });
      }
    } catch (err) {
      const msg = (err as Error).message;
      setError(msg);
      showToast("Investigation Failed", { message: msg, tone: "error" });
    } finally {
      setRunning(false);
      setStreamPhase("");
    }
  };

  const handleApprove = async (runId: number) => {
    if (!canMutate) return;
    setError(null);
    try {
      const res = await apiFetch<{ agent_run: AgentRun; incident?: Incident | null }>(
        `/api/agent/runs/${runId}/approve`,
        { method: "POST" }
      );
      setRuns((prev) => prev.map((r) => (r.id === runId ? res.agent_run : r)));
      setSelectedRun(res.agent_run);
      if (res.incident) setCreatedIncident(res.incident);
      showToast("Investigation Approved", {
        message: res.incident
          ? `Incident ${res.incident.incident_code} updated/opened.`
          : `Run #${runId} marked approved.`,
        tone: "success",
      });
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleDismiss = async (runId: number) => {
    if (!canMutate) return;
    try {
      const updated = await apiFetch<AgentRun>(`/api/agent/runs/${runId}/dismiss`, {
        method: "POST",
      });
      setRuns((prev) => prev.map((r) => (r.id === runId ? updated : r)));
      setSelectedRun(updated);
      showToast("Investigation Dismissed", { message: `Run #${runId} dismissed.`, tone: "info" });
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleAnalystFeedback = async (
    runId: number,
    rating: "helpful" | "partially_accurate" | "inaccurate"
  ) => {
    setSubmittingRating(rating);
    try {
      const updated = await apiFetch<AgentRun>(`/api/agent/runs/${runId}/feedback`, {
        method: "POST",
        body: JSON.stringify({ rating }),
      });
      setRuns((prev) => prev.map((r) => (r.id === runId ? updated : r)));
      setSelectedRun(updated);
      showToast("Quality Feedback Saved", {
        message: `Rated Run #${runId} as ${rating.replace("_", " ")}.`,
        tone: "success",
      });
    } catch (err) {
      showToast("Feedback Error", {
        message: (err as Error).message,
        tone: "error",
      });
    } finally {
      setSubmittingRating(null);
    }
  };

  const draft = selectedRun?.draft_incident;
  const risk = draft?.risk_assessment;
  const mitreMappings = draft?.mitre_mappings || [];
  const runbooks = draft?.matched_runbooks || [];
  const mlAssessment = draft?.ml_assessment;
  const guardrails = draft?.security_guardrails;
  const evidenceVerification = draft?.evidence_verification;
  const providerTelemetry = draft?.provider_telemetry;
  const analystFeedback = draft?.analyst_feedback;

  // State-accurate AI Intelligence Orb reflects real investigation/streaming state
  const orbState: AiOrbState = running
    ? liveSteps.length > 0
      ? "streaming"
      : "analyzing"
    : error
    ? "error"
    : selectedRun?.status === "approved"
    ? "verified"
    : "idle";

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="ARTIFICIAL INTELLIGENCE • EVIDENCE-GROUNDED COPILOT"
        title="AI SOC Analyst 3.0"
        description="Prompt-isolated allowlisted tools, MITRE ATT&CK evidence mapping, grounded SOC playbooks, ML probability checks, and human-reviewed containment."
        icon={<AiIntelligenceOrb state={orbState} size="md" />}
        actions={
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <AutoSyncBar
              intervalMs={intervalMs}
              setIntervalMs={setIntervalMs}
              isSyncing={isSyncing}
              lastSyncedAt={lastSyncedAt}
              countdownSec={countdownSec}
              onSyncNow={triggerSync}
            />
            <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-3 py-1.5 flex items-center gap-2">
              <Cpu className="h-3.5 w-3.5 text-[#8B5CF6]" />
              <span className="font-mono text-[var(--text-primary)]">
                {statusInfo?.active_engine || "Loading..."}
              </span>
            </div>
            <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-3 py-1.5 font-mono text-[var(--text-secondary)]">
              {statusInfo?.tools.length || 14} tools • {statusInfo?.total_runs ?? runs.length} runs
            </div>
            <button
              type="button"
              onClick={() =>
                setSplitLayout((prev) => {
                  const next = !prev;
                  localStorage.setItem("threatscope_analyst_split", next ? "1" : "0");
                  return next;
                })
              }
              className={cn(
                "rounded-xl border px-3 py-1.5 font-mono text-[11px] cursor-pointer transition-colors",
                splitLayout
                  ? "border-[#8B5CF6]/50 bg-[#8B5CF6]/15 text-[#C084FC]"
                  : "border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              {splitLayout ? "Split Panel: ON" : "Split Panel: OFF"}
            </button>
          </div>
        }
      />

      {!canMutate && (
        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-card)] px-4 py-2.5 text-xs text-[var(--text-secondary)] flex items-center gap-2">
          <Lock className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
          Signed in as <strong className="uppercase font-mono text-emerald-300">Viewer</strong> — you can review
          and export historical AI runs, while launching or approving runs requires Analyst or Admin privileges.
        </div>
      )}

      {error && <ErrorBanner message={error} />}

      <div className={cn("grid grid-cols-1 gap-5", splitLayout ? "lg:grid-cols-12" : "lg:grid-cols-3")}>
        {/* Left column: Investigation launcher & allowlist */}
        <div className={cn("space-y-4", splitLayout && "lg:col-span-5 lg:max-h-[calc(100vh-11rem)] lg:overflow-y-auto lg:pr-1")}>
          <SocCard accent="ai" className="p-5">
            <form onSubmit={handleRun} className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">Launch Investigation</h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#8B5CF6]/15 text-purple-300 border border-[#8B5CF6]/30">
                  SSE Streaming
                </span>
              </div>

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
                    className={cn(
                      "py-2 px-2.5 rounded-xl border font-medium transition-colors cursor-pointer",
                      targetType === opt.id
                        ? "bg-gradient-to-r from-[#6366F1] to-[#8B5CF6] text-white border-[#8B5CF6]"
                        : "bg-[var(--bg-inset)] text-[var(--text-secondary)] border-[var(--border-default)] hover:text-[var(--text-primary)]"
                    )}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <div className="text-xs space-y-1.5">
                {targetType === "alert" && (
                  <>
                    <label className="text-[var(--text-secondary)] block">Select Alert</label>
                    <select
                      value={targetId}
                      onChange={(e) => setTargetId(Number(e.target.value))}
                      className="ts-input w-full px-3 py-2"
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
                    <label className="text-[var(--text-secondary)] block">Select Incident</label>
                    <select
                      value={targetId}
                      onChange={(e) => setTargetId(Number(e.target.value))}
                      className="ts-input w-full px-3 py-2"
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
                    <label className="text-[var(--text-secondary)] block">Select Security Event</label>
                    <select
                      value={targetId}
                      onChange={(e) => setTargetId(Number(e.target.value))}
                      className="ts-input w-full px-3 py-2"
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
                    <label className="text-[var(--text-secondary)] block">Target IP Address</label>
                    <input
                      required
                      value={targetIp}
                      onChange={(e) => setTargetIp(e.target.value)}
                      placeholder="e.g. 203.0.113.25"
                      className="ts-input w-full px-3 py-2 font-mono"
                    />
                  </>
                )}
              </div>

              <div className="text-xs space-y-1.5">
                <label className="text-[var(--text-secondary)] block">
                  Analyst Question (Prompt-Injection Isolated)
                </label>
                <textarea
                  rows={3}
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder="e.g. Map MITRE techniques, check ML probability, and recommend containment steps..."
                  className="ts-input w-full p-2.5 resize-none"
                />
              </div>

              <Button type="submit" variant="ai" className="w-full" loading={running} disabled={!canMutate}>
                <Sparkles className="h-3.5 w-3.5" />
                {running
                  ? streamPhase || "Running Controlled Tools..."
                  : canMutate
                  ? "Run AI Security Analyst"
                  : "Analyst Role Required"}
              </Button>
            </form>
          </SocCard>

          <SocCard className="p-5 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
              <Wrench className="h-4 w-4 text-[#00D9FF]" />
              Validated Tool Allowlist ({statusInfo?.tools.length ?? 14})
            </div>
            <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
              {(statusInfo?.tools || []).map((t) => (
                <div
                  key={t.name}
                  className="rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] px-2.5 py-1.5 text-[11px]"
                >
                  <span className="font-mono text-[#00D9FF]">{t.name}</span>
                  <div className="text-[var(--text-secondary)]">{t.purpose}</div>
                </div>
              ))}
            </div>
          </SocCard>
        </div>

        {/* Right column: Streaming progress, evidence panels, and audit history */}
        <div
          className={cn(
            "space-y-4",
            splitLayout
              ? "lg:col-span-7 lg:max-h-[calc(100vh-11rem)] lg:overflow-y-auto lg:pr-1"
              : "lg:col-span-2"
          )}
        >
          {running && (
            <SocCard accent="ai" className="p-4 space-y-3">
              <div className="flex items-center justify-between text-xs">
                <div className="flex items-center gap-2 font-semibold text-purple-200">
                  <span className="h-2.5 w-2.5 rounded-full bg-[#8B5CF6] animate-ping" />
                  Live Tool Execution Stream
                </div>
                <span className="font-mono text-[#00D9FF]">{liveSteps.length} steps completed</span>
              </div>
              <div className="space-y-1.5 max-h-44 overflow-y-auto">
                {liveSteps.map((st, idx) => (
                  <div
                    key={`${st.tool}-${idx}`}
                    className="rounded-lg bg-[var(--bg-inset)] border border-[#8B5CF6]/25 px-3 py-1.5 text-[11px] flex items-center justify-between gap-2"
                  >
                    <span className="font-mono text-[#00D9FF] shrink-0">{st.tool}</span>
                    <span className="text-[var(--text-secondary)] truncate">{st.result_summary}</span>
                  </div>
                ))}
              </div>
            </SocCard>
          )}

          {createdIncident && (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300 flex items-center justify-between">
              <span>
                Analyst approved recommendation: Incident{" "}
                <strong className="font-mono">{createdIncident.incident_code}</strong> is active.
              </span>
              <Link href={`/incidents/${createdIncident.id}`} className="inline-flex items-center gap-1 font-semibold underline">
                Open Incident Detail <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          )}

          {selectedRun ? (
            <SocCard accent="ai" className="p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-default)] pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono text-[#00D9FF]">Run #{selectedRun.id}</span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        selectedRun.status
                      )}`}
                    >
                      {selectedRun.status.replace("_", " ")}
                    </span>
                    <span className="text-[var(--text-secondary)] font-mono">
                      {selectedRun.model_used} • {selectedRun.latency_ms}ms
                    </span>
                    {providerTelemetry && (
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded border border-[#243247] bg-[var(--bg-inset)] text-[var(--text-secondary)]">
                        {providerTelemetry.privacy_mode.replaceAll("_", " ")}
                      </span>
                    )}
                    {guardrails && (
                      <span
                        className={cn(
                          "text-[10px] font-mono px-2 py-0.5 rounded border",
                          guardrails.injection_detected
                            ? "bg-amber-500/15 text-amber-300 border-amber-500/35"
                            : "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                        )}
                      >
                        {guardrails.injection_detected
                          ? `Guardrail Sanitized (${guardrails.flagged_fields.join(", ")})`
                          : "Guardrail Verified"}
                      </span>
                    )}
                  </div>
                  <h2 className="text-base font-bold text-[var(--text-primary)] mt-1.5">
                    {draft?.title || `Investigation (${selectedRun.target_type}:${selectedRun.target_id})`}
                  </h2>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      downloadWithAuth(
                        `/api/agent/runs/${selectedRun.id}/report`,
                        `threatscope-analyst-run-${selectedRun.id}.md`
                      ).catch((err) => setError((err as Error).message))
                    }
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export Report (.md)
                  </Button>

                  {canMutate && selectedRun.status === "needs_review" && (
                    <>
                      <Button variant="primary" size="sm" onClick={() => handleApprove(selectedRun.id)}>
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve &amp; Open Incident
                      </Button>
                      <Button variant="secondary" size="sm" onClick={() => handleDismiss(selectedRun.id)}>
                        <XCircle className="h-3.5 w-3.5" />
                        Dismiss
                      </Button>
                    </>
                  )}
                </div>
              </div>

              {/* Risk + ML Signal cards */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {risk && (
                  <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-[var(--text-secondary)] flex items-center gap-1.5">
                        <ShieldAlert className="h-3.5 w-3.5 text-[#00D9FF]" />
                        Evidence Risk Score
                      </span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-[var(--text-primary)]">{risk.score}/100</span>
                        <span
                          className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                            risk.level
                          )}`}
                        >
                          {risk.level}
                        </span>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {risk.factors.map((f, i) => (
                        <span
                          key={i}
                          className="text-[10px] font-mono px-2 py-0.5 rounded bg-[var(--bg-card)] text-[var(--text-secondary)] border border-[var(--border-default)]"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3.5 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-[var(--text-secondary)] flex items-center gap-1.5">
                      <BrainCircuit className="h-3.5 w-3.5 text-[#8B5CF6]" />
                      ML Classifier Signal
                    </span>
                    <span className="text-[10px] font-mono text-purple-300 uppercase">
                      {mlAssessment?.status || "untrained"}
                    </span>
                  </div>
                  {mlAssessment?.status === "scored" ? (
                    <div className="font-mono text-[var(--text-primary)]">
                      {mlAssessment.model_name}:{" "}
                      <strong>{((mlAssessment.threat_probability ?? 0) * 100).toFixed(1)}%</strong>{" "}
                      <span className="text-[11px] text-[var(--text-secondary)]">
                        (anomaly={mlAssessment.anomaly_score ?? "N/A"})
                      </span>
                    </div>
                  ) : (
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      No trained ML model active yet — train models in{" "}
                      <Link href="/ml" className="text-[#00D9FF] underline">
                        ML Detection
                      </Link>
                      .
                    </div>
                  )}
                </div>
              </div>

              {/* Investigation summary */}
              <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-4 text-xs text-[var(--text-primary)] whitespace-pre-line leading-relaxed">
                {selectedRun.summary}
              </div>

              {/* Evidence Verification: Observed Facts vs Hypotheses vs Uncertainty */}
              {evidenceVerification && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3.5 space-y-2">
                    <div className="font-semibold text-emerald-300 flex items-center justify-between">
                      <span>Verified Observed Facts ({evidenceVerification.observed_facts.length})</span>
                      <span className="text-[10px] font-mono text-[var(--text-muted)]">Source-Cited</span>
                    </div>
                    <ul className="space-y-1.5 text-[11px] text-[var(--text-secondary)]">
                      {evidenceVerification.observed_facts.map((fact, idx) => (
                        <li key={idx} className="leading-snug">
                          <span className="font-mono text-[#00D9FF] mr-1.5">[{fact.evidence_ref}]</span>
                          {fact.statement}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3.5 space-y-2">
                    <div className="font-semibold text-amber-300">Hypotheses &amp; Uncertainty</div>
                    {evidenceVerification.hypotheses.map((h, idx) => (
                      <div key={`h-${idx}`} className="text-[11px] text-[var(--text-primary)]">
                        <span className="font-mono text-purple-300 mr-1">Hypothesis:</span>
                        {h}
                      </div>
                    ))}
                    {evidenceVerification.uncertainty_notes.map((u, idx) => (
                      <div key={`u-${idx}`} className="text-[11px] text-amber-200/80">
                        <span className="font-mono text-amber-400 mr-1">Uncertainty:</span>
                        {u}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* MITRE ATT&CK Mappings */}
              {mitreMappings.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                    <Radar className="h-4 w-4 text-[#00D9FF]" />
                    Evidence-Backed MITRE ATT&amp;CK Mapping ({mitreMappings.length})
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {mitreMappings.map((m) => (
                      <div
                        key={m.technique_id}
                        className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-[#00D9FF]">{m.technique_id}</span>
                          <span className="text-[10px] font-mono text-purple-300">{m.tactic}</span>
                        </div>
                        <div className="font-medium text-[var(--text-primary)]">{m.name}</div>
                        <div className="text-[11px] text-[var(--text-secondary)]">{m.evidence_basis}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Grounded SOC Runbooks */}
              {runbooks.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                    <BookOpen className="h-4 w-4 text-[#8B5CF6]" />
                    Grounded SOC Playbooks ({runbooks.length})
                  </div>
                  <div className="space-y-2">
                    {runbooks.map((rb) => {
                      const isOpen = expandedRunbook === rb.id;
                      return (
                        <div
                          key={rb.id}
                          className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] overflow-hidden text-xs"
                        >
                          <button
                            type="button"
                            onClick={() => setExpandedRunbook(isOpen ? null : rb.id)}
                            className="w-full px-3.5 py-2.5 flex items-center justify-between text-left cursor-pointer hover:bg-[var(--bg-elevated)] transition-colors"
                          >
                            <div>
                              <span className="font-mono text-purple-300 mr-2">{rb.id}</span>
                              <span className="font-semibold text-[var(--text-primary)]">{rb.title}</span>
                            </div>
                            <div className="flex items-center gap-2 text-[11px] text-[var(--text-secondary)]">
                              <span className="font-mono">{rb.mitre_techniques.join(", ")}</span>
                              {isOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                            </div>
                          </button>
                          {isOpen && (
                            <div className="px-3.5 pb-3 pt-1 border-t border-[var(--border-default)] space-y-1.5 text-[11px] text-[var(--text-secondary)]">
                              <ol className="list-decimal list-inside space-y-1">
                                {rb.steps.map((s, idx) => (
                                  <li key={idx}>{s}</li>
                                ))}
                              </ol>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {selectedRun.recommendations && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                    <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    Human-Reviewed Response Recommendations
                  </div>
                  <ul className="space-y-1.5 text-xs text-[var(--text-secondary)]">
                    {selectedRun.recommendations.map((rec, i) => (
                      <li
                        key={i}
                        className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-3.5 py-2.5"
                      >
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedRun.tool_calls && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                    <Wrench className="h-4 w-4 text-[#00D9FF]" />
                    Tool Execution Audit Trace ({selectedRun.tool_calls.length} calls)
                  </div>
                  <div className="space-y-1.5 max-h-60 overflow-y-auto pr-1">
                    {selectedRun.tool_calls.map((tc, i) => (
                      <div
                        key={i}
                        className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] px-3 py-2 text-[11px] font-mono"
                      >
                        <span className="text-[#00D9FF]">{tc.tool}</span>
                        <span className="text-[var(--text-muted)]">({JSON.stringify(tc.args)})</span>
                        <div className="text-[var(--text-secondary)] font-sans mt-0.5">{tc.result_summary}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Analyst feedback on AI run quality */}
              <div className="border-t border-[var(--border-default)] pt-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="text-[var(--text-secondary)]">
                  {analystFeedback ? (
                    <span className="text-emerald-300">
                      Quality feedback: <strong className="uppercase">{analystFeedback.rating.replace("_", " ")}</strong>{" "}
                      by {analystFeedback.reviewer}
                    </span>
                  ) : (
                    <span>Rate this AI investigation for SOC quality tracking:</span>
                  )}
                </div>
                {canMutate && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={submittingRating === "helpful"}
                      onClick={() => handleAnalystFeedback(selectedRun.id, "helpful")}
                    >
                      <ThumbsUp className="h-3 w-3 text-emerald-400" />
                      Helpful
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={submittingRating === "partially_accurate"}
                      onClick={() => handleAnalystFeedback(selectedRun.id, "partially_accurate")}
                    >
                      <AlertTriangle className="h-3 w-3 text-amber-400" />
                      Needs Tuning
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={submittingRating === "inaccurate"}
                      onClick={() => handleAnalystFeedback(selectedRun.id, "inaccurate")}
                    >
                      <XCircle className="h-3 w-3 text-red-400" />
                      Inaccurate
                    </Button>
                  </div>
                )}
              </div>
            </SocCard>
          ) : (
            <SocCard className="p-10">
              <EmptyState
                title="No Investigation Selected"
                description="Select an alert, incident, event, or IP on the left and launch the AI Security Analyst to begin."
              />
            </SocCard>
          )}

          <SocCard className="p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              Agent Investigation Audit History ({runs.length})
            </h3>
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {runs.map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => setSelectedRun(r)}
                  className={cn(
                    "w-full text-left rounded-xl border px-3.5 py-2.5 text-xs flex items-center justify-between gap-3 cursor-pointer transition-colors",
                    selectedRun?.id === r.id
                      ? "border-[#8B5CF6] bg-[#8B5CF6]/10"
                      : "border-[var(--border-default)] bg-[var(--bg-inset)] hover:border-[#334155]"
                  )}
                >
                  <div className="min-w-0">
                    <div className="font-medium text-[var(--text-primary)] truncate">
                      Run #{r.id} — {r.draft_incident?.title || `${r.target_type}:${r.target_id}`}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)] font-mono">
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
                    <div className="text-[10px] font-mono text-[var(--text-muted)] mt-1">
                      {formatRelativeTime(r.created_at)}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </SocCard>
        </div>
      </div>
    </div>
  );
}
