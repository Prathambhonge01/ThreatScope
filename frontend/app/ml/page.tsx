"use client";

import React, { useCallback, useState } from "react";
import Link from "next/link";
import {
  BrainCircuit,
  Play,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  Activity,
  ShieldAlert,
  Clock,
  ThumbsUp,
  ThumbsDown,
  ArrowRight,
  Info,
} from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import { AppShell } from "@/components/AppShell";
import { AutoSyncBar } from "@/components/Motion";
import { SocCard, EmptyState, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ToastProvider";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { MLModelVersion, MLPrediction, MLStatusResponse, SecurityEvent } from "@/lib/types";
import { cn, formatRelativeTime } from "@/lib/utils";

const INITIAL_PROBE = {
  source_ip: "185.220.101.4",
  event_type: "failed_login",
  action: "blocked",
  status_code: 401,
  bytes_transferred: 2048,
  failed_attempts_window: 8,
  event_count_window: 10,
  unique_endpoints_window: 3,
  endpoint: "/api/auth/login",
  user_agent: "hydra/9.4",
  target_port: 22,
  ip_reputation_score: 86,
  is_malicious_feed: 1,
};

export default function MLDetectionPage() {
  const { canMutate } = useAuth();
  const { showToast } = useToast();

  const [mlStatus, setMlStatus] = useState<MLStatusResponse | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string>("");
  const [selectedModelId, setSelectedModelId] = useState<string>("");
  const [probe, setProbe] = useState(INITIAL_PROBE);
  const [activePrediction, setActivePrediction] = useState<MLPrediction | null>(null);

  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [predicting, setPredicting] = useState(false);
  const [submittingFeedback, setSubmittingFeedback] = useState<string | null>(null);
  const [error, setError] = useState("");

  const fetchData = useCallback(async () => {
    try {
      const [statusData, eventsData] = await Promise.all([
        apiFetch<MLStatusResponse>("/api/ml/status"),
        apiFetch<SecurityEvent[]>("/api/events?limit=25"),
      ]);
      setMlStatus(statusData);
      setEvents(eventsData);
      setSelectedEventId((prev) => prev || (eventsData[0] ? String(eventsData[0].id) : ""));
      setSelectedModelId((prev) => prev || (statusData.active_model ? String(statusData.active_model.id) : ""));
      setActivePrediction((prev) => prev || statusData.recent_predictions[0] || null);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load ML workspace state");
    } finally {
      setLoading(false);
    }
  }, []);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchData, { defaultIntervalMs: 15000 });

  const handleTrainModels = async () => {
    setTraining(true);
    setError("");
    try {
      const res = await apiFetch<{ status: string; active_model: MLModelVersion | null }>("/api/ml/train", {
        method: "POST",
        body: JSON.stringify({ test_ratio: 0.25, contamination: 0.18 }),
      });
      showToast("ML Pipeline Trained", {
        message: res.active_model
          ? `Active model: ${res.active_model.model_name}`
          : "Models trained on current telemetry.",
        tone: "success",
      });
      await fetchData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Model training failed";
      setError(msg);
      showToast("Training Failed", { message: msg, tone: "error" });
    } finally {
      setTraining(false);
    }
  };

  const handleScoreEvent = async () => {
    if (!selectedEventId) return;
    setPredicting(true);
    setError("");
    try {
      const qs = selectedModelId ? `?model_version_id=${encodeURIComponent(selectedModelId)}` : "";
      const res = await apiFetch<MLPrediction>(`/api/ml/predict/event/${selectedEventId}${qs}`, {
        method: "POST",
      });
      setActivePrediction(res);
      showToast("Inference Complete", {
        message: `Predicted ${res.predicted_label.toUpperCase()} in ${res.inference_latency_ms} ms`,
        tone: "success",
      });
      await fetchData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to score event";
      setError(msg);
      showToast("Inference Error", { message: msg, tone: "error" });
    } finally {
      setPredicting(false);
    }
  };

  const handleScoreProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    setPredicting(true);
    setError("");
    try {
      const res = await apiFetch<MLPrediction>("/api/ml/predict", {
        method: "POST",
        body: JSON.stringify({
          ...probe,
          model_version_id: selectedModelId ? Number(selectedModelId) : undefined,
        }),
      });
      setActivePrediction(res);
      showToast("Telemetry Scored", {
        message: `Classified as ${res.predicted_label.toUpperCase()}`,
        tone: "success",
      });
      await fetchData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Telemetry scoring failed";
      setError(msg);
      showToast("Inference Error", { message: msg, tone: "error" });
    } finally {
      setPredicting(false);
    }
  };

  const handleFeedback = async (
    predId: number,
    feedback: "true_positive" | "false_positive" | "true_negative" | "false_negative"
  ) => {
    setSubmittingFeedback(feedback);
    try {
      const updated = await apiFetch<MLPrediction>(`/api/ml/predictions/${predId}/feedback`, {
        method: "POST",
        body: JSON.stringify({ feedback }),
      });
      setActivePrediction(updated);
      showToast("Feedback Recorded", {
        message: `Analyst disposition (${feedback.replace("_", " ")}) stored for retraining.`,
        tone: "success",
      });
      await fetchData();
    } catch (err) {
      showToast("Feedback Failed", {
        message: err instanceof Error ? err.message : "Could not record feedback",
        tone: "error",
      });
    } finally {
      setSubmittingFeedback(null);
    }
  };

  const isUntrained = !mlStatus || mlStatus.status === "untrained";
  const chartData = (activePrediction?.top_attributions || []).map((item) => ({
    feature: item.feature,
    contribution: item.contribution,
    value: item.value,
  }));

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader
          eyebrow="Machine Learning Engine"
          title="ML Threat Detection"
          description="Real-time inference with leak-free pre-detection telemetry features, calibrated supervised scoring, and explainable feature attributions."
          icon={<BrainCircuit className="h-5 w-5 text-[#8B5CF6]" />}
          actions={
            <div className="flex flex-wrap items-center gap-2.5">
              <AutoSyncBar
                intervalMs={intervalMs}
                setIntervalMs={setIntervalMs}
                isSyncing={isSyncing}
                lastSyncedAt={lastSyncedAt}
                countdownSec={countdownSec}
                onSyncNow={() => triggerSync()}
              />
              <Link
                href="/ml-analytics"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-default)] text-xs font-medium text-[var(--text-primary)] hover:border-[#8B5CF6]/50 transition-colors"
              >
                Model Analytics <ArrowRight className="h-3.5 w-3.5" />
              </Link>
              {canMutate && (
                <Button variant="ai" size="sm" loading={training} onClick={handleTrainModels}>
                  <Sparkles className="h-3.5 w-3.5" />
                  {isUntrained ? "Train ML Pipeline" : "Retrain Models"}
                </Button>
              )}
            </div>
          }
        />

        {error && <ErrorBanner message={error} />}

        {loading ? (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <SkeletonBlock className="h-64" />
            <SkeletonBlock className="h-64 lg:col-span-2" />
          </div>
        ) : (
          <>
            {isUntrained ? (
              <SocCard accent="ai" className="p-6">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-purple-300">
                      <Info className="h-4 w-4" /> Model Registry State: Untrained
                    </div>
                    <h2 className="text-lg font-semibold text-slate-100">
                      No Trained Scikit-Learn Classifier Active Yet
                    </h2>
                    <p className="text-sm text-slate-400 max-w-2xl">
                      ThreatScope never fabricates ML scores or metrics. Train the Logistic Regression baseline,
                      Random Forest classifier, and Isolation Forest anomaly detector on your chronological database
                      telemetry to enable live inference.
                    </p>
                  </div>
                  {canMutate ? (
                    <Button variant="ai" loading={training} onClick={handleTrainModels}>
                      <Play className="h-4 w-4" />
                      Train Models Now
                    </Button>
                  ) : (
                    <span className="text-xs text-slate-400 border border-slate-700 rounded-lg px-3 py-2">
                      Analyst or Admin role required to train models
                    </span>
                  )}
                </div>
              </SocCard>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <SocCard accent="ai" className="p-4">
                  <div className="text-xs text-slate-400">Active Primary Classifier</div>
                  <div className="mt-1 text-base font-semibold text-slate-100 truncate">
                    {mlStatus.active_model?.model_name ?? "None selected"}
                  </div>
                  <div className="mt-1 text-[11px] font-mono text-purple-300 truncate">
                    {mlStatus.active_model?.version_tag ?? "untrained"}
                  </div>
                </SocCard>
                <SocCard className="p-4">
                  <div className="text-xs text-slate-400">Held-Out F1 / PR-AUC</div>
                  <div className="mt-1 text-xl font-bold font-mono text-cyan-300">
                    {mlStatus.active_model?.metrics?.f1 != null
                      ? `${(mlStatus.active_model.metrics.f1 * 100).toFixed(1)}%`
                      : "N/A"}
                    <span className="text-xs text-slate-400 font-normal ml-2">
                      PR-AUC{" "}
                      {mlStatus.active_model?.metrics?.pr_auc != null
                        ? mlStatus.active_model.metrics.pr_auc.toFixed(3)
                        : "N/A"}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">Chronological holdout split</div>
                </SocCard>
                <SocCard className="p-4">
                  <div className="text-xs text-slate-400">Companion Anomaly Detector</div>
                  <div className="mt-1 text-base font-semibold text-slate-100 truncate">
                    {mlStatus.anomaly_model?.model_name ?? "Not trained"}
                  </div>
                  <div className="mt-1 text-[11px] text-amber-300">Uncalibrated outlier ranking</div>
                </SocCard>
                <SocCard className="p-4">
                  <div className="text-xs text-slate-400">Live Predictions Logged</div>
                  <div className="mt-1 text-xl font-bold font-mono text-slate-100">
                    {mlStatus.monitoring.total_predictions}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    Avg latency:{" "}
                    {mlStatus.monitoring.avg_inference_latency_ms != null
                      ? `${mlStatus.monitoring.avg_inference_latency_ms} ms`
                      : "No runs yet"}
                  </div>
                </SocCard>
              </div>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              {/* Left column: Inference triggers */}
              <div className="xl:col-span-5 space-y-5">
                <SocCard className="p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                      <Activity className="h-4 w-4 text-cyan-400" />
                      Score Recorded Security Event
                    </h2>
                    <span className="text-[11px] font-mono text-slate-400">
                      {mlStatus?.feature_schema.length ?? 16} leak-free features
                    </span>
                  </div>

                  <div className="space-y-3">
                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Model Version</label>
                      <select
                        value={selectedModelId}
                        onChange={(e) => setSelectedModelId(e.target.value)}
                        disabled={isUntrained}
                        className="ts-input w-full px-3 py-2 text-xs"
                      >
                        {mlStatus?.models.map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.model_name} (
                            {m.task_type === "unsupervised_anomaly"
                              ? "Uncalibrated Anomaly"
                              : m.is_active
                              ? "Active"
                              : "Ready"}
                            )
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs text-slate-400 mb-1">Select Security Event</label>
                      <select
                        value={selectedEventId}
                        onChange={(e) => setSelectedEventId(e.target.value)}
                        className="ts-input w-full px-3 py-2 text-xs"
                      >
                        {events.map((ev) => (
                          <option key={ev.id} value={ev.id}>
                            #{ev.id} · {ev.event_type} · {ev.source_ip} ({ev.severity})
                          </option>
                        ))}
                      </select>
                    </div>

                    <Button
                      variant="primary"
                      className="w-full"
                      loading={predicting}
                      disabled={isUntrained || !selectedEventId}
                      onClick={handleScoreEvent}
                    >
                      <Play className="h-3.5 w-3.5" />
                      Run ML Inference on Event
                    </Button>
                  </div>
                </SocCard>

                <SocCard className="p-5 space-y-4">
                  <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-purple-400" />
                    Score Custom Telemetry Probe
                  </h2>
                  <form onSubmit={handleScoreProbe} className="grid grid-cols-2 gap-3 text-xs">
                    <div>
                      <label className="block text-slate-400 mb-1">Source IP</label>
                      <input
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.source_ip}
                        onChange={(e) => setProbe({ ...probe, source_ip: e.target.value })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Event Type</label>
                      <select
                        className="ts-input w-full px-2.5 py-1.5"
                        value={probe.event_type}
                        onChange={(e) => setProbe({ ...probe, event_type: e.target.value })}
                      >
                        <option value="failed_login">failed_login</option>
                        <option value="successful_login">successful_login</option>
                        <option value="anomalous_access">anomalous_access</option>
                        <option value="port_scan">port_scan</option>
                        <option value="api_abuse">api_abuse</option>
                        <option value="privilege_escalation">privilege_escalation</option>
                        <option value="malware_callback">malware_callback</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Endpoint</label>
                      <input
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.endpoint}
                        onChange={(e) => setProbe({ ...probe, endpoint: e.target.value })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">User Agent</label>
                      <input
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.user_agent}
                        onChange={(e) => setProbe({ ...probe, user_agent: e.target.value })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Failed Window (15m)</label>
                      <input
                        type="number"
                        min={0}
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.failed_attempts_window}
                        onChange={(e) => setProbe({ ...probe, failed_attempts_window: Number(e.target.value) })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">IP Reputation (0-100)</label>
                      <input
                        type="number"
                        min={0}
                        max={100}
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.ip_reputation_score}
                        onChange={(e) => setProbe({ ...probe, ip_reputation_score: Number(e.target.value) })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Target Port</label>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        className="ts-input w-full px-2.5 py-1.5 font-mono"
                        value={probe.target_port}
                        onChange={(e) => setProbe({ ...probe, target_port: Number(e.target.value) })}
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Threat Feed Hit</label>
                      <select
                        className="ts-input w-full px-2.5 py-1.5"
                        value={probe.is_malicious_feed}
                        onChange={(e) => setProbe({ ...probe, is_malicious_feed: Number(e.target.value) })}
                      >
                        <option value={1}>Yes (Malicious Feed)</option>
                        <option value={0}>No</option>
                      </select>
                    </div>
                    <div className="col-span-2 pt-1">
                      <Button
                        type="submit"
                        variant="ai"
                        className="w-full"
                        loading={predicting}
                        disabled={isUntrained}
                      >
                        <BrainCircuit className="h-3.5 w-3.5" />
                        Classify Probe Payload
                      </Button>
                    </div>
                  </form>
                </SocCard>
              </div>

              {/* Right column: Prediction result + Feature attributions */}
              <div className="xl:col-span-7 space-y-5">
                {!activePrediction ? (
                  <SocCard className="p-8">
                    <EmptyState
                      title="No ML Prediction Selected"
                      description={
                        isUntrained
                          ? "Train the ML pipeline first, then score any recorded event or custom telemetry probe."
                          : "Select an event or submit a telemetry probe on the left to inspect probabilities, anomaly rankings, and feature attributions."
                      }
                    />
                  </SocCard>
                ) : (
                  <SocCard accent="ai" className="p-5 space-y-5">
                    <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800/80 pb-4">
                      <div>
                        <div className="flex items-center gap-2">
                          <span
                            className={cn(
                              "px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wider border",
                              activePrediction.predicted_label === "threat" ||
                                activePrediction.predicted_label === "anomaly"
                                ? "bg-red-500/15 text-red-300 border-red-500/30"
                                : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                            )}
                          >
                            {activePrediction.predicted_label}
                          </span>
                          <span className="text-xs font-mono text-slate-400">{activePrediction.model_name}</span>
                          {activePrediction.event_id && (
                            <span className="text-xs font-mono text-cyan-300">
                              Event #{activePrediction.event_id}
                            </span>
                          )}
                        </div>
                        <div className="mt-1.5 text-xs text-slate-400 flex items-center gap-3">
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3.5 w-3.5" /> {activePrediction.inference_latency_ms} ms
                          </span>
                          <span>Band: {activePrediction.confidence_band}</span>
                          <span>{formatRelativeTime(activePrediction.created_at)}</span>
                        </div>
                      </div>

                      {canMutate && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            loading={submittingFeedback === "true_positive"}
                            onClick={() => handleFeedback(activePrediction.id, "true_positive")}
                          >
                            <ThumbsUp className="h-3 w-3 text-emerald-400" />
                            True Positive
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            loading={submittingFeedback === "false_positive"}
                            onClick={() => handleFeedback(activePrediction.id, "false_positive")}
                          >
                            <ThumbsDown className="h-3 w-3 text-amber-400" />
                            False Positive
                          </Button>
                        </div>
                      )}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <div className="rounded-xl bg-[#0B1120] border border-slate-800 p-4">
                        <div className="flex items-center justify-between text-xs text-slate-400">
                          <span>Threat Probability</span>
                          <span className="text-emerald-300 font-medium">
                            {activePrediction.scores_calibrated ? "Calibrated" : "Unavailable"}
                          </span>
                        </div>
                        <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
                          {activePrediction.threat_probability != null
                            ? `${(activePrediction.threat_probability * 100).toFixed(1)}%`
                            : "N/A (Unsupervised)"}
                        </div>
                        <div className="mt-1 text-[11px] text-slate-400">
                          Derived strictly from pre-detection telemetry features.
                        </div>
                      </div>

                      <div className="rounded-xl bg-[#0B1120] border border-slate-800 p-4">
                        <div className="flex items-center justify-between text-xs text-slate-400">
                          <span>Isolation Forest Anomaly Score</span>
                          <span className="text-amber-300 font-medium">Uncalibrated</span>
                        </div>
                        <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
                          {activePrediction.anomaly_score != null ? activePrediction.anomaly_score.toFixed(4) : "N/A"}
                        </div>
                        <div className="mt-1 text-[11px] text-slate-400">
                          Relative outlier score (&gt;0 indicates stronger anomaly), not a probability.
                        </div>
                      </div>
                    </div>

                    {activePrediction.analyst_feedback && (
                      <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200 flex items-center gap-2">
                        <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                        Analyst disposition recorded: <strong>{activePrediction.analyst_feedback}</strong> by{" "}
                        {activePrediction.feedback_by}
                      </div>
                    )}

                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                        Top Feature Attributions ({activePrediction.top_attributions?.[0]?.method ?? "model"})
                      </h3>
                      <div className="h-56 w-full">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 20, left: 40, bottom: 4 }}>
                            <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                            <XAxis type="number" stroke="#94A3B8" fontSize={11} />
                            <YAxis dataKey="feature" type="category" stroke="#94A3B8" fontSize={11} width={155} />
                            <Tooltip
                              contentStyle={{
                                backgroundColor: "#0B1120",
                                borderColor: "#243247",
                                borderRadius: "0.75rem",
                                fontSize: "12px",
                              }}
                            />
                            <Bar dataKey="contribution" radius={[0, 4, 4, 0]}>
                              {chartData.map((entry, idx) => (
                                <Cell
                                  key={`attr-${idx}`}
                                  fill={entry.contribution >= 0 ? "#8B5CF6" : "#00D9FF"}
                                />
                              ))}
                            </Bar>
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </div>
                  </SocCard>
                )}

                {/* Recent Inference Audit Table */}
                <SocCard className="p-5">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="text-sm font-semibold text-slate-100">Recent Inference History</h3>
                    <span className="text-xs text-slate-400">{mlStatus?.recent_predictions.length ?? 0} logged</span>
                  </div>
                  {!mlStatus?.recent_predictions.length ? (
                    <p className="text-xs text-slate-400">No predictions executed yet.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-slate-400">
                            <th className="py-2 pr-3">ID</th>
                            <th className="py-2 pr-3">Model</th>
                            <th className="py-2 pr-3">Label</th>
                            <th className="py-2 pr-3">Prob.</th>
                            <th className="py-2 pr-3">Anomaly</th>
                            <th className="py-2 pr-3">Feedback</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {mlStatus.recent_predictions.slice(0, 8).map((p) => (
                            <tr
                              key={p.id}
                              onClick={() => setActivePrediction(p)}
                              className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                            >
                              <td className="py-2 pr-3 font-mono text-slate-300">#{p.id}</td>
                              <td className="py-2 pr-3 text-slate-200">{p.model_name}</td>
                              <td className="py-2 pr-3 font-semibold uppercase text-cyan-300">{p.predicted_label}</td>
                              <td className="py-2 pr-3 font-mono">
                                {p.threat_probability != null ? `${(p.threat_probability * 100).toFixed(1)}%` : "—"}
                              </td>
                              <td className="py-2 pr-3 font-mono">
                                {p.anomaly_score != null ? p.anomaly_score.toFixed(3) : "—"}
                              </td>
                              <td className="py-2 pr-3 text-slate-400">{p.analyst_feedback ?? "Pending"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </SocCard>
              </div>
            </div>

            {mlStatus && (
              <SocCard className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-cyan-400 shrink-0" />
                  <span>
                    Leakage guard active: excluded post-detection columns (
                    <span className="font-mono text-slate-300">
                      {mlStatus.excluded_leakage_columns.join(", ")}
                    </span>
                    ).
                  </span>
                </div>
              </SocCard>
            )}
          </>
        )}
      </div>
    </AppShell>
  );
}
