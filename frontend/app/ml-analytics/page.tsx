"use client";

import React, { useCallback, useState } from "react";
import Link from "next/link";
import {
  BarChart3,
  CheckCircle2,
  Cpu,
  ShieldCheck,
  Sparkles,
  TrendingUp,
  ArrowLeft,
  AlertTriangle,
  Gauge,
} from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { AutoSyncBar } from "@/components/Motion";
import { SocCard, EmptyState, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ToastProvider";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { MLModelVersion, MLStatusResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function MLAnalyticsPage() {
  const { canMutate, isAdmin } = useAuth();
  const { showToast } = useToast();

  const [statusData, setStatusData] = useState<MLStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [checkingDataset, setCheckingDataset] = useState(false);
  const [activatingId, setActivatingId] = useState<number | null>(null);
  const [error, setError] = useState("");

  const fetchStatus = useCallback(async () => {
    try {
      const res = await apiFetch<MLStatusResponse>("/api/ml/status");
      setStatusData(res);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to fetch ML analytics");
    } finally {
      setLoading(false);
    }
  }, []);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchStatus, { defaultIntervalMs: 20000 });

  const handleRetrain = async () => {
    setTraining(true);
    setError("");
    try {
      await apiFetch("/api/ml/train-async", {
        method: "POST",
        body: JSON.stringify({ test_ratio: 0.25, contamination: 0.18 }),
      });
      showToast("Training Job Queued", {
        message: "Background training job started with dataset deduplication and SHA-256 verification.",
        tone: "info",
      });
      await fetchStatus();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Training failed";
      setError(msg);
      showToast("Training Failed", { message: msg, tone: "error" });
    } finally {
      setTraining(false);
    }
  };

  const handleCheckDataset = async () => {
    setCheckingDataset(true);
    try {
      const ds = await apiFetch<{ version_tag: string; readiness_status: string; row_count: number; duplicate_count: number }>(
        "/api/ml/datasets/check",
        { method: "POST" }
      );
      showToast("Dataset Snapshot Registered", {
        message: `${ds.version_tag}: ${ds.row_count} rows (${ds.duplicate_count} dupes removed) — ${ds.readiness_status}`,
        tone: ds.readiness_status === "ready" ? "success" : "warning",
      });
      await fetchStatus();
    } catch (err) {
      showToast("Dataset Check Failed", {
        message: err instanceof Error ? err.message : "Could not check dataset",
        tone: "error",
      });
    } finally {
      setCheckingDataset(false);
    }
  };

  const handleActivate = async (modelId: number) => {
    setActivatingId(modelId);
    try {
      const res = await apiFetch<MLModelVersion>(`/api/ml/models/${modelId}/activate`, {
        method: "POST",
      });
      showToast("Active Model Updated", {
        message: `${res.model_name} is now primary.`,
        tone: "success",
      });
      await fetchStatus();
    } catch (err) {
      showToast("Activation Failed", {
        message: err instanceof Error ? err.message : "Could not promote model",
        tone: "error",
      });
    } finally {
      setActivatingId(null);
    }
  };

  const active = statusData?.active_model;
  const anomaly = statusData?.anomaly_model;
  const supervisedModels = (statusData?.models ?? []).filter((m) => m.task_type === "supervised_binary");

  const comparisonChart = supervisedModels.slice(0, 6).map((m) => ({
    name: `${m.model_name.replace(" Classifier", "").replace(" Baseline", "")} (#${m.id})`,
    Precision: Number(((m.metrics?.precision ?? 0) * 100).toFixed(1)),
    Recall: Number(((m.metrics?.recall ?? 0) * 100).toFixed(1)),
    F1: Number(((m.metrics?.f1 ?? 0) * 100).toFixed(1)),
    "PR-AUC": Number((((m.metrics?.pr_auc ?? 0) as number) * 100).toFixed(1)),
  }));

  const importanceData = (active?.feature_importances ?? []).slice(0, 10).map((f) => ({
    feature: f.feature,
    importance: Number((f.importance * 100).toFixed(2)),
  }));

  const cm = active?.metrics?.confusion_matrix;
  const splitInfo = active?.training_metadata?.split;

  return (
    <div className="space-y-6">
        <PageHeader
          eyebrow="Evaluation & Telemetry Monitoring"
          title="ML Model Analytics & Drift"
          description="Chronological holdout validation metrics, confusion matrices, feature importances, anomaly score distributions, and feature drift telemetry."
          icon={<BarChart3 className="h-5 w-5 text-[#8B5CF6]" />}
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
                href="/ml"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-default)] text-xs font-medium text-[var(--text-primary)] hover:border-[#00D9FF]/50 transition-colors"
              >
                <ArrowLeft className="h-3.5 w-3.5" /> Live Detection
              </Link>
              {canMutate && (
                <>
                  <Button variant="secondary" size="sm" loading={checkingDataset} onClick={handleCheckDataset}>
                    Check Dataset
                  </Button>
                  <Button variant="ai" size="sm" loading={training} onClick={handleRetrain}>
                    <Sparkles className="h-3.5 w-3.5" />
                    Queue Async Training
                  </Button>
                </>
              )}
            </div>
          }
        />

        {error && <ErrorBanner message={error} />}

        {loading ? (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <SkeletonBlock className="h-28" />
            <SkeletonBlock className="h-28" />
            <SkeletonBlock className="h-28" />
            <SkeletonBlock className="h-28" />
          </div>
        ) : !statusData || statusData.status === "untrained" ? (
          <SocCard accent="ai" className="p-8">
            <EmptyState
              title="No Trained Model Metrics Available"
              description="Model Analytics shows real Precision, Recall, F1, PR-AUC, Confusion Matrix, and Drift telemetry once models have been trained on database events."
            />
          </SocCard>
        ) : (
          <>
            {/* Active Model Validation KPIs */}
            <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
              <SocCard accent="ai" className="p-4">
                <div className="text-xs text-slate-400">Precision (Holdout)</div>
                <div className="mt-1 text-2xl font-bold font-mono text-slate-100">
                  {active?.metrics?.precision != null ? `${(active.metrics.precision * 100).toFixed(1)}%` : "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  FPR: {active?.metrics?.false_positive_rate ?? "N/A"}
                </div>
              </SocCard>
              <SocCard className="p-4">
                <div className="text-xs text-slate-400">Recall (Holdout)</div>
                <div className="mt-1 text-2xl font-bold font-mono text-cyan-300">
                  {active?.metrics?.recall != null ? `${(active.metrics.recall * 100).toFixed(1)}%` : "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  FNR: {active?.metrics?.false_negative_rate ?? "N/A"} · Support: {active?.metrics?.test_support?.positive ?? 0}
                </div>
              </SocCard>
              <SocCard className="p-4">
                <div className="text-xs text-slate-400">F1 Score</div>
                <div className="mt-1 text-2xl font-bold font-mono text-purple-300">
                  {active?.metrics?.f1 != null ? `${(active.metrics.f1 * 100).toFixed(1)}%` : "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">Balanced precision/recall</div>
              </SocCard>
              <SocCard className="p-4">
                <div className="text-xs text-slate-400">PR-AUC</div>
                <div className="mt-1 text-2xl font-bold font-mono text-emerald-300">
                  {active?.metrics?.pr_auc != null ? active.metrics.pr_auc.toFixed(4) : "N/A"}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">Imbalance-aware AUC</div>
              </SocCard>
              <SocCard className="p-4">
                <div className="text-xs text-slate-400">Drift Status</div>
                <div
                  className={cn(
                    "mt-1 text-lg font-bold uppercase",
                    statusData.monitoring.drift_status === "warning" ? "text-amber-300" : "text-emerald-300"
                  )}
                >
                  {statusData.monitoring.drift_status.replaceAll("_", " ")}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  Reviewed: {statusData.monitoring.feedback_summary.reviewed_total} predictions
                </div>
              </SocCard>
            </div>

            {/* Model comparison & Confusion Matrix */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              <SocCard className="xl:col-span-7 p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                    <TrendingUp className="h-4 w-4 text-purple-400" />
                    Supervised Classifier Benchmark (Holdout %)
                  </h2>
                  {splitInfo && (
                    <span className="text-[11px] font-mono text-emerald-300">
                      {splitInfo.chronological_no_future_leakage ? "Chronological No-Leak Split" : "Split Logged"} (
                      {splitInfo.train_count} train / {splitInfo.val_count ?? 0} val / {splitInfo.test_count} test)
                    </span>
                  )}
                </div>
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={comparisonChart}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                      <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0B1120",
                          borderColor: "#243247",
                          borderRadius: "0.75rem",
                          fontSize: "12px",
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: "11px" }} />
                      <Bar dataKey="Precision" fill="#00D9FF" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="Recall" fill="#3B82F6" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="F1" fill="#8B5CF6" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="PR-AUC" fill="#10B981" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </SocCard>

              <SocCard className="xl:col-span-5 p-5 space-y-4">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-cyan-400" />
                  Confusion Matrix — {active?.model_name ?? "N/A"}
                </h2>
                {cm ? (
                  <div className="grid grid-cols-2 gap-3 pt-2">
                    <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-center">
                      <div className="text-xs text-emerald-300">True Negative (TN)</div>
                      <div className="mt-1 text-3xl font-bold font-mono text-slate-100">{cm.tn}</div>
                      <div className="text-[11px] text-slate-400">Benign accurately cleared</div>
                    </div>
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-center">
                      <div className="text-xs text-amber-300">False Positive (FP)</div>
                      <div className="mt-1 text-3xl font-bold font-mono text-slate-100">{cm.fp}</div>
                      <div className="text-[11px] text-slate-400">Benign flagged as threat</div>
                    </div>
                    <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-center">
                      <div className="text-xs text-red-300">False Negative (FN)</div>
                      <div className="mt-1 text-3xl font-bold font-mono text-slate-100">{cm.fn}</div>
                      <div className="text-[11px] text-slate-400">Threat missed by classifier</div>
                    </div>
                    <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-4 text-center">
                      <div className="text-xs text-cyan-300">True Positive (TP)</div>
                      <div className="mt-1 text-3xl font-bold font-mono text-slate-100">{cm.tp}</div>
                      <div className="text-[11px] text-slate-400">Threat accurately caught</div>
                    </div>
                  </div>
                ) : (
                  <EmptyState title="No Confusion Matrix" description="Train a supervised model to inspect holdout counts." />
                )}
                {active?.training_metadata?.dataset && (
                  <div className="text-[11px] text-slate-400 border-t border-slate-800 pt-3">
                    Dataset: {active.training_metadata.dataset.total_events} events (
                    {active.training_metadata.dataset.positive_count} threat /{" "}
                    {active.training_metadata.dataset.negative_count} benign).
                  </div>
                )}
              </SocCard>
            </div>

            {/* Feature Importance & Isolation Forest Distribution */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              <SocCard className="xl:col-span-6 p-5 space-y-4">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-purple-400" />
                  Global Feature Importance — {active?.model_name}
                </h2>
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={importanceData} layout="vertical" margin={{ top: 4, right: 20, left: 40, bottom: 4 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis type="number" stroke="#94A3B8" fontSize={11} unit="%" />
                      <YAxis dataKey="feature" type="category" stroke="#94A3B8" fontSize={11} width={155} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0B1120",
                          borderColor: "#243247",
                          borderRadius: "0.75rem",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="importance" fill="#8B5CF6" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </SocCard>

              <SocCard className="xl:col-span-6 p-5 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                    <Gauge className="h-4 w-4 text-amber-400" />
                    Isolation Forest Anomaly Score Distribution
                  </h2>
                  <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-[11px] text-amber-300">
                    Uncalibrated Ranking
                  </span>
                </div>
                {anomaly?.metrics?.score_distribution ? (
                  <>
                    <div className="h-52 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={anomaly.metrics.score_distribution}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                          <XAxis dataKey="bucket" stroke="#94A3B8" fontSize={10} />
                          <YAxis stroke="#94A3B8" fontSize={11} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: "#0B1120",
                              borderColor: "#243247",
                              borderRadius: "0.75rem",
                              fontSize: "12px",
                            }}
                          />
                          <Bar dataKey="count" fill="#F59E0B" radius={[4, 4, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                    <p className="text-[11px] text-slate-400 flex items-center gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 text-amber-400 shrink-0" />
                      {anomaly.metrics.calibration_note}
                    </p>
                  </>
                ) : (
                  <EmptyState
                    title="No Anomaly Distribution"
                    description="Train pipeline to generate Isolation Forest stats."
                  />
                )}
              </SocCard>
            </div>

            {/* Drift & Model Registry Table */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              <SocCard className="xl:col-span-5 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Feature Drift Monitor (Mean Shift |z|)</h2>
                {!statusData.monitoring.drift_features.length ? (
                  <p className="text-xs text-slate-400 py-4">
                    Awaiting live inference predictions to compare recent feature distributions against the training
                    baseline.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {statusData.monitoring.drift_features.map((df) => (
                      <div
                        key={df.feature}
                        className="flex items-center justify-between text-xs border-b border-slate-800/70 pb-2"
                      >
                        <div>
                          <div className="font-mono text-slate-200">{df.feature}</div>
                          <div className="text-[11px] text-slate-400">
                            base {df.baseline_mean} → live {df.recent_mean}
                          </div>
                        </div>
                        <span
                          className={cn(
                            "px-2 py-0.5 rounded font-mono text-[11px]",
                            df.status === "drift_warning"
                              ? "bg-amber-500/20 text-amber-300"
                              : "bg-emerald-500/15 text-emerald-300"
                          )}
                        >
                          z={df.z_shift}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </SocCard>

              <SocCard className="xl:col-span-7 p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Model Version Registry</h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-3">Version</th>
                        <th className="py-2 pr-3">Model</th>
                        <th className="py-2 pr-3">Calibration</th>
                        <th className="py-2 pr-3">F1 / Rate</th>
                        <th className="py-2 pr-3">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {statusData.models.map((m) => (
                        <tr key={m.id}>
                          <td className="py-2.5 pr-3 font-mono text-slate-300">#{m.id}</td>
                          <td className="py-2.5 pr-3">
                            <div className="font-medium text-slate-100">{m.model_name}</div>
                            <div className="text-[10px] font-mono text-slate-400">
                              {m.version_tag}
                              {m.artifact_sha256 ? ` · sha256:${m.artifact_sha256.slice(0, 8)}` : ""}
                            </div>
                          </td>
                          <td className="py-2.5 pr-3">
                            {m.scores_calibrated ? (
                              <span className="text-emerald-300">Calibrated</span>
                            ) : (
                              <span className="text-amber-300">Uncalibrated</span>
                            )}
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-200">
                            {m.task_type === "supervised_binary"
                              ? `${((m.metrics?.f1 ?? 0) * 100).toFixed(1)}% F1`
                              : `${((m.metrics?.anomaly_rate ?? 0) * 100).toFixed(1)}% flagged`}
                          </td>
                          <td className="py-2.5 pr-3">
                            {m.is_active ? (
                              <span className="inline-flex items-center gap-1 text-emerald-300 font-medium">
                                <CheckCircle2 className="h-3.5 w-3.5" /> Active
                              </span>
                            ) : m.task_type === "supervised_binary" && isAdmin ? (
                              <Button
                                size="sm"
                                variant="secondary"
                                loading={activatingId === m.id}
                                onClick={() => handleActivate(m.id)}
                              >
                                Activate
                              </Button>
                            ) : (
                              <span className="text-slate-500">Companion</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </SocCard>
            </div>
            {/* Dataset Quality & Background Training Jobs */}
            {(statusData.latest_dataset || (statusData.jobs && statusData.jobs.length > 0)) && (
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                {statusData.latest_dataset && (
                  <SocCard className="p-5 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-100">Dataset Quality &amp; Provenance</span>
                      <span
                        className={cn(
                          "px-2 py-0.5 rounded font-mono text-[10px] uppercase",
                          statusData.latest_dataset.readiness_status === "ready"
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-amber-500/15 text-amber-300"
                        )}
                      >
                        {statusData.latest_dataset.readiness_status}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-purple-300">
                      {statusData.latest_dataset.version_tag} · schema v{statusData.latest_dataset.schema_version}
                    </div>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                      <div className="rounded-lg bg-[#0B1120] border border-slate-800 p-2">
                        <div className="text-[10px] text-slate-400">Clean Rows</div>
                        <div className="font-mono font-bold text-slate-100">{statusData.latest_dataset.row_count}</div>
                      </div>
                      <div className="rounded-lg bg-[#0B1120] border border-slate-800 p-2">
                        <div className="text-[10px] text-slate-400">Dupes Removed</div>
                        <div className="font-mono font-bold text-amber-300">{statusData.latest_dataset.duplicate_count}</div>
                      </div>
                      <div className="rounded-lg bg-[#0B1120] border border-slate-800 p-2">
                        <div className="text-[10px] text-slate-400">Verified Labels</div>
                        <div className="font-mono font-bold text-emerald-300">{statusData.latest_dataset.verified_label_count}</div>
                      </div>
                      <div className="rounded-lg bg-[#0B1120] border border-slate-800 p-2">
                        <div className="text-[10px] text-slate-400">Weak Labels</div>
                        <div className="font-mono font-bold text-cyan-300">{statusData.latest_dataset.weak_label_count}</div>
                      </div>
                    </div>
                  </SocCard>
                )}

                {statusData.jobs && statusData.jobs.length > 0 && (
                  <SocCard className="p-5 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-100">Latest Training Job</span>
                      <span className="font-mono text-[11px] uppercase text-cyan-300">
                        {statusData.jobs[0].status} ({statusData.jobs[0].progress_pct}%)
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">{statusData.jobs[0].job_uid}</div>
                    <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-[#8B5CF6] to-[#00D9FF] transition-all"
                        style={{ width: `${statusData.jobs[0].progress_pct}%` }}
                      />
                    </div>
                    <div className="text-[11px] text-slate-300">{statusData.jobs[0].stage_message}</div>
                  </SocCard>
                )}
              </div>
            )}
          </>
        )}
      </div>
  );
}
