"use client";

import React, { useEffect, useState } from "react";
import { FlaskConical, Play, ShieldCheck, Lock, CheckCircle2, AlertTriangle } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner, SkeletonBlock, EmptyState } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { DataTableShell, DataTableHead, DataTableRow, DataTableCell } from "@/components/ui/DataTable";
import { cn, severityBadgeClass } from "@/lib/utils";

interface FixturePack {
  id: string;
  name: string;
  description: string;
  data_origin: string;
  record_count: number;
  records: Array<Record<string, unknown>>;
}

interface LabResultRow {
  label: string;
  data_origin: string;
  source_ip: string;
  event_type: string;
  expected_malicious: boolean;
  predicted_malicious: boolean;
  outcome: "true_positive" | "false_positive" | "true_negative" | "false_negative";
  rule_risk_score: number;
  fused_risk_score: number;
  severity: string;
  uncertainty: number;
  mode: string;
  rules_fired: string[];
  ml_signal?: {
    status: string;
    model_version?: string | null;
    threat_probability?: number | null;
  };
  explanation: string;
}

interface LabEvalResponse {
  isolated: boolean;
  mutates_production_db: boolean;
  pack_id: string;
  risk_threshold: number;
  total_evaluated: number;
  elapsed_ms: number;
  metrics: {
    true_positives: number;
    false_positives: number;
    true_negatives: number;
    false_negatives: number;
    precision: number;
    recall: number;
    f1_score: number;
    false_positive_rate: number;
  };
  results: LabResultRow[];
}

export default function DetectionLabPage() {
  const { canMutate } = useAuth();
  const [packs, setPacks] = useState<FixturePack[]>([]);
  const [selectedPack, setSelectedPack] = useState<string>("core_defensive_suite");
  const [includeHistorical, setIncludeHistorical] = useState<boolean>(false);
  const [riskThreshold, setRiskThreshold] = useState<number>(68);
  const [useCustomJson, setUseCustomJson] = useState<boolean>(false);
  const [customJson, setCustomJson] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [evalResult, setEvalResult] = useState<LabEvalResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await apiFetch<{ packs: FixturePack[] }>("/api/lab/fixtures");
        if (cancelled) return;
        setPacks(res.packs);
        if (res.packs[0]) {
          setCustomJson((prev) => prev || JSON.stringify(res.packs[0].records.slice(0, 3), null, 2));
        }
        setError(null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load lab fixtures");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleEvaluate = async () => {
    if (!canMutate) return;
    setRunning(true);
    setError(null);
    try {
      let parsedCustom: Array<Record<string, unknown>> | null = null;
      if (useCustomJson) {
        const parsed = JSON.parse(customJson);
        if (!Array.isArray(parsed)) {
          throw new Error("Custom fixtures JSON must be an array of telemetry objects.");
        }
        parsedCustom = parsed;
      }
      const res = await apiFetch<LabEvalResponse>("/api/lab/evaluate", {
        method: "POST",
        body: JSON.stringify({
          pack_id: selectedPack,
          custom_records: parsedCustom,
          include_historical_sample: includeHistorical,
          historical_limit: 6,
          risk_threshold: riskThreshold,
        }),
      });
      setEvalResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to execute lab evaluation");
    } finally {
      setRunning(false);
    }
  };

  const outcomeBadge = (outcome: LabResultRow["outcome"]) => {
    if (outcome === "true_positive" || outcome === "true_negative") {
      return "success" as const;
    }
    if (outcome === "false_positive") return "warning" as const;
    return "critical" as const;
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="DEFENSIVE VALIDATION • ISOLATED SANDBOX"
        title="ThreatScope Detection Lab"
        description="Evaluate deterministic rules and hybrid ML fusion against synthetic fixtures or read-only historical snapshots without modifying production telemetry."
        icon={<FlaskConical className="h-5 w-5 text-[#00D9FF]" />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="success" dot>
              ISOLATED • NO PROD WRITES
            </Badge>
            <Button
              type="button"
              variant="primary"
              loading={running}
              disabled={!canMutate || loading}
              onClick={handleEvaluate}
            >
              <Play className="h-3.5 w-3.5" />
              Run Isolated Evaluation
            </Button>
          </div>
        }
      />

      {!canMutate && (
        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-card)] px-4 py-2.5 text-xs text-[var(--text-secondary)] flex items-center gap-2">
          <Lock className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
          Signed in as <strong className="uppercase font-mono text-emerald-300">Viewer</strong> — you can inspect
          curated fixture packs, while executing lab evaluations requires Analyst or Admin privileges.
        </div>
      )}

      {error && <ErrorBanner message={error} />}

      {loading ? (
        <SkeletonBlock className="h-48" />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <SocCard className="lg:col-span-4 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                Evaluation Configuration
              </h2>
              <Badge variant="cyan">READ-ONLY RULES + ML</Badge>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-medium text-[var(--text-secondary)]">Synthetic Fixture Pack</div>
              <div className="space-y-2">
                {packs.map((pack) => (
                  <button
                    key={pack.id}
                    type="button"
                    onClick={() => {
                      setSelectedPack(pack.id);
                      setUseCustomJson(false);
                    }}
                    className={cn(
                      "w-full text-left rounded-xl border p-3 transition-colors cursor-pointer",
                      !useCustomJson && selectedPack === pack.id
                        ? "border-[#00D9FF]/60 bg-[#00D9FF]/10"
                        : "border-[var(--border-default)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)]"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">{pack.name}</span>
                      <span className="font-mono text-[10px] text-[#00D9FF]">{pack.record_count} cases</span>
                    </div>
                    <p className="text-[11px] text-[var(--text-secondary)] mt-1">{pack.description}</p>
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2 text-xs pt-2 border-t border-[var(--border-default)]">
              <label className="flex items-center justify-between cursor-pointer">
                <span className="text-[var(--text-secondary)]">Alert Risk Threshold</span>
                <span className="font-mono text-[#00D9FF] font-semibold">{riskThreshold}/100</span>
              </label>
              <input
                type="range"
                min={30}
                max={90}
                step={2}
                value={riskThreshold}
                onChange={(e) => setRiskThreshold(Number(e.target.value))}
                className="w-full accent-[#00D9FF] cursor-pointer"
              />
            </div>

            <label className="ts-inset rounded-xl p-3 flex items-center justify-between gap-2 text-xs cursor-pointer">
              <div>
                <div className="font-medium text-[var(--text-primary)]">Historical Read-Only Replay</div>
                <div className="text-[11px] text-[var(--text-secondary)]">
                  Append up to 6 recent stored events for drift comparison
                </div>
              </div>
              <input
                type="checkbox"
                checked={includeHistorical}
                onChange={(e) => setIncludeHistorical(e.target.checked)}
                className="accent-[#00D9FF] cursor-pointer"
              />
            </label>

            <label className="ts-inset rounded-xl p-3 flex items-center justify-between gap-2 text-xs cursor-pointer">
              <div>
                <div className="font-medium text-[var(--text-primary)]">Custom JSON Fixtures</div>
                <div className="text-[11px] text-[var(--text-secondary)]">
                  Test custom synthetic payloads without DB ingestion
                </div>
              </div>
              <input
                type="checkbox"
                checked={useCustomJson}
                onChange={(e) => setUseCustomJson(e.target.checked)}
                className="accent-[#8B5CF6] cursor-pointer"
              />
            </label>

            {useCustomJson && (
              <textarea
                value={customJson}
                onChange={(e) => setCustomJson(e.target.value)}
                rows={7}
                className="ts-input w-full rounded-xl p-3 text-[11px] font-mono"
                spellCheck={false}
              />
            )}
          </SocCard>

          <div className="lg:col-span-8 space-y-4">
            {!evalResult ? (
              <SocCard className="p-8">
                <EmptyState
                  title="Ready for Isolated Defensive Evaluation"
                  description="Select a synthetic fixture pack or enable custom JSON / read-only historical replay, then click Run Isolated Evaluation."
                />
              </SocCard>
            ) : (
              <>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <SocCard accent="cyan" className="p-3.5">
                    <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">Precision</div>
                    <div className="text-xl font-bold font-mono text-[var(--text-primary)] ts-tabular">
                      {(evalResult.metrics.precision * 100).toFixed(1)}%
                    </div>
                  </SocCard>
                  <SocCard accent="emerald" className="p-3.5">
                    <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">Recall</div>
                    <div className="text-xl font-bold font-mono text-[#10B981] ts-tabular">
                      {(evalResult.metrics.recall * 100).toFixed(1)}%
                    </div>
                  </SocCard>
                  <SocCard accent="ai" className="p-3.5">
                    <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">F1 Score</div>
                    <div className="text-xl font-bold font-mono text-[#C084FC] ts-tabular">
                      {(evalResult.metrics.f1_score * 100).toFixed(1)}%
                    </div>
                  </SocCard>
                  <SocCard accent="amber" className="p-3.5">
                    <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">False Positive Rate</div>
                    <div className="text-xl font-bold font-mono text-[#F59E0B] ts-tabular">
                      {(evalResult.metrics.false_positive_rate * 100).toFixed(1)}%
                    </div>
                  </SocCard>
                </div>

                <SocCard className="p-4 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 text-[#10B981]">
                    <ShieldCheck className="h-4 w-4" />
                    <span>
                      Evaluated <strong>{evalResult.total_evaluated}</strong> records in{" "}
                      <span className="font-mono">{evalResult.elapsed_ms}ms</span> • Production DB untouched
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--text-secondary)]">
                    TP:{evalResult.metrics.true_positives} • TN:{evalResult.metrics.true_negatives} • FP:
                    {evalResult.metrics.false_positives} • FN:{evalResult.metrics.false_negatives}
                  </div>
                </SocCard>

                <DataTableShell>
                  <DataTableHead>
                    <tr>
                      <th className="px-4 py-3">Fixture Case</th>
                      <th className="px-4 py-3">Origin</th>
                      <th className="px-4 py-3">Rule / Fused</th>
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-4 py-3">Outcome</th>
                      <th className="px-4 py-3">Trace</th>
                    </tr>
                  </DataTableHead>
                  <tbody>
                    {evalResult.results.map((row, idx) => (
                      <DataTableRow key={`${row.label}-${idx}`} interactive={false}>
                        <DataTableCell>
                          <div className="font-medium text-[var(--text-primary)]">{row.label}</div>
                          <div className="text-[10px] font-mono text-[var(--text-muted)]">
                            {row.source_ip} • {row.event_type}
                          </div>
                        </DataTableCell>
                        <DataTableCell>
                          <Badge variant={row.data_origin === "historical_readonly_replay" ? "blue" : "ai"}>
                            {row.data_origin === "historical_readonly_replay" ? "HIST REPLAY" : "SYNTHETIC"}
                          </Badge>
                        </DataTableCell>
                        <DataTableCell className="font-mono">
                          <span className="text-[var(--text-secondary)]">{row.rule_risk_score}</span>
                          <span className="text-[var(--text-muted)]"> &rarr; </span>
                          <span className="font-bold text-[#00D9FF]">{row.fused_risk_score}</span>
                        </DataTableCell>
                        <DataTableCell>
                          <span
                            className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                              row.severity
                            )}`}
                          >
                            {row.severity}
                          </span>
                        </DataTableCell>
                        <DataTableCell>
                          <Badge variant={outcomeBadge(row.outcome)}>
                            {row.outcome === "true_positive" || row.outcome === "true_negative" ? (
                              <CheckCircle2 className="h-3 w-3" />
                            ) : (
                              <AlertTriangle className="h-3 w-3" />
                            )}
                            {row.outcome.replace("_", " ")}
                          </Badge>
                        </DataTableCell>
                        <DataTableCell className="max-w-[260px] truncate text-[11px] text-[var(--text-secondary)]" title={row.explanation}>
                          {row.explanation}
                        </DataTableCell>
                      </DataTableRow>
                    ))}
                  </tbody>
                </DataTableShell>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
