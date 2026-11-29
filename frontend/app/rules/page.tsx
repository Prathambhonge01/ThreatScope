"use client";

import React, { useState, useCallback } from "react";
import { Sliders, ShieldCheck, Lock, Edit3 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { DetectionRule, Severity } from "@/lib/types";
import { severityBadgeClass } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { Button } from "@/components/ui/Button";
import { useToast } from "@/components/ToastProvider";

interface RuleMetric extends DetectionRule {
  observed_matches: number;
  effective_hits: number;
  precision_pct: number | null;
}

export default function DetectionRulesPage() {
  const { isAdmin } = useAuth();
  const { showToast } = useToast();
  const [rules, setRules] = useState<RuleMetric[]>([]);
  const [editing, setEditing] = useState<RuleMetric | null>(null);
  const [threshold, setThreshold] = useState(4);
  const [windowMin, setWindowMin] = useState(15);
  const [severity, setSeverity] = useState<Severity>("high");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadRules = useCallback(async () => {
    try {
      const res = await apiFetch<RuleMetric[]>("/api/rules/metrics");
      setRules(res);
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
  } = useAutoRefresh(loadRules, { defaultIntervalMs: 15000 });

  const openEditor = (rule: RuleMetric) => {
    setEditing(rule);
    setThreshold(rule.threshold);
    setWindowMin(rule.window_minutes);
    setSeverity(rule.severity);
  };

  const toggleEnabled = async (rule: RuleMetric) => {
    if (!isAdmin) return;
    try {
      await apiFetch(`/api/rules/${rule.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: !rule.is_enabled }),
      });
      showToast(`Rule ${!rule.is_enabled ? "enabled" : "disabled"}`, {
        message: `${rule.name} (version bumped)`,
        tone: "info",
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing || !isAdmin) return;
    setSaving(true);
    try {
      await apiFetch(`/api/rules/${editing.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          threshold,
          window_minutes: windowMin,
          severity,
        }),
      });
      showToast("Detection rule updated", {
        message: `${editing.name} updated and versioned`,
        tone: "success",
      });
      setEditing(null);
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="ADMINISTRATION • DETECTION ENGINEERING"
        title="Versioned Detection Rules & Precision"
        description="Tune correlation thresholds and sliding time windows, inspect measured rule precision, and audit rule version changes."
        icon={<Sliders className="h-5 w-5 text-[#00D9FF]" />}
        actions={
          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />
        }
      />

      {!isAdmin && (
        <div className="rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-4 py-2.5 text-xs text-amber-200 flex items-center gap-2">
          <Lock className="h-3.5 w-3.5 shrink-0" />
          Read-only view: Admin privileges are required to modify detection thresholds or toggle rules.
        </div>
      )}

      {error && <ErrorBanner message={error} />}

      <SocCard className="overflow-hidden animate-fade-up">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[var(--border-default)] bg-[var(--bg-secondary)] text-[10px] uppercase font-mono text-[var(--text-muted)]">
              <tr>
                <th className="px-4 py-3">Rule &amp; Version</th>
                <th className="px-4 py-3">Condition</th>
                <th className="px-4 py-3">Window / Threshold</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Matches / FP</th>
                <th className="px-4 py-3">Precision</th>
                <th className="px-4 py-3 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-default)]">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-[var(--bg-elevated)] transition-colors">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[var(--text-primary)]">{r.name}</span>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-inset)] text-[#00D9FF] border border-[var(--border-default)]">
                        v{r.version ?? 1}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-[var(--text-muted)]">{r.code}</div>
                  </td>
                  <td className="px-4 py-3 text-[var(--text-secondary)] max-w-xs">
                    {r.condition_summary}
                  </td>
                  <td className="px-4 py-3 font-mono text-[var(--text-primary)]">
                    {r.threshold} / {r.window_minutes}m
                  </td>
                  <td className="px-4 py-3">
                    <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(r.severity)}`}>
                      {r.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className="text-[#00D9FF]">{r.effective_hits}</span>
                    <span className="text-[var(--text-muted)]"> / </span>
                    <span className="text-red-400">{r.false_positive_count ?? 0} FP</span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    {r.precision_pct !== null ? (
                      <span className="text-emerald-400 font-semibold">{r.precision_pct}%</span>
                    ) : (
                      <span className="text-[var(--text-muted)]">Unmeasured</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => openEditor(r)}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-40 cursor-pointer"
                      >
                        <Edit3 className="h-3 w-3" /> Tune
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => toggleEnabled(r)}
                        className={`text-[11px] font-mono px-2.5 py-1 rounded-lg border disabled:opacity-40 cursor-pointer ${
                          r.is_enabled
                            ? "bg-[#10B981]/15 text-emerald-400 border-[#10B981]/35"
                            : "bg-[var(--bg-inset)] text-[var(--text-muted)] border-[var(--border-default)]"
                        }`}
                      >
                        {r.is_enabled ? "Enabled" : "Disabled"}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SocCard>

      <Modal
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        subtitle={editing ? `${editing.code} • current v${editing.version ?? 1}` : undefined}
        title={editing ? `Tune Rule: ${editing.name}` : ""}
      >
        <form onSubmit={handleSaveEdit} className="space-y-4 text-xs">
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="text-[var(--text-secondary)] block mb-1">Threshold</label>
              <input
                type="number"
                min={1}
                max={500}
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className="ts-input w-full rounded-xl px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label className="text-[var(--text-secondary)] block mb-1">Window (min)</label>
              <input
                type="number"
                min={1}
                max={1440}
                value={windowMin}
                onChange={(e) => setWindowMin(Number(e.target.value))}
                className="ts-input w-full rounded-xl px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label className="text-[var(--text-secondary)] block mb-1">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
                className="ts-input w-full rounded-xl px-3 py-2"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div className="ts-inset rounded-xl p-3 flex items-center gap-2 text-[11px] text-[var(--text-secondary)]">
            <ShieldCheck className="h-4 w-4 text-[#10B981] shrink-0" />
            Saving bumps the rule version and logs an immutable audit record.
          </div>

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setEditing(null)}>
              Cancel
            </Button>
            <Button type="submit" loading={saving}>
              Save &amp; Bump Version
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}

