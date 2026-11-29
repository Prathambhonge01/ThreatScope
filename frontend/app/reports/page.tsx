"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import { FileBarChart2, FileText, FileJson, Table2, Printer } from "lucide-react";
import { apiFetch, downloadWithAuth } from "@/lib/api";
import { Incident } from "@/lib/types";
import { severityBadgeClass, statusBadgeClass } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AnimatedNumber, AutoSyncBar } from "@/components/Motion";

interface ReportSummary {
  generated_at: string;
  platform: string;
  metrics: {
    total_events: number;
    critical_events: number;
    high_events: number;
    medium_events: number;
    low_events: number;
    blocked_threats: number;
    total_alerts: number;
    open_alerts: number;
    total_incidents: number;
    mitigated_incidents: number;
    tracked_malicious_ips: number;
  };
  rules_summary: Array<{
    code: string;
    name: string;
    severity: string;
    is_enabled: boolean;
    hits: number;
  }>;
  top_threats: Array<{
    ip: string;
    country: string;
    score: number;
    category: string;
    reports: number;
  }>;
  incidents: Incident[];
}

export default function ReportsPage() {
  const [summary, setSummary] = useState<ReportSummary | null>(null);

  const loadReports = useCallback(async () => {
    try {
      const res = await apiFetch<ReportSummary>("/api/reports/summary");
      setSummary(res);
    } catch {
      // ignore transient errors
    }
  }, []);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadReports, { defaultIntervalMs: 30000 });

  const m = summary?.metrics;

  return (
    <div className="space-y-6">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 animate-fade-up">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <FileBarChart2 className="h-5 w-5 text-blue-400" />
            Security Posture &amp; Compliance Reports
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Evidence-based detection rule metrics, top threat indicators, and printable PDF / CSV / JSON exports.
          </p>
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
            onClick={() => window.print()}
            className="soc-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / Save PDF
          </button>
          <button
            type="button"
            onClick={() => void downloadWithAuth("/api/reports/export?format=markdown", "threatscope-executive-report.md")}
            className="inline-flex items-center gap-2 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:border-[#334155] px-4 py-2 text-xs font-semibold text-slate-200 cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5 text-sky-400" />
            Markdown Brief
          </button>
          <button
            type="button"
            onClick={() => void downloadWithAuth("/api/reports/export?format=csv", "threatscope-events-export.csv")}
            className="inline-flex items-center gap-2 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:border-[#334155] px-4 py-2 text-xs font-semibold text-slate-200 cursor-pointer"
          >
            <Table2 className="h-3.5 w-3.5 text-emerald-400" />
            Events CSV
          </button>
          <button
            type="button"
            onClick={() => void downloadWithAuth("/api/reports/export?format=json", "threatscope-security-report.json")}
            className="inline-flex items-center gap-2 rounded-xl border border-[#1e293b] bg-[#0b101b] hover:border-[#334155] px-4 py-2 text-xs font-semibold text-slate-200 cursor-pointer"
          >
            <FileJson className="h-3.5 w-3.5 text-amber-400" />
            JSON Bundle
          </button>
        </div>
      </div>

      {m && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 animate-fade-up delay-1">
          <div className="soc-card soc-card-interactive border-t-2 border-t-blue-500 p-4">
            <div className="text-[11px] text-slate-400">Total Events Analyzed</div>
            <div className="text-2xl font-bold font-mono text-white mt-1.5">
              <AnimatedNumber value={m.total_events} />
            </div>
          </div>
          <div className="soc-card soc-card-interactive border-t-2 border-t-red-500 p-4">
            <div className="text-[11px] text-slate-400">Critical + High Findings</div>
            <div className="text-2xl font-bold font-mono text-red-400 mt-1.5">
              <AnimatedNumber value={m.critical_events + m.high_events} />
            </div>
          </div>
          <div className="soc-card soc-card-interactive border-t-2 border-t-emerald-500 p-4">
            <div className="text-[11px] text-slate-400">Perimeter Auto-Blocks</div>
            <div className="text-2xl font-bold font-mono text-emerald-400 mt-1.5">
              <AnimatedNumber value={m.blocked_threats} />
            </div>
          </div>
          <div className="soc-card soc-card-interactive border-t-2 border-t-amber-500 p-4">
            <div className="text-[11px] text-slate-400">Incidents Mitigated</div>
            <div className="text-2xl font-bold font-mono text-white mt-1.5">
              {m.mitigated_incidents} / {m.total_incidents}
            </div>
          </div>
        </div>
      )}

      <div className="soc-card p-5 animate-fade-up delay-2">
        <h3 className="text-sm font-semibold text-white mb-3">
          Detection Rule Effectiveness Summary
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1e293b] text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2 px-3">Rule</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3 text-right">Matched Events</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {(summary?.rules_summary || []).map((r) => (
                <tr key={r.code} className="hover:bg-[#172033] transition-colors">
                  <td className="py-2.5 px-3 text-slate-200 font-medium">{r.name}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        r.severity
                      )}`}
                    >
                      {r.severity}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">
                    {r.is_enabled ? "Enabled" : "Disabled"}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono font-semibold text-sky-400">
                    {r.hits}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-fade-up delay-3">
        <div className="soc-card p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            Top Malicious Indicators
          </h3>
          <div className="space-y-2">
            {(summary?.top_threats || []).map((t) => (
              <div
                key={t.ip}
                className="soc-inset rounded-xl px-3 py-2.5 flex items-center justify-between text-xs"
              >
                <div>
                  <div className="font-mono text-sky-400 font-semibold">{t.ip}</div>
                  <div className="text-[11px] text-slate-400">
                    {t.category} • {t.country}
                  </div>
                </div>
                <div className="text-right font-mono">
                  <div className="text-red-400 font-bold">{t.score}/100</div>
                  <div className="text-[10px] text-slate-500">{t.reports} reports</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-card p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            Incident Response Digest
          </h3>
          <div className="space-y-2.5">
            {(summary?.incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block soc-inset rounded-xl p-3 text-xs space-y-1 hover:border-blue-500/40 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-sky-400">{inc.incident_code}</span>
                  <div className="flex gap-1.5">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        inc.severity
                      )}`}
                    >
                      {inc.severity}
                    </span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        inc.status
                      )}`}
                    >
                      {inc.status}
                    </span>
                  </div>
                </div>
                <div className="font-semibold text-slate-100">{inc.title}</div>
                <div className="text-[11px] text-slate-400">
                  Responder: {inc.assignee_name}
                </div>
              </Link>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
