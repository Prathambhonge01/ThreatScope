"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { FileBarChart2, FileText, FileJson, Table2, Printer } from "lucide-react";
import { apiFetch, getExportUrl } from "@/lib/api";
import { Incident } from "@/lib/types";
import { severityBadgeClass, statusBadgeClass } from "@/lib/utils";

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

  useEffect(() => {
    apiFetch<ReportSummary>("/api/reports/summary")
      .then(setSummary)
      .catch(() => {});
  }, []);

  const m = summary?.metrics;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <FileBarChart2 className="h-5 w-5 text-cyan-400" />
            Security Posture &amp; Compliance Reports
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Evidence-based detection rule metrics, top threat indicators, and printable PDF / CSV / JSON exports.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / Save PDF
          </button>
          <a
            href={getExportUrl("markdown")}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 hover:bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-200"
          >
            <FileText className="h-3.5 w-3.5 text-cyan-400" />
            Markdown Brief
          </a>
          <a
            href={getExportUrl("csv")}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 hover:bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-200"
          >
            <Table2 className="h-3.5 w-3.5 text-emerald-400" />
            Events CSV
          </a>
          <a
            href={getExportUrl("json")}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 hover:bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-200"
          >
            <FileJson className="h-3.5 w-3.5 text-amber-400" />
            JSON Bundle
          </a>
        </div>
      </div>

      {m && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          {[
            { label: "Total Events Analyzed", value: m.total_events },
            { label: "Critical + High Findings", value: m.critical_events + m.high_events },
            { label: "Perimeter Auto-Blocks", value: m.blocked_threats },
            { label: "Incidents Mitigated", value: `${m.mitigated_incidents} / ${m.total_incidents}` },
          ].map((card) => (
            <div
              key={card.label}
              className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4"
            >
              <div className="text-[11px] text-slate-400">{card.label}</div>
              <div className="text-2xl font-bold font-mono text-white mt-1.5">
                {card.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Detection Rule Summary */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
        <h3 className="text-sm font-semibold text-white mb-3">
          Detection Rule Effectiveness Summary
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2 px-3">Rule</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3 text-right">Matched Events</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(summary?.rules_summary || []).map((r) => (
                <tr key={r.code}>
                  <td className="py-2 px-3 text-slate-200 font-medium">{r.name}</td>
                  <td className="py-2 px-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        r.severity
                      )}`}
                    >
                      {r.severity}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono text-slate-400">
                    {r.is_enabled ? "Enabled" : "Disabled"}
                  </td>
                  <td className="py-2 px-3 text-right font-mono font-semibold text-cyan-300">
                    {r.hits}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            Top Malicious Indicators
          </h3>
          <div className="space-y-2">
            {(summary?.top_threats || []).map((t) => (
              <div
                key={t.ip}
                className="rounded-xl border border-slate-800/70 bg-slate-900/40 px-3 py-2.5 flex items-center justify-between text-xs"
              >
                <div>
                  <div className="font-mono text-cyan-300 font-semibold">{t.ip}</div>
                  <div className="text-[11px] text-slate-400">
                    {t.category} • {t.country}
                  </div>
                </div>
                <div className="text-right font-mono">
                  <div className="text-rose-400 font-bold">{t.score}/100</div>
                  <div className="text-[10px] text-slate-500">{t.reports} reports</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            Incident Response Digest
          </h3>
          <div className="space-y-2.5">
            {(summary?.incidents || []).map((inc) => (
              <Link
                key={inc.id}
                href={`/incidents/${inc.id}`}
                className="block rounded-xl border border-slate-800/70 bg-slate-900/40 p-3 text-xs space-y-1 hover:border-cyan-500/40 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-cyan-400">{inc.incident_code}</span>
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
