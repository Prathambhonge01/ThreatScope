"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Activity,
  Search,
  PlusCircle,
  Upload,
  ShieldAlert,
  X,
  ExternalLink,
  Download,
} from "lucide-react";
import { apiFetch, getExportUrl } from "@/lib/api";
import { SecurityEvent } from "@/lib/types";
import {
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { AnalystAgentPanel } from "@/components/AnalystAgentPanel";

const SAMPLE_LINUX_LOG = `Nov 27 10:12:01 auth-01 sshd[4412]: Failed password for admin from 203.0.113.25 port 55122 ssh2
Nov 27 10:12:04 auth-01 sshd[4413]: Failed password for admin from 203.0.113.25 port 55123 ssh2
Nov 27 10:12:08 auth-01 sshd[4414]: Failed password for root from 203.0.113.25 port 55124 ssh2
Nov 27 10:12:12 auth-01 sshd[4415]: Failed password for admin from 203.0.113.25 port 55125 ssh2`;

const SAMPLE_WINDOWS_JSON = JSON.stringify(
  [
    { EventID: 4625, IpAddress: "185.220.101.42", TargetUserName: "administrator", WorkstationName: "DC-01", Channel: "windows-security" },
    { EventID: 4625, IpAddress: "185.220.101.42", TargetUserName: "administrator", WorkstationName: "DC-01", Channel: "windows-security" },
    { EventID: 4672, IpAddress: "218.92.0.157", TargetUserName: "svc_backup", WorkstationName: "APP-02", Channel: "windows-security" },
  ],
  null,
  2
);

const SAMPLE_CSV = `source_ip,event_type,username,endpoint,source_system
194.26.135.74,api_abuse,anonymous,/api/v1/export?q=UNION+SELECT,nginx-waf
45.155.205.91,port_scan,scanner,/:22_443_5432,perimeter-fw`;

export default function EventsPage() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [severity, setSeverity] = useState("all");
  const [eventType, setEventType] = useState("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [showIngest, setShowIngest] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);

  // Single event ingest state
  const [formIp, setFormIp] = useState("185.220.101.42");
  const [formType, setFormType] = useState("failed_login");
  const [formUser, setFormUser] = useState("admin");
  const [formEndpoint, setFormEndpoint] = useState("/api/auth/login");
  const [formDesc, setFormDesc] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Bulk log import state
  const [importFmt, setImportFmt] = useState<"auto" | "csv" | "json" | "syslog">("auto");
  const [importSystem, setImportSystem] = useState("lab-logs");
  const [importContent, setImportContent] = useState(SAMPLE_LINUX_LOG);

  const loadEvents = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (severity !== "all") params.set("severity", severity);
      if (eventType !== "all") params.set("event_type", eventType);
      if (search.trim()) params.set("search", search.trim());
      params.set("limit", "150");
      const data = await apiFetch<SecurityEvent[]>(`/api/events?${params.toString()}`);
      setEvents(data);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [severity, eventType, search]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  useEffect(() => {
    const onWs = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (detail?.type === "security_event") {
        loadEvents();
      }
    };
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [loadEvents]);

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await apiFetch("/api/events/ingest", {
        method: "POST",
        body: JSON.stringify({
          source_ip: formIp,
          event_type: formType,
          username: formUser,
          endpoint: formEndpoint,
          description: formDesc,
        }),
      });
      setShowIngest(false);
      setFormDesc("");
      await loadEvents();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiFetch<{
        processed: number;
        alerts_generated: number;
        incidents_created: number;
        detection_latency_ms: number;
      }>("/api/events/import", {
        method: "POST",
        body: JSON.stringify({
          format: importFmt,
          source_system: importSystem,
          content: importContent,
        }),
      });
      setShowImport(false);
      setImportNotice(
        `Normalized & analyzed ${res.processed} log(s) in ${res.detection_latency_ms}ms — ${res.alerts_generated} alert(s), ${res.incidents_created} incident(s) generated.`
      );
      await loadEvents();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setImportContent(String(reader.result || ""));
      if (file.name.endsWith(".csv")) setImportFmt("csv");
      else if (file.name.endsWith(".json")) setImportFmt("json");
      else setImportFmt("auto");
    };
    reader.readAsText(file);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Activity className="h-5 w-5 text-cyan-400" />
            Security Events & Log Ingestion
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Import CSV, JSON, Linux auth, or Windows Security logs; normalize and evaluate against detection rules.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <a
            href={getExportUrl("csv")}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/70 px-3.5 py-2 text-xs text-slate-300 hover:text-white"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </a>
          <button
            onClick={() => setShowImport(true)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 px-3.5 py-2 text-xs font-semibold text-cyan-300 cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" />
            Import Logs (CSV/JSON)
          </button>
          <button
            onClick={() => setShowIngest(true)}
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <PlusCircle className="h-3.5 w-3.5" />
            Ingest Event
          </button>
        </div>
      </div>

      {importNotice && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300 flex items-center justify-between">
          <span>{importNotice}</span>
          <button onClick={() => setImportNotice(null)} className="cursor-pointer">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Filter Bar */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, username, endpoint, source system, or rule..."
            className="w-full rounded-xl border border-slate-800 bg-slate-950 pl-9 pr-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={eventType}
          onChange={(e) => setEventType(e.target.value)}
          className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">All Event Types</option>
          <option value="failed_login">Failed Login</option>
          <option value="port_scan">Port Scan</option>
          <option value="api_abuse">API Abuse</option>
          <option value="malware_callback">Malware Callback</option>
          <option value="privilege_escalation">Privilege Escalation</option>
          <option value="anomalous_access">Anomalous Access</option>
          <option value="successful_login">Successful Login</option>
        </select>
      </div>

      {/* Events Table */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Source IP & Geo</th>
                <th className="px-4 py-3">Source System</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Target / User</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => setSelected(ev)}
                  className="hover:bg-slate-900/50 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        ev.severity
                      )}`}
                    >
                      {ev.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-cyan-300">{ev.source_ip}</div>
                    <div className="text-[10px] text-slate-500">
                      {ev.city}, {ev.country_code}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                    {ev.source_system || "edge-waf"}
                  </td>
                  <td className="px-4 py-3 font-medium text-slate-200">
                    {ev.event_type.replace(/_/g, " ")}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-slate-200 max-w-[180px] truncate">
                      {ev.endpoint}
                    </div>
                    <div className="text-[10px] text-slate-500">user: {ev.username}</div>
                  </td>
                  <td className="px-4 py-3 font-mono font-bold text-slate-100">
                    {ev.risk_score}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        ev.status
                      )}`}
                    >
                      {ev.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-slate-500">
                    {formatRelativeTime(ev.timestamp)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Event Detail + AI Analyst Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl my-8">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-cyan-400 uppercase">
                  Normalized Event #{selected.id} • {selected.source_system} • Risk{" "}
                  {selected.risk_score}/100
                </div>
                <h3 className="text-lg font-bold text-white mt-0.5">
                  {selected.event_type.replace(/_/g, " ").toUpperCase()}
                </h3>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                <div className="text-slate-400">Source IP</div>
                <div className="font-mono text-cyan-300 mt-0.5">{selected.source_ip}</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                <div className="text-slate-400">Destination IP</div>
                <div className="font-mono text-slate-200 mt-0.5">
                  {selected.destination_ip || "10.0.1.10"}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                <div className="text-slate-400">Origin Location</div>
                <div className="text-slate-100 mt-0.5">
                  {selected.city}, {selected.country_code}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 text-xs space-y-1">
              <div className="text-slate-400 font-medium">Detection Rule & Summary</div>
              <div className="text-amber-300 font-mono">{selected.rule_triggered}</div>
              <p className="text-slate-300 pt-1">{selected.description}</p>
            </div>

            <AnalystAgentPanel targetType="event" targetId={selected.id} />

            <div className="flex justify-end gap-2">
              <Link
                href={`/intel?ip=${encodeURIComponent(selected.source_ip)}`}
                className="inline-flex items-center gap-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 px-4 py-2 text-xs font-semibold text-white"
              >
                Investigate IP <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </div>
      )}

      {/* Bulk Log Import & Normalization Modal */}
      {showImport && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleImport}
            className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-bold text-white">
                <Upload className="h-4 w-4 text-cyan-400" />
                Import &amp; Normalize Security Logs
              </div>
              <button
                type="button"
                onClick={() => setShowImport(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="text-slate-400">Load sample:</span>
              <button
                type="button"
                onClick={() => {
                  setImportFmt("syslog");
                  setImportSystem("linux-auth");
                  setImportContent(SAMPLE_LINUX_LOG);
                }}
                className="px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-900 text-cyan-300 cursor-pointer"
              >
                Linux sshd Brute-Force
              </button>
              <button
                type="button"
                onClick={() => {
                  setImportFmt("json");
                  setImportSystem("windows-security");
                  setImportContent(SAMPLE_WINDOWS_JSON);
                }}
                className="px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-900 text-cyan-300 cursor-pointer"
              >
                Windows EventID 4625/4672
              </button>
              <button
                type="button"
                onClick={() => {
                  setImportFmt("csv");
                  setImportSystem("nginx-waf");
                  setImportContent(SAMPLE_CSV);
                }}
                className="px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-900 text-cyan-300 cursor-pointer"
              >
                CSV Web / FW Logs
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="text-slate-300 block mb-1">Format</label>
                <select
                  value={importFmt}
                  onChange={(e) =>
                    setImportFmt(e.target.value as "auto" | "csv" | "json" | "syslog")
                  }
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  <option value="auto">Auto-detect</option>
                  <option value="csv">CSV</option>
                  <option value="json">JSON / NDJSON</option>
                  <option value="syslog">Linux Syslog / Nginx</option>
                </select>
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Source System</label>
                <input
                  value={importSystem}
                  onChange={(e) => setImportSystem(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Upload File (Optional)</label>
                <input
                  type="file"
                  accept=".csv,.json,.log,.txt"
                  onChange={handleFileUpload}
                  className="w-full text-[11px] text-slate-400 file:mr-2 file:rounded-lg file:border-0 file:bg-slate-800 file:px-2.5 file:py-1.5 file:text-xs file:text-slate-200"
                />
              </div>
            </div>

            <div>
              <label className="text-xs text-slate-300 block mb-1">Log Payload</label>
              <textarea
                required
                rows={7}
                value={importContent}
                onChange={(e) => setImportContent(e.target.value)}
                className="w-full rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowImport(false)}
                className="rounded-xl border border-slate-800 px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
              >
                {submitting ? "Normalizing & Detecting..." : "Import & Run Detection Rules"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Single Event Ingest Modal */}
      {showIngest && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleIngest}
            className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-bold text-white">
                <ShieldAlert className="h-4 w-4 text-cyan-400" />
                Ingest Security Event
              </div>
              <button
                type="button"
                onClick={() => setShowIngest(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="text-slate-300 block mb-1">Source IP</label>
                <input
                  required
                  value={formIp}
                  onChange={(e) => setFormIp(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Event Type</label>
                <select
                  value={formType}
                  onChange={(e) => setFormType(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  <option value="failed_login">Failed Login</option>
                  <option value="port_scan">Port Scan</option>
                  <option value="api_abuse">API Abuse</option>
                  <option value="malware_callback">Malware Callback</option>
                  <option value="privilege_escalation">Privilege Escalation</option>
                  <option value="anomalous_access">Anomalous Access</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-300 block mb-1">Username</label>
                  <input
                    value={formUser}
                    onChange={(e) => setFormUser(e.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="text-slate-300 block mb-1">Endpoint</label>
                  <input
                    value={formEndpoint}
                    onChange={(e) => setFormEndpoint(e.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Description (Optional)</label>
                <textarea
                  rows={2}
                  value={formDesc}
                  onChange={(e) => setFormDesc(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100 resize-none"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowIngest(false)}
                className="rounded-xl border border-slate-800 px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
              >
                {submitting ? "Scoring..." : "Run Detection & Ingest"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
