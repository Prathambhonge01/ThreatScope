"use client";

import React, { useState, useCallback } from "react";
import Link from "next/link";
import { AnimatePresence, motion } from "framer-motion";
import {
  Radio,
  Pause,
  Play,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Search,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { PaginatedEventsResponse, SecurityEvent } from "@/lib/types";
import {
  cn,
  formatRelativeTime,
  originBadgeClass,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, ErrorBanner, EmptyState } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";

export default function LiveMonitoringPage() {
  const [paused, setPaused] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(20);
  const [severity, setSeverity] = useState("all");
  const [eventType, setEventType] = useState("all");
  const [dataOrigin, setDataOrigin] = useState("all");
  const [sourceIp, setSourceIp] = useState("");
  const [destinationIp, setDestinationIp] = useState("");
  const [hostname, setHostname] = useState("");
  const [username, setUsername] = useState("");
  const [result, setResult] = useState<PaginatedEventsResponse | null>(null);
  const [inspecting, setInspecting] = useState<SecurityEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadPage = useCallback(async () => {
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize),
      });
      if (severity !== "all") params.set("severity", severity);
      if (eventType !== "all") params.set("event_type", eventType);
      if (dataOrigin !== "all") params.set("data_origin", dataOrigin);
      if (sourceIp.trim()) params.set("source_ip", sourceIp.trim());
      if (destinationIp.trim()) params.set("destination_ip", destinationIp.trim());
      if (hostname.trim()) params.set("hostname", hostname.trim());
      if (username.trim()) params.set("username", username.trim());

      const res = await apiFetch<PaginatedEventsResponse>(
        `/api/events/paginated?${params.toString()}`
      );
      setResult(res);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [page, pageSize, severity, eventType, dataOrigin, sourceIp, destinationIp, hostname, username]);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadPage, {
    defaultIntervalMs: 5000,
    wsTypes: ["security_event"],
    enabled: !paused,
  });

  const events = result?.items || [];

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="OVERVIEW • LIVE SECURITY STREAM"
        title="Live Security Monitoring"
        description="Real-time telemetry monitor with origin labels (live, imported, historical), multi-entity filtering, and server-side pagination."
        icon={<Radio className={cn("h-5 w-5", paused ? "text-[var(--text-muted)]" : "text-[#10B981] animate-pulse")} />}
        actions={
          <>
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
              onClick={() => setPaused((p) => !p)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold cursor-pointer transition-colors",
                paused
                  ? "bg-[#F59E0B]/15 text-amber-300 border-[#F59E0B]/40"
                  : "bg-[#10B981]/15 text-emerald-300 border-[#10B981]/40"
              )}
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {paused ? "Resume Stream" : "Pause Stream"}
            </button>
          </>
        }
      />

      {error && <ErrorBanner message={error} />}

      {/* Multi-Entity Filter Bar */}
      <SocCard className="p-4 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5 text-xs">
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(1);
          }}
          className="ts-input rounded-xl px-3 py-2"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={eventType}
          onChange={(e) => {
            setEventType(e.target.value);
            setPage(1);
          }}
          className="ts-input rounded-xl px-3 py-2"
        >
          <option value="all">All Categories</option>
          <option value="failed_login">Failed Login</option>
          <option value="port_scan">Port Scan</option>
          <option value="api_abuse">API Abuse</option>
          <option value="malware_callback">Malware Callback</option>
          <option value="privilege_escalation">Privilege Escalation</option>
          <option value="anomalous_access">Anomalous Access</option>
          <option value="successful_login">Successful Login</option>
        </select>

        <select
          value={dataOrigin}
          onChange={(e) => {
            setDataOrigin(e.target.value);
            setPage(1);
          }}
          className="ts-input rounded-xl px-3 py-2"
        >
          <option value="all">All Origins</option>
          <option value="live">Live</option>
          <option value="imported">Imported</option>
          <option value="historical">Historical</option>
          <option value="synthetic">Synthetic</option>
        </select>

        <div className="relative">
          <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-2.5 top-2.5" />
          <input
            value={sourceIp}
            onChange={(e) => {
              setSourceIp(e.target.value);
              setPage(1);
            }}
            placeholder="Source IP..."
            className="ts-input w-full rounded-xl pl-8 pr-2.5 py-2 font-mono"
          />
        </div>

        <input
          value={destinationIp}
          onChange={(e) => {
            setDestinationIp(e.target.value);
            setPage(1);
          }}
          placeholder="Dest IP..."
          className="ts-input rounded-xl px-3 py-2 font-mono"
        />

        <input
          value={hostname}
          onChange={(e) => {
            setHostname(e.target.value);
            setPage(1);
          }}
          placeholder="Hostname..."
          className="ts-input rounded-xl px-3 py-2 font-mono"
        />

        <input
          value={username}
          onChange={(e) => {
            setUsername(e.target.value);
            setPage(1);
          }}
          placeholder="Username..."
          className="ts-input rounded-xl px-3 py-2 font-mono"
        />
      </SocCard>

      {/* Live Stream Table */}
      <SocCard className="overflow-hidden">
        {events.length === 0 ? (
          <EmptyState
            title="No matching telemetry events"
            description="Adjust your severity, origin, IP, or hostname filters to view matching events."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-default)] bg-[var(--bg-secondary)] text-[10px] uppercase font-mono text-[var(--text-muted)]">
                <tr>
                  <th className="px-4 py-3">Origin</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Source → Dest</th>
                  <th className="px-4 py-3">Host / System</th>
                  <th className="px-4 py-3">Event &amp; User</th>
                  <th className="px-4 py-3">Detection / Response</th>
                  <th className="px-4 py-3">Risk</th>
                  <th className="px-4 py-3 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                <AnimatePresence initial={false}>
                  {events.map((ev) => (
                    <motion.tr
                      key={ev.event_uid || ev.id}
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      transition={{ duration: 0.2 }}
                      onClick={() => setInspecting(ev)}
                      className="hover:bg-[var(--bg-elevated)] cursor-pointer transition-colors"
                    >
                      <td className="px-4 py-3">
                        <span className={`text-[9px] uppercase font-mono px-1.5 py-0.5 rounded border ${originBadgeClass(ev.data_origin || "imported")}`}>
                          {ev.data_origin || "imported"}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(ev.severity)}`}>
                          {ev.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono">
                        <div className="text-[#00D9FF]">{ev.source_ip}</div>
                        <div className="text-[10px] text-[var(--text-muted)]">
                          → {ev.destination_ip || "10.0.1.10"}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        <div className="text-[var(--text-primary)]">{ev.hostname || "—"}</div>
                        <div className="text-[10px] text-[var(--text-muted)]">{ev.source_system}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-medium text-[var(--text-primary)]">
                          {ev.event_type.replace(/_/g, " ")}
                        </div>
                        <div className="text-[10px] font-mono text-[var(--text-muted)]">
                          {ev.username} • {ev.endpoint}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1">
                          <span className={`text-[9px] uppercase font-mono px-1.5 py-0.5 rounded border ${statusBadgeClass(ev.detection_status || ev.status)}`}>
                            {ev.detection_status || ev.status}
                          </span>
                          <span className={`text-[9px] uppercase font-mono px-1.5 py-0.5 rounded border ${statusBadgeClass(ev.response_status || "none")}`}>
                            {ev.response_status || "none"}
                          </span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono font-bold text-[var(--text-primary)]">
                        {ev.risk_score}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[var(--text-muted)]">
                        {formatRelativeTime(ev.timestamp)}
                      </td>
                    </motion.tr>
                  ))}
                </AnimatePresence>
              </tbody>
            </table>
          </div>
        )}

        {/* Server-Side Pagination Footer */}
        {result && (
          <div className="px-4 py-3 border-t border-[var(--border-default)] bg-[var(--bg-secondary)] flex items-center justify-between text-xs text-[var(--text-secondary)]">
            <span className="font-mono">
              Showing page {result.page} of {result.total_pages} ({result.total} total events)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] px-2.5 py-1 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="h-3.5 w-3.5" /> Prev
              </button>
              <button
                type="button"
                disabled={page >= result.total_pages}
                onClick={() => setPage((p) => Math.min(result.total_pages, p + 1))}
                className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] px-2.5 py-1 disabled:opacity-40 cursor-pointer"
              >
                Next <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </SocCard>

      {/* Detailed Event & Raw Log Inspector Modal */}
      <Modal
        open={Boolean(inspecting)}
        onClose={() => setInspecting(null)}
        maxWidth="max-w-2xl"
        subtitle={
          inspecting
            ? `UID ${inspecting.event_uid || inspecting.id} • Parse: ${inspecting.parse_status || "parsed"}`
            : undefined
        }
        title={inspecting ? `${inspecting.event_type.replace(/_/g, " ").toUpperCase()} (${inspecting.source_ip})` : ""}
      >
        {inspecting && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              <div className="ts-inset rounded-xl p-2.5">
                <div className="text-[10px] text-[var(--text-muted)]">Origin</div>
                <div className="font-mono text-[var(--text-primary)] uppercase mt-0.5">{inspecting.data_origin || "imported"}</div>
              </div>
              <div className="ts-inset rounded-xl p-2.5">
                <div className="text-[10px] text-[var(--text-muted)]">Hostname</div>
                <div className="font-mono text-[var(--text-primary)] mt-0.5">{inspecting.hostname || "N/A"}</div>
              </div>
              <div className="ts-inset rounded-xl p-2.5">
                <div className="text-[10px] text-[var(--text-muted)]">Detection</div>
                <div className="font-mono text-[#00D9FF] mt-0.5">{inspecting.detection_status || inspecting.status}</div>
              </div>
              <div className="ts-inset rounded-xl p-2.5">
                <div className="text-[10px] text-[var(--text-muted)]">Response</div>
                <div className="font-mono text-amber-300 mt-0.5">{inspecting.response_status || "none"}</div>
              </div>
            </div>

            <div className="ts-inset rounded-xl p-3">
              <div className="text-[10px] font-mono uppercase text-[var(--text-muted)] mb-1">
                Raw Telemetry Payload
              </div>
              <pre className="text-[11px] font-mono text-[var(--text-secondary)] overflow-x-auto max-h-48">
                {JSON.stringify(inspecting.raw_payload || {}, null, 2)}
              </pre>
            </div>

            <div className="flex justify-end gap-2">
              <Link
                href={`/intel?ip=${encodeURIComponent(inspecting.source_ip)}`}
                className="ts-btn-primary inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold"
              >
                Investigate IP <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

