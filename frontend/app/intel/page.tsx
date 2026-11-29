"use client";

import React, { Suspense, useEffect, useState, useCallback } from "react";
import { useSearchParams } from "next/navigation";
import {
  Globe2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Server,
  MapPin,
  Flag,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { AlertItem, IPIntelligence, SecurityEvent } from "@/lib/types";
import { formatRelativeTime, severityBadgeClass } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { GeoThreatMap, GeoThreat } from "@/components/GeoThreatMap";

interface IPInspectionResponse {
  intel: IPIntelligence;
  related_events: SecurityEvent[];
  related_alerts: AlertItem[];
}

function IntelContent() {
  const searchParams = useSearchParams();
  const initialIp = searchParams.get("ip") || "183.62.140.253";

  const [queryIp, setQueryIp] = useState(initialIp);
  const [inspection, setInspection] = useState<IPInspectionResponse | null>(null);
  const [allIps, setAllIps] = useState<IPIntelligence[]>([]);
  const [geoThreats, setGeoThreats] = useState<GeoThreat[]>([]);
  const [selectedRegion, setSelectedRegion] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadRegistry = useCallback(async () => {
    try {
      const [list, geo] = await Promise.all([
        apiFetch<IPIntelligence[]>("/api/intel/ips"),
        apiFetch<GeoThreat[]>("/api/intel/geo"),
      ]);
      setAllIps(list);
      setGeoThreats(geo);
    } catch {
      // ignore transient error
    }
  }, []);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadRegistry, {
    defaultIntervalMs: 15000,
    wsTypes: ["security_event"],
  });

  const inspect = useCallback(
    async (ip: string) => {
      if (!ip.trim()) return;
      setLoading(true);
      setError(null);
      try {
        const res = await apiFetch<IPInspectionResponse>(
          `/api/intel/ip/${encodeURIComponent(ip.trim())}`
        );
        setInspection(res);
        setQueryIp(ip.trim());
        await triggerSync();
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [triggerSync]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (!initialIp.trim()) return;
      try {
        const res = await apiFetch<IPInspectionResponse>(
          `/api/intel/ip/${encodeURIComponent(initialIp.trim())}`
        );
        if (!cancelled) {
          setInspection(res);
          setQueryIp(initialIp.trim());
          setError(null);
          void triggerSync();
        }
      } catch (err) {
        if (!cancelled) {
          setError((err as Error).message);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [initialIp, triggerSync]);

  const intel = inspection?.intel;

  return (
    <div className="space-y-5">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 animate-fade-up">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Globe2 className="h-5 w-5 text-blue-400" />
            IP Investigation &amp; Threat Intelligence
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Reputation scoring, geolocation, AbuseIPDB / OTX enrichment, and historical activity correlation.
          </p>
        </div>

        <AutoSyncBar
          intervalMs={intervalMs}
          setIntervalMs={setIntervalMs}
          isSyncing={isSyncing}
          lastSyncedAt={lastSyncedAt}
          countdownSec={countdownSec}
          onSyncNow={triggerSync}
        />
      </div>

      <GeoThreatMap
        threats={geoThreats}
        selectedCountryCode={selectedRegion}
        onSelectCountry={(t) => setSelectedRegion(t ? t.country_code : null)}
      />

      {/* Search & Presets */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          inspect(queryIp);
        }}
        className="soc-card p-4 space-y-3 animate-fade-up delay-1"
      >
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-slate-500 absolute left-3.5 top-3" />
            <input
              type="text"
              value={queryIp}
              onChange={(e) => setQueryIp(e.target.value)}
              placeholder="Enter IPv4 address (e.g. 185.220.101.42 or 8.8.8.8)..."
              className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] pl-10 pr-4 py-2.5 text-sm font-mono text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="soc-btn-primary rounded-xl px-5 py-2.5 text-xs font-semibold cursor-pointer disabled:opacity-50"
          >
            {loading ? "Enriching..." : "Investigate IP"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span className="text-slate-500">Real IOCs:</span>
          {["183.62.140.253", "187.141.143.180", "103.99.0.122", "50.16.16.211", "8.8.8.8"].map(
            (ip) => (
              <button
                key={ip}
                type="button"
                onClick={() => inspect(ip)}
                className="font-mono px-2.5 py-1 rounded-lg border border-[#1e293b] bg-[#0b101b] hover:border-blue-500/40 text-sky-400 cursor-pointer transition-colors"
              >
                {ip}
              </button>
            )
          )}
        </div>
      </form>

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      {intel && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 animate-fade-up delay-2">
          <div className="soc-card p-5 space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <div className="text-[11px] font-mono text-slate-400 uppercase">
                  Target Indicator
                </div>
                <div className="text-2xl font-bold font-mono text-white mt-0.5">
                  {intel.ip_address}
                </div>
              </div>
              {intel.is_malicious ? (
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1 rounded-full bg-[#2a1219] text-red-400 border border-red-500/40">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Malicious
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1 rounded-full bg-[#0e2620] text-emerald-400 border border-emerald-500/40">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Clean / Low Risk
                </span>
              )}
            </div>

            <div className="soc-inset rounded-xl p-3.5">
              <div className="flex items-center justify-between text-xs mb-2">
                <span className="text-slate-400">Threat Reputation Score</span>
                <span
                  className={`font-mono font-bold text-base ${
                    intel.reputation_score >= 75
                      ? "text-red-400"
                      : intel.reputation_score >= 45
                      ? "text-amber-400"
                      : "text-emerald-400"
                  }`}
                >
                  {intel.reputation_score}/100
                </span>
              </div>
              <div className="h-2.5 w-full rounded-full bg-[#1e293b] overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-700 ease-out ${
                    intel.reputation_score >= 75
                      ? "bg-red-500"
                      : intel.reputation_score >= 45
                      ? "bg-amber-500"
                      : "bg-emerald-500"
                  }`}
                  style={{ width: `${intel.reputation_score}%` }}
                />
              </div>
              <div className="text-[11px] text-slate-400 mt-2">
                Classification:{" "}
                <span className="text-slate-200 font-medium">{intel.threat_category}</span>
              </div>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between py-1.5 border-b border-[#1e293b]">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <MapPin className="h-3.5 w-3.5 text-blue-400" /> Location
                </span>
                <span className="text-slate-200">
                  {intel.city}, {intel.country} ({intel.country_code})
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-[#1e293b]">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Server className="h-3.5 w-3.5 text-blue-400" /> ISP / ASN
                </span>
                <span className="text-slate-200 font-mono text-[11px]">
                  {intel.isp} ({intel.asn})
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-[#1e293b]">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Flag className="h-3.5 w-3.5 text-amber-400" /> Abuse Reports
                </span>
                <span className="font-mono text-amber-300">{intel.abuse_reports}</span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-slate-400">Intel Source</span>
                <span className="font-mono text-[11px] text-sky-400">{intel.source}</span>
              </div>
            </div>

            {intel.tags && intel.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {intel.tags.map((tag) => (
                  <span
                    key={tag}
                    className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#0b101b] text-slate-300 border border-[#1e293b]"
                  >
                    #{tag}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-2 soc-card p-5 flex flex-col">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">
                Related Telemetry Events ({inspection?.related_events.length || 0})
              </h3>
              <span className="text-[11px] font-mono text-slate-400">
                {inspection?.related_alerts.length || 0} correlated alerts
              </span>
            </div>

            {inspection?.related_events.length === 0 ? (
              <div className="flex-1 flex items-center justify-center text-xs text-slate-500 py-12">
                No historical security events logged from {intel.ip_address} yet.
              </div>
            ) : (
              <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                {inspection?.related_events.map((ev) => (
                  <div
                    key={ev.id}
                    className="soc-inset rounded-xl p-3 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                            ev.severity
                          )}`}
                        >
                          {ev.severity}
                        </span>
                        <span className="text-xs font-semibold text-slate-100">
                          {ev.event_type.replace(/_/g, " ")}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">
                          {ev.endpoint}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-1 truncate">
                        {ev.rule_triggered}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="text-xs font-mono font-bold text-slate-200">
                        Risk {ev.risk_score}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500">
                        {formatRelativeTime(ev.timestamp)}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="soc-card p-5 animate-fade-up delay-3">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-white">
            Tracked IP Intelligence Registry (
            {selectedRegion
              ? allIps.filter((i) => i.country_code === selectedRegion).length
              : allIps.length}
            )
          </h3>
          {selectedRegion && (
            <button
              type="button"
              onClick={() => setSelectedRegion(null)}
              className="text-xs font-mono text-[#00D9FF] hover:underline cursor-pointer"
            >
              Clear region filter ({selectedRegion})
            </button>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1e293b] text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Reputation</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Location</th>
                <th className="py-2.5 px-3">ISP / ASN</th>
                <th className="py-2.5 px-3 text-right">Reports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {(selectedRegion
                ? allIps.filter((item) => item.country_code === selectedRegion)
                : allIps
              ).map((item) => (
                <tr
                  key={item.id}
                  onClick={() => inspect(item.ip_address)}
                  className="hover:bg-[#172033] cursor-pointer transition-colors"
                >
                  <td className="py-2.5 px-3 font-mono text-sky-400">{item.ip_address}</td>
                  <td className="py-2.5 px-3 font-mono font-semibold">
                    <span
                      className={
                        item.reputation_score >= 75
                          ? "text-red-400"
                          : item.reputation_score >= 45
                          ? "text-amber-400"
                          : "text-emerald-400"
                      }
                    >
                      {item.reputation_score}/100
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{item.threat_category}</td>
                  <td className="py-2.5 px-3 text-slate-400">
                    {item.city}, {item.country_code}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">
                    {item.isp} ({item.asn})
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono text-slate-300">
                    {item.abuse_reports}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default function IntelPage() {
  return (
    <Suspense fallback={<div className="text-xs text-slate-400">Loading Threat Intel...</div>}>
      <IntelContent />
    </Suspense>
  );
}
