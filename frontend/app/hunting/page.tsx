"use client";

import React, { useCallback, useMemo, useState } from "react";
import Link from "next/link";
import { Network, Search, ArrowUpRight, Globe, ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar } from "@/components/Motion";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard, EmptyState, ErrorBanner, SkeletonBlock } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";

interface GraphNode {
  id: string;
  type: "ip" | "user" | "endpoint" | "host";
  label: string;
  count: number;
  max_risk: number;
  is_malicious?: boolean;
  country?: string;
}

interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  count: number;
  max_risk: number;
}

interface HuntingGraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  summary: {
    events_analyzed: number;
    unique_ips: number;
    unique_users: number;
    unique_endpoints: number;
    unique_hosts: number;
  };
}

const COLUMN_X: Record<GraphNode["type"], number> = {
  ip: 120,
  user: 330,
  endpoint: 540,
  host: 740,
};

const NODE_COLORS: Record<GraphNode["type"], string> = {
  ip: "#EF4444",
  user: "#8B5CF6",
  endpoint: "#00D9FF",
  host: "#10B981",
};

export default function ThreatHuntingPage() {
  const [ipFilter, setIpFilter] = useState("");
  const [appliedIp, setAppliedIp] = useState("");
  const [graph, setGraph] = useState<HuntingGraphResponse | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [nodeTypeFilter, setNodeTypeFilter] = useState<"all" | GraphNode["type"]>("all");
  const [minRisk, setMinRisk] = useState<number>(0);
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [dragging, setDragging] = useState<{ x: number; y: number } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchGraph = useCallback(async () => {
    try {
      const qs = appliedIp ? `?source_ip=${encodeURIComponent(appliedIp)}` : "";
      const res = await apiFetch<HuntingGraphResponse>(`/api/hunting/graph${qs}`);
      setGraph(res);
      setSelectedNode((prev) =>
        prev ? res.nodes.find((n) => n.id === prev.id) || res.nodes[0] || null : res.nodes[0] || null
      );
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load hunting graph");
    } finally {
      setLoading(false);
    }
  }, [appliedIp]);

  const { intervalMs, setIntervalMs, isSyncing, lastSyncedAt, countdownSec, triggerSync } =
    useAutoRefresh(fetchGraph, { defaultIntervalMs: 20000 });

  const layout = useMemo(() => {
    if (!graph) return { coords: new Map<string, { x: number; y: number }>(), height: 420 };
    const buckets: Record<GraphNode["type"], GraphNode[]> = {
      ip: [],
      user: [],
      endpoint: [],
      host: [],
    };
    for (const n of graph.nodes) {
      buckets[n.type].push(n);
    }
    const maxColLen = Math.max(
      buckets.ip.length,
      buckets.user.length,
      buckets.endpoint.length,
      buckets.host.length,
      1
    );
    const height = Math.max(380, maxColLen * 56 + 70);
    const coords = new Map<string, { x: number; y: number }>();

    (Object.keys(buckets) as Array<GraphNode["type"]>).forEach((t) => {
      const col = buckets[t];
      const spacing = (height - 60) / Math.max(col.length, 1);
      col.forEach((node, idx) => {
        coords.set(node.id, {
          x: COLUMN_X[t],
          y: 48 + idx * spacing + spacing * 0.25,
        });
      });
    });

    return { coords, height };
  }, [graph]);

  const connectedEdges = useMemo(() => {
    if (!graph || !selectedNode) return [];
    return graph.edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [graph, selectedNode]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="THREAT INTELLIGENCE • GRAPH CORRELATION"
        title="Threat Hunting Entity Graph"
        description="Explore real telemetry pivots across Source IPs, Targeted Accounts, Endpoints, and Destination Hosts."
        icon={<Network className="h-5 w-5 text-[#00D9FF]" />}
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

      <SocCard className="p-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedIp(ipFilter.trim());
          }}
          className="flex flex-col sm:flex-row gap-3"
        >
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-[var(--text-muted)] absolute left-3 top-2.5" />
            <input
              value={ipFilter}
              onChange={(e) => setIpFilter(e.target.value)}
              placeholder="Filter correlation graph by source IP (leave blank for top cross-network pivots)..."
              className="ts-input w-full pl-9 pr-3 py-2 text-xs font-mono"
            />
          </div>
          <Button type="submit" size="sm" variant="primary">
            Focus IP Graph
          </Button>
          {appliedIp && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => {
                setIpFilter("");
                setAppliedIp("");
              }}
            >
              Reset Filter
            </Button>
          )}
        </form>
      </SocCard>

      {error && <ErrorBanner message={error} />}

      {loading ? (
        <SkeletonBlock className="h-96" />
      ) : !graph || graph.nodes.length === 0 ? (
        <SocCard className="p-8">
          <EmptyState
            title="No Correlated Entities Found"
            description="No events matched the selected source IP filter."
          />
        </SocCard>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
            <SocCard className="p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Events Analyzed</div>
              <div className="text-xl font-bold font-mono text-[var(--text-primary)]">
                {graph.summary.events_analyzed}
              </div>
            </SocCard>
            <SocCard className="p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Source IPs</div>
              <div className="text-xl font-bold font-mono text-red-400">{graph.summary.unique_ips}</div>
            </SocCard>
            <SocCard className="p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Targeted Users</div>
              <div className="text-xl font-bold font-mono text-purple-300">{graph.summary.unique_users}</div>
            </SocCard>
            <SocCard className="p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Endpoints</div>
              <div className="text-xl font-bold font-mono text-[#00D9FF]">{graph.summary.unique_endpoints}</div>
            </SocCard>
            <SocCard className="p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Destination Hosts</div>
              <div className="text-xl font-bold font-mono text-emerald-400">{graph.summary.unique_hosts}</div>
            </SocCard>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <SocCard className="xl:col-span-8 p-4 overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-3">
                <span className="font-semibold text-[var(--text-primary)]">
                  Entity Relationship Topology ({graph.nodes.length} nodes • {graph.edges.length} links)
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={nodeTypeFilter}
                    onChange={(e) => setNodeTypeFilter(e.target.value as "all" | GraphNode["type"])}
                    className="ts-input rounded-lg px-2 py-1 text-[11px]"
                    aria-label="Filter node type"
                  >
                    <option value="all">All Entities</option>
                    <option value="ip">Source IPs</option>
                    <option value="user">Users</option>
                    <option value="endpoint">Endpoints</option>
                    <option value="host">Hosts</option>
                  </select>
                  <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-[var(--text-secondary)] bg-[var(--bg-inset)] border border-[var(--border-default)] rounded-lg px-2 py-1">
                    <span>Risk &ge; {minRisk}</span>
                    <input
                      type="range"
                      min={0}
                      max={90}
                      step={10}
                      value={minRisk}
                      onChange={(e) => setMinRisk(Number(e.target.value))}
                      className="w-16 accent-[#00D9FF] cursor-pointer"
                    />
                  </label>
                  <div className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] px-1.5 py-0.5">
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.2).toFixed(2))))}
                      title="Zoom out"
                      className="p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      <ZoomOut className="h-3.5 w-3.5" />
                    </button>
                    <span className="font-mono text-[10px] w-9 text-center text-[var(--text-primary)]">
                      {Math.round(zoom * 100)}%
                    </span>
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.2).toFixed(2))))}
                      title="Zoom in"
                      className="p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      <ZoomIn className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setZoom(1);
                        setPan({ x: 0, y: 0 });
                      }}
                      title="Reset zoom & pan"
                      className="p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      <RotateCcw className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              </div>

              <div
                className="overflow-hidden rounded-xl bg-[#070B14] border border-[var(--border-default)] select-none"
                onWheel={(e) => {
                  if (e.ctrlKey || e.metaKey) {
                    e.preventDefault();
                    setZoom((z) =>
                      Math.min(2.2, Math.max(0.6, Number((z + (e.deltaY < 0 ? 0.1 : -0.1)).toFixed(2))))
                    );
                  }
                }}
                onPointerDown={(e) => setDragging({ x: e.clientX - pan.x, y: e.clientY - pan.y })}
                onPointerMove={(e) => {
                  if (dragging) setPan({ x: e.clientX - dragging.x, y: e.clientY - dragging.y });
                }}
                onPointerUp={() => setDragging(null)}
                onPointerLeave={() => setDragging(null)}
              >
              <svg
                viewBox={`0 0 860 ${layout.height}`}
                className={cn("w-full min-w-[680px]", dragging ? "cursor-grabbing" : "cursor-grab")}
              >
                <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
                {/* Column headers */}
                <text x={120} y={24} textAnchor="middle" fill="#94A3B8" fontSize="11" fontFamily="monospace">
                  SOURCE IPS
                </text>
                <text x={330} y={24} textAnchor="middle" fill="#94A3B8" fontSize="11" fontFamily="monospace">
                  TARGET USERS
                </text>
                <text x={540} y={24} textAnchor="middle" fill="#94A3B8" fontSize="11" fontFamily="monospace">
                  ENDPOINTS
                </text>
                <text x={740} y={24} textAnchor="middle" fill="#94A3B8" fontSize="11" fontFamily="monospace">
                  HOSTS / ASSETS
                </text>

                {graph.edges
                  .filter((edge) => edge.max_risk >= minRisk)
                  .map((edge, idx) => {
                  const p1 = layout.coords.get(edge.source);
                  const p2 = layout.coords.get(edge.target);
                  if (!p1 || !p2) return null;
                  const isHighlighted =
                    selectedNode && (edge.source === selectedNode.id || edge.target === selectedNode.id);
                  return (
                    <line
                      key={`${edge.source}-${edge.target}-${idx}`}
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke={isHighlighted ? "#00D9FF" : edge.max_risk >= 75 ? "#EF4444" : "#334155"}
                      strokeWidth={isHighlighted ? 2 : 1}
                      opacity={selectedNode ? (isHighlighted ? 0.9 : 0.16) : 0.45}
                    />
                  );
                })}

                {graph.nodes
                  .filter(
                    (node) =>
                      (nodeTypeFilter === "all" || node.type === nodeTypeFilter) &&
                      node.max_risk >= minRisk
                  )
                  .map((node) => {
                  const pt = layout.coords.get(node.id);
                  if (!pt) return null;
                  const isSel = selectedNode?.id === node.id;
                  const fill = NODE_COLORS[node.type];
                  return (
                    <g
                      key={node.id}
                      className="cursor-pointer"
                      onClick={() => setSelectedNode(node)}
                    >
                      <circle
                        cx={pt.x}
                        cy={pt.y}
                        r={isSel ? 12 : 8}
                        fill={fill}
                        fillOpacity={0.22}
                        stroke={isSel ? "#FFFFFF" : fill}
                        strokeWidth={isSel ? 2 : 1.2}
                      />
                      <circle cx={pt.x} cy={pt.y} r={3.5} fill={fill} />
                      <text
                        x={pt.x}
                        y={pt.y + 19}
                        textAnchor="middle"
                        fill="#E2E8F0"
                        fontSize="10"
                        fontFamily="monospace"
                      >
                        {node.label.length > 22 ? `${node.label.slice(0, 20)}..` : node.label}
                      </text>
                    </g>
                  );
                })}
                </g>
              </svg>
              </div>
            </SocCard>

            <SocCard className="xl:col-span-4 p-5 space-y-4">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Entity Pivot Inspector</h2>
              {selectedNode ? (
                <div className="space-y-4 text-xs">
                  <div className="rounded-xl bg-[var(--bg-inset)] border border-[var(--border-default)] p-3.5 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="uppercase font-mono text-[10px] px-2 py-0.5 rounded bg-[#162033] text-[#00D9FF]">
                        {selectedNode.type}
                      </span>
                      <span className="font-mono text-amber-300">Peak Risk {selectedNode.max_risk}/100</span>
                    </div>
                    <div className="font-mono text-sm font-semibold text-[var(--text-primary)] break-all">
                      {selectedNode.label}
                    </div>
                    <div className="text-[var(--text-secondary)]">
                      Observed telemetry appearances: <strong>{selectedNode.count}</strong>
                      {selectedNode.country ? ` • ${selectedNode.country}` : ""}
                    </div>
                    {selectedNode.type === "ip" && (
                      <div className="pt-2 flex flex-wrap gap-2">
                        <Link
                          href={`/intel?ip=${encodeURIComponent(selectedNode.label)}`}
                          className="inline-flex items-center gap-1 text-[#00D9FF] hover:underline"
                        >
                          <Globe className="h-3.5 w-3.5" /> Inspect IP Intel <ArrowUpRight className="h-3 w-3" />
                        </Link>
                        <button
                          type="button"
                          onClick={() => {
                            setIpFilter(selectedNode.label);
                            setAppliedIp(selectedNode.label);
                          }}
                          className="text-purple-300 hover:underline cursor-pointer"
                        >
                          Isolate Subgraph
                        </button>
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                      Connected Telemetry Pivots ({connectedEdges.length})
                    </div>
                    <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
                      {connectedEdges.map((edge, i) => {
                        const peerId = edge.source === selectedNode.id ? edge.target : edge.source;
                        return (
                          <div
                            key={`${peerId}-${i}`}
                            className={cn(
                              "rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] px-3 py-2 flex items-center justify-between gap-2"
                            )}
                          >
                            <div className="min-w-0">
                              <div className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                                {peerId}
                              </div>
                              <div className="text-[10px] text-[var(--text-secondary)]">{edge.relation}</div>
                            </div>
                            <span className="font-mono text-[11px] text-[#00D9FF] shrink-0">
                              {edge.count}x
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              ) : (
                <EmptyState title="Select a Node" description="Click any node in the graph to inspect pivots." />
              )}
            </SocCard>
          </div>
        </>
      )}
    </div>
  );
}

