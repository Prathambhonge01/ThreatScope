"use client";

import React, { useState, useRef } from "react";
import { Globe2, ZoomIn, ZoomOut, RotateCcw, Flame, MapPin } from "lucide-react";
import { cn } from "@/lib/utils";

export interface GeoThreat {
  country: string;
  country_code: string;
  count: number;
  critical: number;
  lat: number;
  lon: number;
  max_risk: number;
}

const WORLD_WIDTH = 720;
const WORLD_HEIGHT = 340;

function project(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * WORLD_WIDTH;
  const y = ((90 - lat) / 180) * WORLD_HEIGHT;
  return { x, y };
}

const CONTINENT_PATHS = [
  // North & Central America
  "M 62 55 L 175 40 L 222 80 L 204 135 L 170 156 L 146 184 L 118 164 L 92 128 L 58 92 Z",
  // South America
  "M 172 186 L 226 192 L 252 238 L 224 298 L 194 316 L 178 265 L 166 218 Z",
  // Europe + UK/Scandinavia
  "M 322 54 L 398 48 L 418 92 L 386 122 L 336 122 L 318 94 Z",
  // Africa
  "M 330 135 L 406 135 L 436 182 L 410 262 L 370 278 L 344 216 L 318 172 Z",
  // Asia + Middle East + SE Asia
  "M 412 50 L 610 50 L 652 104 L 614 166 L 548 188 L 485 166 L 428 136 L 412 92 Z",
  // Oceania
  "M 556 226 L 636 226 L 652 276 L 584 288 L 548 260 Z",
];

export const GeoThreatMap: React.FC<{
  threats: GeoThreat[];
  compact?: boolean;
  selectedCountryCode?: string | null;
  onSelectCountry?: (threat: GeoThreat | null) => void;
}> = ({ threats, compact = false, selectedCountryCode, onSelectCountry }) => {
  const [hovered, setHovered] = useState<GeoThreat | null>(null);
  const [selected, setSelected] = useState<GeoThreat | null>(null);
  const [filterMode, setFilterMode] = useState<"all" | "crit_high">("all");
  const [visualMode, setVisualMode] = useState<"markers" | "heatmap">("markers");

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragStartRef = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);

  const visibleThreats =
    filterMode === "crit_high" ? threats.filter((t) => t.critical > 0) : threats;

  const activeRegion =
    threats.find((t) => t.country_code === selectedCountryCode) || selected || hovered;

  const adjustZoom = (delta: number) => {
    setZoom((prev) => {
      const next = Math.min(3.2, Math.max(1, Number((prev + delta).toFixed(2))));
      if (next === 1) setPan({ x: 0, y: 0 });
      return next;
    });
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    dragStartRef.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragStartRef.current || zoom <= 1) return;
    const dx = e.clientX - dragStartRef.current.x;
    const dy = e.clientY - dragStartRef.current.y;
    setPan({
      x: Math.max(-240, Math.min(240, dragStartRef.current.panX + dx)),
      y: Math.max(-140, Math.min(140, dragStartRef.current.panY + dy)),
    });
  };

  const handlePointerUp = () => {
    dragStartRef.current = null;
  };

  return (
    <div className="ts-card p-5 flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Globe2 className="h-4 w-4 text-[#00D9FF]" />
          <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Global Threat Intelligence Map
          </h3>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            ({visibleThreats.length} regions • zoom {zoom.toFixed(1)}x)
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Markers vs Heatmap toggle */}
          <div className="flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setVisualMode("markers")}
              className={cn(
                "px-2 py-1 rounded-md inline-flex items-center gap-1 transition-colors cursor-pointer",
                visualMode === "markers"
                  ? "bg-[#00D9FF]/20 text-[#00D9FF] font-medium"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              <MapPin className="h-3 w-3" /> Markers
            </button>
            <button
              type="button"
              onClick={() => setVisualMode("heatmap")}
              className={cn(
                "px-2 py-1 rounded-md inline-flex items-center gap-1 transition-colors cursor-pointer",
                visualMode === "heatmap"
                  ? "bg-[#F59E0B]/20 text-amber-300 font-medium"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              <Flame className="h-3 w-3" /> Heatmap
            </button>
          </div>

          {/* All vs Critical/High filter */}
          <div className="flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setFilterMode("all")}
              className={cn(
                "px-2.5 py-1 rounded-md transition-colors cursor-pointer",
                filterMode === "all"
                  ? "bg-[#3B82F6] text-white font-medium"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              All
            </button>
            <button
              type="button"
              onClick={() => setFilterMode("crit_high")}
              className={cn(
                "px-2.5 py-1 rounded-md transition-colors cursor-pointer",
                filterMode === "crit_high"
                  ? "bg-[#EF4444] text-white font-medium"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              Crit/High
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-center">
        <div
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={handlePointerUp}
          className={cn(
            "lg:col-span-2 relative rounded-xl border border-[#1e293b] bg-[#090d16] overflow-hidden p-2 select-none",
            zoom > 1 ? "cursor-grab active:cursor-grabbing" : ""
          )}
        >
          {/* Zoom Controls */}
          <div className="absolute top-3 right-3 z-10 flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[#0B1120]/90 p-1">
            <button
              type="button"
              title="Zoom in"
              onClick={() => adjustZoom(0.4)}
              className="p-1 rounded hover:bg-slate-800 text-slate-300 cursor-pointer"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Zoom out"
              onClick={() => adjustZoom(-0.4)}
              className="p-1 rounded hover:bg-slate-800 text-slate-300 cursor-pointer"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              title="Reset zoom & pan"
              onClick={resetView}
              className="p-1 rounded hover:bg-slate-800 text-slate-300 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>

          <svg
            viewBox={`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`}
            className={compact ? "w-full h-44 sm:h-48" : "w-full h-56 sm:h-64"}
          >
            <defs>
              <radialGradient id="heat-crit" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#EF4444" stopOpacity="0.85" />
                <stop offset="60%" stopColor="#F59E0B" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#F59E0B" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="heat-med" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#00D9FF" stopOpacity="0.75" />
                <stop offset="60%" stopColor="#3B82F6" stopOpacity="0.3" />
                <stop offset="100%" stopColor="#3B82F6" stopOpacity="0" />
              </radialGradient>
            </defs>

            <g
              transform={`translate(${WORLD_WIDTH / 2 + pan.x}, ${WORLD_HEIGHT / 2 + pan.y}) scale(${zoom}) translate(${-WORLD_WIDTH / 2}, ${-WORLD_HEIGHT / 2})`}
            >
              {[68, 136, 204, 272].map((y) => (
                <line
                  key={`h-${y}`}
                  x1={0}
                  y1={y}
                  x2={WORLD_WIDTH}
                  y2={y}
                  stroke="#1e293b"
                  strokeWidth={0.7 / zoom}
                  strokeDasharray="3 3"
                />
              ))}
              {[120, 240, 360, 480, 600].map((x) => (
                <line
                  key={`v-${x}`}
                  x1={x}
                  y1={0}
                  x2={x}
                  y2={WORLD_HEIGHT}
                  stroke="#1e293b"
                  strokeWidth={0.7 / zoom}
                  strokeDasharray="3 3"
                />
              ))}

              {CONTINENT_PATHS.map((d, i) => (
                <path
                  key={i}
                  d={d}
                  fill="#141e33"
                  stroke="#253552"
                  strokeWidth={1 / zoom}
                />
              ))}

              {/* Protected SOC Perimeter Marker */}
              {(() => {
                const hq = project(39.04, -77.48);
                return (
                  <g>
                    <circle cx={hq.x} cy={hq.y} r={3.5 / zoom} fill="#10b981" />
                    <circle
                      cx={hq.x}
                      cy={hq.y}
                      r={9 / zoom}
                      fill="none"
                      stroke="#10b981"
                      strokeWidth={1 / zoom}
                      opacity={0.45}
                    />
                  </g>
                );
              })()}

              {visibleThreats.map((t) => {
                const pt = project(t.lat, t.lon);
                const hq = project(39.04, -77.48);
                const isCrit = t.max_risk >= 85;
                const color = isCrit ? "#ef4444" : t.max_risk >= 65 ? "#f59e0b" : "#3b82f6";
                const radius = Math.min(11, 4 + Math.sqrt(t.count) * 1.4) / Math.sqrt(zoom);
                const isSelected = activeRegion?.country_code === t.country_code;

                return (
                  <g
                    key={t.country_code}
                    className="cursor-pointer"
                    onMouseEnter={() => setHovered(t)}
                    onMouseLeave={() => setHovered(null)}
                    onClick={() => {
                      const next = selected?.country_code === t.country_code ? null : t;
                      setSelected(next);
                      onSelectCountry?.(next);
                    }}
                  >
                    {visualMode === "heatmap" ? (
                      <circle
                        cx={pt.x}
                        cy={pt.y}
                        r={radius * 4.2}
                        fill={isCrit || t.max_risk >= 65 ? "url(#heat-crit)" : "url(#heat-med)"}
                      />
                    ) : (
                      <>
                        <line
                          x1={pt.x}
                          y1={pt.y}
                          x2={hq.x}
                          y2={hq.y}
                          stroke={color}
                          strokeWidth={(isSelected ? 1.5 : 0.9) / zoom}
                          className="geo-arc"
                          opacity={isSelected ? 0.85 : 0.45}
                        />
                        <circle cx={pt.x} cy={pt.y} r={radius * 1.8} fill={color} opacity={0.18} />
                        <circle
                          cx={pt.x}
                          cy={pt.y}
                          r={radius * (isSelected ? 0.9 : 0.65)}
                          fill={color}
                          stroke={isSelected ? "#00D9FF" : "#090d16"}
                          strokeWidth={1.5 / zoom}
                        />
                      </>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>

          {activeRegion && (
            <div className="absolute bottom-3 left-3 rounded-lg border border-[#334155] bg-[#121a2a]/95 px-3 py-2 text-xs shadow-xl">
              <div className="font-semibold text-white">
                {activeRegion.country} ({activeRegion.country_code})
              </div>
              <div className="text-[11px] text-slate-300 font-mono mt-0.5">
                Events: {activeRegion.count} • Crit/High: {activeRegion.critical} • Peak Risk:{" "}
                {activeRegion.max_risk}/100
              </div>
            </div>
          )}
        </div>

        <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
          {visibleThreats.slice(0, 7).map((t) => {
            const pct = Math.min(
              100,
              Math.round((t.count / (visibleThreats[0]?.count || 1)) * 100)
            );
            const isSelected = activeRegion?.country_code === t.country_code;
            return (
              <button
                key={t.country_code}
                type="button"
                onClick={() => {
                  const next = selected?.country_code === t.country_code ? null : t;
                  setSelected(next);
                  onSelectCountry?.(next);
                }}
                className={cn(
                  "w-full text-left soc-inset rounded-xl p-2.5 transition-colors cursor-pointer",
                  isSelected ? "border-[#00D9FF]/60 bg-[#00D9FF]/10" : "hover:border-[#334155]"
                )}
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-200">
                    {t.country}{" "}
                    <span className="text-[10px] font-mono text-slate-500">
                      {t.country_code}
                    </span>
                  </span>
                  <span className="font-mono text-slate-300">{t.count}</span>
                </div>
                <div className="mt-1.5 h-1.5 w-full rounded-full bg-[#1e293b] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-700 ease-out ${
                      t.max_risk >= 85 ? "bg-red-500" : "bg-blue-500"
                    }`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      </div>

      <p className="text-[10px] text-[var(--text-muted)]">
        Note: Geographic coordinates reflect approximate IP network registration / GeoIP lookups and do not establish
        physical attribution. Zoom in and drag to pan across regions.
      </p>
    </div>
  );
};
