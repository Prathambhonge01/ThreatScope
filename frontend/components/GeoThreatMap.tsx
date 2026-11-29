"use client";

import React, { useState } from "react";
import { Globe2 } from "lucide-react";

interface GeoThreat {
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
  "M 70 60 L 175 45 L 220 85 L 200 135 L 165 155 L 145 180 L 120 165 L 95 130 L 65 95 Z",
  "M 170 185 L 225 190 L 250 235 L 225 295 L 195 315 L 180 265 L 165 220 Z",
  "M 325 65 L 395 55 L 415 95 L 385 120 L 340 120 L 320 95 Z",
  "M 330 135 L 405 135 L 435 180 L 410 260 L 370 275 L 345 215 L 320 170 Z",
  "M 410 55 L 605 55 L 645 105 L 610 165 L 545 185 L 485 165 L 430 135 L 415 90 Z",
  "M 555 225 L 635 225 L 650 275 L 585 285 L 550 260 Z",
];

export const GeoThreatMap: React.FC<{ threats: GeoThreat[]; compact?: boolean }> = ({
  threats,
  compact = false,
}) => {
  const [hovered, setHovered] = useState<GeoThreat | null>(null);
  const [filterMode, setFilterMode] = useState<"all" | "crit_high">("all");

  const visibleThreats =
    filterMode === "crit_high" ? threats.filter((t) => t.critical > 0) : threats;

  return (
    <div className="ts-card p-5 flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Globe2 className="h-4 w-4 text-[#00D9FF]" />
          <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Geographic Threat Origins
          </h3>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            ({visibleThreats.length} regions • approximate IP geolocation)
          </span>
        </div>

        <div className="flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => setFilterMode("all")}
            className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
              filterMode === "all"
                ? "bg-[#3B82F6] text-white font-medium"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            All Sources
          </button>
          <button
            type="button"
            onClick={() => setFilterMode("crit_high")}
            className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
              filterMode === "crit_high"
                ? "bg-[#EF4444] text-white font-medium"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            Critical / High
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-center">
        <div className="lg:col-span-2 relative rounded-xl border border-[#1e293b] bg-[#090d16] overflow-hidden p-2">
          <svg
            viewBox={`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`}
            className={compact ? "w-full h-44 sm:h-48" : "w-full h-56 sm:h-60"}
          >
            {[68, 136, 204, 272].map((y) => (
              <line
                key={`h-${y}`}
                x1={0}
                y1={y}
                x2={WORLD_WIDTH}
                y2={y}
                stroke="#1e293b"
                strokeWidth="0.7"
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
                strokeWidth="0.7"
                strokeDasharray="3 3"
              />
            ))}

            {CONTINENT_PATHS.map((d, i) => (
              <path
                key={i}
                d={d}
                fill="#141e33"
                stroke="#253552"
                strokeWidth="1"
              />
            ))}

            {(() => {
              const hq = project(39.04, -77.48);
              return (
                <g>
                  <circle cx={hq.x} cy={hq.y} r={3.5} fill="#10b981" />
                  <circle
                    cx={hq.x}
                    cy={hq.y}
                    r={9}
                    fill="none"
                    stroke="#10b981"
                    strokeWidth="1"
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
              const radius = Math.min(10, 3.8 + Math.sqrt(t.count) * 1.3);

              return (
                <g
                  key={t.country_code}
                  className="cursor-pointer"
                  onMouseEnter={() => setHovered(t)}
                  onMouseLeave={() => setHovered(null)}
                >
                  <line
                    x1={pt.x}
                    y1={pt.y}
                    x2={hq.x}
                    y2={hq.y}
                    stroke={color}
                    strokeWidth="0.9"
                    className="geo-arc"
                    opacity={0.45}
                  />
                  <circle cx={pt.x} cy={pt.y} r={radius * 1.75} fill={color} opacity={0.18} />
                  <circle
                    cx={pt.x}
                    cy={pt.y}
                    r={radius * 0.65}
                    fill={color}
                    stroke="#090d16"
                    strokeWidth="1.5"
                  />
                </g>
              );
            })}
          </svg>

          {hovered && (
            <div className="absolute bottom-3 left-3 rounded-lg border border-[#334155] bg-[#121a2a] px-3 py-2 text-xs shadow-xl animate-fade-up">
              <div className="font-semibold text-white">
                {hovered.country} ({hovered.country_code})
              </div>
              <div className="text-[11px] text-slate-300 font-mono mt-0.5">
                Events: {hovered.count} • Crit/High: {hovered.critical} • Peak Risk:{" "}
                {hovered.max_risk}/100
              </div>
            </div>
          )}
        </div>

        <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
          {visibleThreats.slice(0, 6).map((t) => {
            const pct = Math.min(
              100,
              Math.round((t.count / (visibleThreats[0]?.count || 1)) * 100)
            );
            return (
              <div
                key={t.country_code}
                className="soc-inset rounded-xl p-2.5 hover:border-[#334155] transition-colors"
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
              </div>
            );
          })}
        </div>
      </div>
      <p className="text-[10px] text-[var(--text-muted)]">
        Note: Geographic coordinates reflect approximate IP network registration / GeoIP lookups and do not establish physical attribution.
      </p>
    </div>
  );
};
