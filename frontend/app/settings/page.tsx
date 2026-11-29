"use client";

import React from "react";
import { Settings, Sun, Moon, Sparkles, Gauge, RefreshCw } from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { useUiPreferences, ReducedMotionPref, VisualMode } from "@/lib/ui-preferences";
import { getSavedSyncInterval, saveSyncInterval, SYNC_OPTIONS } from "@/lib/use-auto-refresh";
import { PageHeader } from "@/components/ui/PageHeader";
import { SocCard } from "@/components/ui/Card";
import { RoleBadge } from "@/components/Motion";
import { useToast } from "@/components/ToastProvider";

export default function SettingsPage() {
  const { user } = useAuth();
  const {
    theme,
    setTheme,
    effectsEnabled,
    setEffectsEnabled,
    visualMode,
    setVisualMode,
    reducedMotion,
    setReducedMotion,
  } = useUiPreferences();
  const { showToast } = useToast();
  const [syncMs, setSyncMs] = React.useState<number>(() => getSavedSyncInterval(10000));

  const handleSyncChange = (ms: number) => {
    setSyncMs(ms);
    saveSyncInterval(ms);
    showToast("Auto-sync interval updated", {
      message: ms > 0 ? `Telemetry refreshes every ${ms / 1000}s` : "Auto-sync paused",
      tone: "info",
    });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="ADMINISTRATION • WORKSPACE PREFERENCES"
        title="Platform Settings & Accessibility"
        description="Customize ThreatScope theme, visual background effects, reduced-motion accessibility, and automatic polling cadence."
        icon={<Settings className="h-5 w-5 text-[#00D9FF]" />}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-fade-up">
        <SocCard className="p-5 space-y-4">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            {theme === "dark" ? (
              <Moon className="h-4 w-4 text-[#00D9FF]" />
            ) : (
              <Sun className="h-4 w-4 text-amber-500" />
            )}
            Interface Theme
          </h2>
          <div className="grid grid-cols-2 gap-3 text-xs">
            {(
              [
                { id: "dark", title: "Command Center Dark", desc: "Obsidian & cyan SOC theme" },
                { id: "light", title: "Daylight Analyst", desc: "High-contrast light workspace" },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => {
                  setTheme(opt.id);
                  showToast(`Theme switched to ${opt.title}`, { tone: "success" });
                }}
                className={`text-left rounded-xl border p-3.5 transition-all cursor-pointer ${
                  theme === opt.id
                    ? "border-[#00D9FF] bg-[#00D9FF]/10"
                    : "border-[var(--border-default)] bg-[var(--bg-inset)] hover:border-[var(--border-strong)]"
                }`}
              >
                <div className="font-semibold text-[var(--text-primary)]">{opt.title}</div>
                <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">{opt.desc}</div>
              </button>
            ))}
          </div>
        </SocCard>

        <SocCard className="p-5 space-y-4">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#8B5CF6]" />
            Visual Effects &amp; Reduced Motion
          </h2>

          <div className="ts-inset rounded-xl p-3.5 flex items-center justify-between text-xs">
            <div>
              <div className="font-semibold text-[var(--text-primary)]">
                Ambient Grid &amp; Radial Glows
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                Disable for minimal flat rendering on low-power hardware
              </div>
            </div>
            <button
              type="button"
              onClick={() => setEffectsEnabled(!effectsEnabled)}
              className={`px-3 py-1.5 rounded-lg font-mono text-[11px] border cursor-pointer transition-colors ${
                effectsEnabled
                  ? "bg-[#10B981]/15 text-emerald-400 border-[#10B981]/40"
                  : "bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-default)]"
              }`}
            >
              {effectsEnabled ? "ENABLED" : "DISABLED"}
            </button>
          </div>

          <div className="space-y-1.5 text-xs">
            <div className="font-medium text-[var(--text-secondary)]">
              Visual Effects Mode
            </div>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: "minimal", label: "Minimal" },
                  { id: "balanced", label: "Balanced" },
                  { id: "cinematic", label: "Cinematic" },
                ] as Array<{ id: VisualMode; label: string }>
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setVisualMode(m.id)}
                  className={`py-2 px-2.5 rounded-xl border text-[11px] font-medium cursor-pointer transition-colors ${
                    visualMode === m.id
                      ? "border-[#00D9FF] bg-[#00D9FF]/15 text-[#00D9FF]"
                      : "border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)]"
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5 text-xs">
            <div className="font-medium text-[var(--text-secondary)] flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 text-[#8B5CF6]" /> Visual Effects Mode
            </div>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: "minimal", label: "Minimal" },
                  { id: "balanced", label: "Balanced" },
                  { id: "cinematic", label: "Cinematic" },
                ] as Array<{ id: VisualMode; label: string }>
              ).map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => setVisualMode(mode.id)}
                  className={`py-2 px-2.5 rounded-xl border text-[11px] font-medium cursor-pointer transition-colors ${
                    visualMode === mode.id
                      ? "border-[#00D9FF] bg-[#00D9FF]/15 text-[#00D9FF]"
                      : "border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)]"
                  }`}
                >
                  {mode.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5 text-xs">
            <div className="font-medium text-[var(--text-secondary)] flex items-center gap-1.5">
              <Gauge className="h-3.5 w-3.5 text-[#00D9FF]" /> Motion Accessibility
            </div>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: "system", label: "System Default" },
                  { id: "on", label: "Reduced Motion" },
                  { id: "off", label: "Full Motion" },
                ] as Array<{ id: ReducedMotionPref; label: string }>
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setReducedMotion(m.id)}
                  className={`py-2 px-2.5 rounded-xl border text-[11px] font-medium cursor-pointer transition-colors ${
                    reducedMotion === m.id
                      ? "border-[#8B5CF6] bg-[#8B5CF6]/15 text-[#C084FC]"
                      : "border-[var(--border-default)] bg-[var(--bg-inset)] text-[var(--text-secondary)]"
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>
        </SocCard>

        <SocCard className="p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <RefreshCw className="h-4 w-4 text-[#10B981]" />
            Automatic Data Fetching Interval
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Controls live polling cadence when WebSocket streaming is unavailable or idle.
          </p>
          <div className="grid grid-cols-4 gap-2 text-xs">
            {SYNC_OPTIONS.map((opt) => (
              <button
                key={opt.ms}
                type="button"
                onClick={() => handleSyncChange(opt.ms)}
                className={`py-2 rounded-xl border font-mono cursor-pointer transition-colors ${
                  syncMs === opt.ms
                    ? "bg-[#3B82F6] text-white border-[#3B82F6]"
                    : "bg-[var(--bg-inset)] text-[var(--text-secondary)] border-[var(--border-default)]"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </SocCard>

        <SocCard className="p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Active Authenticated Session
          </h2>
          {user && (
            <div className="ts-inset rounded-xl p-3.5 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[var(--text-secondary)]">Operator</span>
                <span className="font-semibold text-[var(--text-primary)]">{user.full_name}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[var(--text-secondary)]">Email</span>
                <span className="font-mono text-[#00D9FF]">{user.email}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[var(--text-secondary)]">Role</span>
                <RoleBadge role={user.role} />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[var(--text-secondary)]">Department</span>
                <span className="text-[var(--text-primary)]">{user.department}</span>
              </div>
            </div>
          )}
        </SocCard>
      </div>
    </div>
  );
}

