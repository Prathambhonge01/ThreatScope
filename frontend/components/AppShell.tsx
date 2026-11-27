"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ShieldAlert,
  LayoutDashboard,
  Activity,
  Globe2,
  Bell,
  Flame,
  FileBarChart2,
  Users,
  LogOut,
  Radio,
  ShieldCheck,
  LogIn,
  Bot,
  Wifi,
  WifiOff,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { WS_BASE } from "@/lib/api";
import { cn } from "@/lib/utils";
import { UserRole } from "@/lib/types";

const NAV_ITEMS = [
  { href: "/",         label: "Security Dashboard",  icon: LayoutDashboard, group: "Operations" },
  { href: "/events",   label: "Security Events",      icon: Activity,        group: "Operations" },
  { href: "/intel",    label: "IP Investigation",     icon: Globe2,          group: "Intelligence" },
  { href: "/alerts",   label: "Alert Center",         icon: Bell,            group: "Response" },
  { href: "/incidents",label: "Incidents",            icon: Flame,           group: "Response" },
  { href: "/analyst",  label: "AI Security Analyst",  icon: Bot,             group: "AI Copilot" },
  { href: "/reports",  label: "Security Reports",     icon: FileBarChart2,   group: "Governance" },
  { href: "/admin",    label: "Users & Audit Logs",   icon: Users,           group: "Governance" },
];

const GROUPS = ["Operations", "Intelligence", "Response", "AI Copilot", "Governance"];

/** Map each nav group to a subtle accent for the section label */
const GROUP_COLOR: Record<string, string> = {
  Operations:   "text-indigo-400",
  Intelligence: "text-cyan-400",
  Response:     "text-rose-400",
  "AI Copilot": "text-violet-400",
  Governance:   "text-emerald-400",
};

/** Per-item icon color when active */
const ITEM_ACCENT: Record<string, string> = {
  "/":          "text-indigo-400",
  "/events":    "text-indigo-400",
  "/intel":     "text-cyan-400",
  "/alerts":    "text-rose-400",
  "/incidents": "text-rose-400",
  "/analyst":   "text-violet-400",
  "/reports":   "text-emerald-400",
  "/admin":     "text-emerald-400",
};

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const pathname  = usePathname();
  const router    = useRouter();
  const { user, isDemoSession, switchDemoRole, logout } = useAuth();
  const [wsConnected,  setWsConnected]  = useState(false);
  const [liveToast,    setLiveToast]    = useState<{ title: string; severity: string } | null>(null);

  /* ── WebSocket feed ─────────────────────────────────────────────── */
  useEffect(() => {
    if (pathname === "/login" || !WS_BASE) return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      try {
        ws = new WebSocket(`${WS_BASE}/ws/feed`);
        ws.onopen  = () => setWsConnected(true);
        ws.onclose = () => { setWsConnected(false); timer = setTimeout(connect, 4000); };
        ws.onerror = () => setWsConnected(false);
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg.type === "alert" && msg.data?.title) {
              setLiveToast({ title: msg.data.title, severity: msg.data.severity || "high" });
              setTimeout(() => setLiveToast(null), 5000);
            }
            window.dispatchEvent(new CustomEvent("threatscope:ws", { detail: msg }));
          } catch { /* ignore malformed ws message */ }
        };
      } catch { setWsConnected(false); }
    };

    connect();
    return () => { if (timer) clearTimeout(timer); ws?.close(); };
  }, [pathname]);

  if (pathname === "/login") return <>{children}</>;

  const currentLabel = NAV_ITEMS.find((n) => n.href === pathname)?.label || "SOC Workspace";

  return (
    <div className="min-h-screen flex ts-bg" style={{ background: "var(--bg-base)", color: "var(--text-primary)", position: "relative", zIndex: 1 }}>

      {/* ── Sidebar ───────────────────────────────────────────────── */}
      <aside
        className="w-64 shrink-0 flex flex-col justify-between sticky top-0 h-screen"
        style={{
          background: "linear-gradient(180deg, #0d1225 0%, #080c18 100%)",
          borderRight: "1px solid rgba(99,102,241,0.14)",
        }}
      >
        {/* Brand */}
        <div>
          <div
            className="h-16 px-5 flex items-center gap-3"
            style={{ borderBottom: "1px solid rgba(99,102,241,0.12)" }}
          >
            <div
              className="h-9 w-9 rounded-xl flex items-center justify-center shrink-0"
              style={{
                background: "linear-gradient(135deg, #6366f1, #22d3ee)",
                boxShadow: "0 0 18px rgba(99,102,241,0.45)",
              }}
            >
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-tight text-white flex items-center gap-1.5">
                ThreatScope
                <span
                  className="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded-md"
                  style={{ background: "rgba(99,102,241,0.2)", color: "#a5b4fc", border: "1px solid rgba(99,102,241,0.3)" }}
                >
                  SOC
                </span>
              </div>
              <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                See threats. Stay protected.
              </div>
            </div>
          </div>

          {/* Nav grouped */}
          <nav className="p-3 space-y-4">
            {GROUPS.map((group) => {
              const items = NAV_ITEMS.filter((i) => i.group === group);
              return (
                <div key={group}>
                  <div className={cn("text-[9px] font-bold uppercase tracking-widest px-2 mb-1.5", GROUP_COLOR[group])}>
                    {group}
                  </div>
                  <div className="space-y-0.5">
                    {items.map((item) => {
                      const Icon   = item.icon;
                      const active = pathname === item.href;
                      const accent = ITEM_ACCENT[item.href] ?? "text-indigo-400";
                      return (
                        <Link
                          key={item.href}
                          href={item.href}
                          className={cn(
                            "flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-medium transition-all",
                            active ? "nav-active text-white" : "hover:bg-white/5 text-slate-400 hover:text-slate-100"
                          )}
                        >
                          <Icon className={cn("h-4 w-4 shrink-0 transition-colors", active ? accent : "text-slate-500 group-hover:text-slate-300")} />
                          {item.label}
                        </Link>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </nav>
        </div>

        {/* Bottom card */}
        <div className="p-3 space-y-2.5" style={{ borderTop: "1px solid rgba(99,102,241,0.12)" }}>
          {/* Live status pill */}
          <div
            className="rounded-xl px-3 py-2 flex items-center justify-between"
            style={{ background: "rgba(13,18,37,0.8)", border: "1px solid rgba(99,102,241,0.14)" }}
          >
            <div className="flex items-center gap-2 text-[11px]">
              {wsConnected
                ? <Wifi className="h-3.5 w-3.5 text-emerald-400 badge-pulse" />
                : <WifiOff className="h-3.5 w-3.5 text-slate-500" />
              }
              <span className="font-medium" style={{ color: "var(--text-secondary)" }}>Live Telemetry</span>
            </div>
            <span
              className="text-[10px] font-mono px-1.5 py-0.5 rounded-md"
              style={wsConnected
                ? { background: "rgba(52,211,153,0.15)", color: "#34d399", border: "1px solid rgba(52,211,153,0.3)" }
                : { background: "rgba(71,85,105,0.3)",   color: "#64748b", border: "1px solid rgba(71,85,105,0.3)" }
              }
            >
              {wsConnected ? "WS LIVE" : "POLLING"}
            </span>
          </div>

          {/* User card */}
          {user ? (
            <div
              className="rounded-xl p-2.5 space-y-2"
              style={{ background: "rgba(13,18,37,0.9)", border: "1px solid rgba(99,102,241,0.14)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-100 truncate">{user.full_name}</div>
                  <div className="text-[10px] font-mono truncate" style={{ color: "var(--text-muted)" }}>{user.email}</div>
                </div>
                <span
                  className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded-md shrink-0"
                  style={{ background: "rgba(99,102,241,0.2)", color: "#a5b4fc", border: "1px solid rgba(99,102,241,0.3)" }}
                >
                  {user.role}
                </span>
              </div>

              {isDemoSession && (
                <div className="flex items-center gap-1 pt-1" style={{ borderTop: "1px solid rgba(99,102,241,0.1)" }}>
                  <span className="text-[10px] mr-auto" style={{ color: "var(--text-muted)" }}>Role:</span>
                  {(["admin", "analyst", "viewer"] as UserRole[]).map((r) => (
                    <button
                      key={r}
                      onClick={() => switchDemoRole(r)}
                      className={cn(
                        "text-[10px] px-1.5 py-0.5 rounded font-mono transition-colors cursor-pointer",
                        user.role === r
                          ? "text-indigo-300"
                          : "text-slate-400 hover:bg-slate-800"
                      )}
                      style={user.role === r ? { background: "rgba(99,102,241,0.2)", border: "1px solid rgba(99,102,241,0.3)" } : {}}
                    >
                      {r}
                    </button>
                  ))}
                </div>
              )}

              <button
                onClick={() => { logout(); router.push("/login"); }}
                className="w-full flex items-center justify-center gap-1.5 rounded-lg py-1.5 text-[11px] transition-colors cursor-pointer"
                style={{ background: "rgba(251,113,133,0.08)", border: "1px solid rgba(251,113,133,0.2)", color: "#fda4af" }}
                onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "rgba(251,113,133,0.15)"; }}
                onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "rgba(251,113,133,0.08)"; }}
              >
                <LogOut className="h-3 w-3" />
                Sign Out
              </button>
            </div>
          ) : (
            <Link
              href="/login"
              className="w-full flex items-center justify-center gap-2 rounded-xl py-2.5 text-xs font-semibold text-white transition-all"
              style={{ background: "linear-gradient(135deg, #6366f1, #4f46e5)", boxShadow: "0 4px 14px rgba(99,102,241,0.4)" }}
            >
              <LogIn className="h-3.5 w-3.5" />
              Sign In to SOC
            </Link>
          )}
        </div>
      </aside>

      {/* ── Main Content ─────────────────────────────────────────── */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header
          className="h-14 px-6 flex items-center justify-between sticky top-0 z-20 backdrop-blur-xl"
          style={{
            background: "rgba(8,12,24,0.85)",
            borderBottom: "1px solid rgba(99,102,241,0.14)",
          }}
        >
          <div className="flex items-center gap-3 text-xs" style={{ color: "var(--text-secondary)" }}>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <span>
              ThreatScope Intelligence Engine{" "}
              <span style={{ color: "var(--text-muted)" }}>·</span>{" "}
              <span className="font-semibold text-slate-200">{currentLabel}</span>
            </span>
          </div>

          <div className="flex items-center gap-3">
            <span
              className="hidden sm:inline-flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-full"
              style={{ background: "rgba(52,211,153,0.1)", color: "#34d399", border: "1px solid rgba(52,211,153,0.25)" }}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 badge-pulse" />
              Real Loghub + Threat Feeds · {user?.role || "analyst"}
            </span>
            <Link
              href="/alerts"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs text-slate-300 hover:text-white transition-colors"
              style={{ background: "rgba(251,113,133,0.08)", border: "1px solid rgba(251,113,133,0.2)" }}
            >
              <Bell className="h-3.5 w-3.5 text-rose-400" />
              Alert Queue
            </Link>
          </div>
        </header>

        {/* Live toast */}
        {liveToast && (
          <div
            className="fixed bottom-5 right-5 z-50 max-w-sm rounded-2xl p-4 shadow-2xl backdrop-blur-xl animate-in fade-in slide-in-from-bottom-4"
            style={{
              background: "linear-gradient(135deg, rgba(13,18,37,0.98), rgba(30,10,20,0.98))",
              border: "1px solid rgba(251,113,133,0.4)",
              boxShadow: "0 8px 32px rgba(251,113,133,0.2)",
            }}
          >
            <div className="flex items-start gap-2.5">
              <div
                className="h-7 w-7 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
                style={{ background: "rgba(251,113,133,0.15)" }}
              >
                <ShieldAlert className="h-4 w-4 text-rose-400 badge-pulse" />
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-rose-400">
                  Live SOC Alert · {liveToast.severity}
                </div>
                <div className="text-xs font-semibold text-slate-100 mt-0.5">{liveToast.title}</div>
              </div>
            </div>
          </div>
        )}

        <main className="flex-1 p-6 max-w-[1600px] w-full mx-auto" style={{ position: "relative", zIndex: 1 }}>
          {children}
        </main>
      </div>
    </div>
  );
};
