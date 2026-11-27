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
  ChevronRight,
  LogIn,
  Bot,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { WS_BASE } from "@/lib/api";
import { cn } from "@/lib/utils";
import { UserRole } from "@/lib/types";

const NAV_ITEMS = [
  { href: "/", label: "Security Dashboard", icon: LayoutDashboard, group: "Operations" },
  { href: "/events", label: "Security Events", icon: Activity, group: "Operations" },
  { href: "/intel", label: "IP Investigation", icon: Globe2, group: "Intelligence" },
  { href: "/alerts", label: "Alert Center", icon: Bell, group: "Response" },
  { href: "/incidents", label: "Incidents", icon: Flame, group: "Response" },
  { href: "/analyst", label: "AI Security Analyst", icon: Bot, group: "AI Copilot" },
  { href: "/reports", label: "Security Reports", icon: FileBarChart2, group: "Governance" },
  { href: "/admin", label: "Users & Audit Logs", icon: Users, group: "Governance" },
];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const pathname = usePathname();
  const router = useRouter();
  const { user, isDemoSession, switchDemoRole, logout } = useAuth();
  const [wsConnected, setWsConnected] = useState(false);
  const [liveToast, setLiveToast] = useState<{ title: string; severity: string } | null>(null);

  useEffect(() => {
    if (pathname === "/login" || !WS_BASE) return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      try {
        ws = new WebSocket(`${WS_BASE}/ws/feed`);
        ws.onopen = () => setWsConnected(true);
        ws.onclose = () => {
          setWsConnected(false);
          timer = setTimeout(connect, 4000);
        };
        ws.onerror = () => setWsConnected(false);
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg.type === "alert" && msg.data?.title) {
              setLiveToast({
                title: msg.data.title,
                severity: msg.data.severity || "high",
              });
              setTimeout(() => setLiveToast(null), 5000);
            }
            window.dispatchEvent(new CustomEvent("threatscope:ws", { detail: msg }));
          } catch {
            // ignore malformed ws message
          }
        };
      } catch {
        setWsConnected(false);
      }
    };

    connect();
    return () => {
      if (timer) clearTimeout(timer);
      ws?.close();
    };
  }, [pathname]);

  if (pathname === "/login") {
    return <>{children}</>;
  }

  return (
    <div className="min-h-screen flex bg-[#05080f] text-slate-200 soc-grid-bg">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#070b14]/95 backdrop-blur-xl flex flex-col justify-between sticky top-0 h-screen">
        <div>
          {/* Brand Header */}
          <div className="h-16 px-5 border-b border-slate-800/80 flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/20 border border-cyan-500/30 flex items-center justify-center shadow-lg shadow-cyan-500/10">
              <ShieldAlert className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-tight text-white flex items-center gap-1.5">
                ThreatScope
                <span className="text-[10px] font-mono font-medium px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/25">
                  SOC
                </span>
              </div>
              <div className="text-[10px] text-slate-400 truncate">
                See threats. Stay protected.
              </div>
            </div>
          </div>

          {/* Navigation */}
          <nav className="p-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    "group flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-medium transition-all",
                    active
                      ? "bg-cyan-500/12 text-cyan-300 border border-cyan-500/25 shadow-sm shadow-cyan-500/10"
                      : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/40 border border-transparent"
                  )}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={cn(
                        "h-4 w-4 transition-colors",
                        active ? "text-cyan-400" : "text-slate-500 group-hover:text-slate-300"
                      )}
                    />
                    {item.label}
                  </span>
                  {active && <ChevronRight className="h-3.5 w-3.5 text-cyan-400/70" />}
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Bottom Status & User Card */}
        <div className="p-3 border-t border-slate-800/80 space-y-2.5">
          {/* Live WebSocket Status */}
          <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 px-3 py-2 flex items-center justify-between">
            <div className="flex items-center gap-2 text-[11px]">
              <Radio
                className={cn(
                  "h-3.5 w-3.5",
                  wsConnected ? "text-emerald-400 animate-pulse" : "text-slate-500"
                )}
              />
              <span className="text-slate-300 font-medium">Live Telemetry</span>
            </div>
            <span
              className={cn(
                "text-[10px] font-mono px-1.5 py-0.5 rounded",
                wsConnected
                  ? "bg-emerald-500/15 text-emerald-400"
                  : "bg-slate-800 text-slate-400"
              )}
            >
              {wsConnected ? "WS LIVE" : "POLLING"}
            </span>
          </div>

          {/* Active User / Role Switcher */}
          {user ? (
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-2.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-100 truncate">
                    {user.full_name}
                  </div>
                  <div className="text-[10px] text-slate-400 truncate font-mono">
                    {user.email}
                  </div>
                </div>
                <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25 shrink-0">
                  {user.role}
                </span>
              </div>

              {isDemoSession && (
                <div className="flex items-center gap-1 pt-1 border-t border-slate-800/80">
                  <span className="text-[10px] text-slate-500 mr-auto">Role:</span>
                  {(["admin", "analyst", "viewer"] as UserRole[]).map((r) => (
                    <button
                      key={r}
                      onClick={() => switchDemoRole(r)}
                      className={cn(
                        "text-[10px] px-1.5 py-0.5 rounded font-mono transition-colors cursor-pointer",
                        user.role === r
                          ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                          : "text-slate-400 hover:bg-slate-800"
                      )}
                    >
                      {r}
                    </button>
                  ))}
                </div>
              )}

              <button
                onClick={() => {
                  logout();
                  router.push("/login");
                }}
                className="w-full flex items-center justify-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 py-1.5 text-[11px] text-slate-400 hover:text-rose-300 hover:border-rose-500/30 transition-colors cursor-pointer"
              >
                <LogOut className="h-3 w-3" />
                Sign Out
              </button>
            </div>
          ) : (
            <Link
              href="/login"
              className="w-full flex items-center justify-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 py-2 text-xs font-semibold text-white transition-colors"
            >
              <LogIn className="h-3.5 w-3.5" />
              Sign In to SOC
            </Link>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Security Bar */}
        <header className="h-14 border-b border-slate-800/80 bg-[#070b14]/80 backdrop-blur-xl px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3 text-xs text-slate-400">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <span>
              ThreatScope Intelligence Engine{" "}
              <span className="text-slate-600">•</span>{" "}
              <span className="text-slate-300 font-medium">
                {NAV_ITEMS.find((n) => n.href === pathname)?.label || "SOC Workspace"}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-1.5 text-[11px] text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 px-2.5 py-1 rounded-full">
              Real Loghub + Threat Feeds ({user?.role || "analyst"})
            </span>
            <Link
              href="/alerts"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-white transition-colors"
            >
              <Bell className="h-3.5 w-3.5 text-rose-400" />
              Alert Queue
            </Link>
          </div>
        </header>

        {/* Live WebSocket Alert Toast */}
        {liveToast && (
          <div className="fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border border-rose-500/40 bg-[#0b1120]/95 p-3.5 shadow-2xl shadow-rose-500/20 backdrop-blur-xl animate-in fade-in slide-in-from-bottom-4">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0 mt-0.5 animate-pulse" />
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-rose-400">
                  Live SOC Alert • {liveToast.severity}
                </div>
                <div className="text-xs font-medium text-slate-100 mt-0.5">
                  {liveToast.title}
                </div>
              </div>
            </div>
          </div>
        )}

        <main className="flex-1 p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};

