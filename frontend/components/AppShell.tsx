"use client";

import React, { useEffect, useState, useCallback } from "react";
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
  ShieldCheck,
  Bot,
  Wifi,
  RefreshCw,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { apiFetch, getStoredToken, WS_BASE } from "@/lib/api";
import { cn } from "@/lib/utils";
import { DashboardOverview, UserRole } from "@/lib/types";
import { RoleBadge } from "@/components/Motion";
import { useAutoRefresh } from "@/lib/use-auto-refresh";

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

const GROUPS = ["Operations", "Intelligence", "Response", "AI Copilot", "Governance"];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, isDemoSession, switchDemoRole, logout } = useAuth();
  const [wsConnected, setWsConnected] = useState(false);
  const [openAlertsCount, setOpenAlertsCount] = useState<number>(0);
  const [liveToast, setLiveToast] = useState<{ title: string; severity: string } | null>(null);

  // Redirect unauthenticated users to the role-based login portal
  useEffect(() => {
    if (!loading && !user && pathname !== "/login") {
      router.replace("/login");
    }
  }, [loading, user, pathname, router]);

  // Global background alert counter refresh
  const fetchBadgeMetrics = useCallback(async () => {
    if (!user || pathname === "/login") return;
    try {
      const ov = await apiFetch<DashboardOverview>("/api/dashboard/overview?hours=24");
      setOpenAlertsCount(ov.kpis.open_alerts);
    } catch {
      // ignore transient network errors in header counter
    }
  }, [user, pathname]);

  const { intervalMs, isSyncing } = useAutoRefresh(fetchBadgeMetrics, {
    defaultIntervalMs: 10000,
    wsTypes: ["alert", "alert_update", "security_event"],
    enabled: Boolean(user) && pathname !== "/login",
  });

  // WebSocket live stream (when WS_BASE is available)
  useEffect(() => {
    if (pathname === "/login" || !WS_BASE || !user) return;
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      try {
        const token = getStoredToken();
        if (!token) {
          setWsConnected(false);
          return;
        }
        ws = new WebSocket(`${WS_BASE}/ws/feed?token=${encodeURIComponent(token)}`);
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
  }, [pathname, user]);

  if (pathname === "/login") {
    return <>{children}</>;
  }

  if (loading || !user) {
    return (
      <div className="min-h-screen bg-[#090d16] flex items-center justify-center p-6">
        <div className="soc-card px-6 py-5 flex items-center gap-3 animate-fade-up">
          <div className="h-9 w-9 rounded-xl bg-blue-600 flex items-center justify-center text-white">
            <ShieldAlert className="h-5 w-5 animate-pulse" />
          </div>
          <div>
            <div className="text-sm font-semibold text-white">ThreatScope SOC</div>
            <div className="text-xs text-slate-400">
              {loading ? "Verifying role session..." : "Redirecting to role login..."}
            </div>
          </div>
        </div>
      </div>
    );
  }

  const currentLabel =
    NAV_ITEMS.find((n) => n.href === pathname)?.label || "SOC Workspace";

  return (
    <div className="min-h-screen flex bg-[#090d16] text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 bg-[#0d1320] border-r border-[#1e293b] flex flex-col justify-between sticky top-0 h-screen">
        <div className="overflow-y-auto">
          {/* Brand Header */}
          <div className="h-16 px-5 border-b border-[#1e293b] flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-blue-600 flex items-center justify-center text-white shrink-0 shadow-sm">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="font-bold text-sm tracking-tight text-white flex items-center gap-1.5">
                ThreatScope
                <span className="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded bg-[#162238] text-blue-300 border border-blue-500/30">
                  SOC
                </span>
              </div>
              <div className="text-[10px] text-slate-500 truncate">
                Security Operations Center
              </div>
            </div>
          </div>

          {/* Navigation */}
          <nav className="p-3 space-y-4">
            {GROUPS.map((group) => {
              const items = NAV_ITEMS.filter((i) => i.group === group);
              return (
                <div key={group}>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 px-3 mb-1.5">
                    {group}
                  </div>
                  <div className="space-y-0.5">
                    {items.map((item) => {
                      const Icon = item.icon;
                      const active =
                        pathname === item.href ||
                        (item.href !== "/" && pathname.startsWith(item.href));
                      return (
                        <Link
                          key={item.href}
                          href={item.href}
                          className={cn(
                            "flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all duration-150",
                            active
                              ? "bg-[#162238] text-blue-300 border-l-2 border-blue-500"
                              : "text-slate-400 hover:text-slate-100 hover:bg-[#141c2e] border-l-2 border-transparent"
                          )}
                        >
                          <span className="flex items-center gap-2.5 truncate">
                            <Icon
                              className={cn(
                                "h-4 w-4 shrink-0 transition-colors",
                                active ? "text-blue-400" : "text-slate-500"
                              )}
                            />
                            <span className="truncate">{item.label}</span>
                          </span>
                          {item.href === "/alerts" && openAlertsCount > 0 && (
                            <span className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded-md bg-[#2a1219] text-red-400 border border-red-500/35">
                              {openAlertsCount}
                            </span>
                          )}
                          {item.href === "/admin" && user.role !== "admin" && (
                            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#151e2e] text-slate-400 border border-slate-700">
                              RO
                            </span>
                          )}
                        </Link>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </nav>
        </div>

        {/* Bottom Status & User Role Card */}
        <div className="p-3 border-t border-[#1e293b] space-y-2.5 bg-[#0d1320]">
          {/* Telemetry Feed Indicator */}
          <div className="rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 flex items-center justify-between">
            <div className="flex items-center gap-2 text-[11px]">
              {wsConnected ? (
                <Wifi className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <RefreshCw
                  className={cn(
                    "h-3.5 w-3.5 text-emerald-400",
                    isSyncing && "animate-spin"
                  )}
                />
              )}
              <span className="text-slate-300 font-medium">Auto-Fetch</span>
            </div>
            <span
              className={cn(
                "text-[10px] font-mono px-1.5 py-0.5 rounded border",
                wsConnected || intervalMs > 0
                  ? "bg-[#0e2620] text-emerald-400 border-emerald-500/30"
                  : "bg-[#151e2e] text-slate-400 border-slate-700"
              )}
            >
              {wsConnected
                ? "WS + AUTO"
                : intervalMs > 0
                ? `${Math.round(intervalMs / 1000)}S LIVE`
                : "PAUSED"}
            </span>
          </div>

          {/* Authenticated User + Role Card */}
          <div className="rounded-xl border border-[#1e293b] bg-[#121a2a] p-3 space-y-2.5">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-semibold text-white truncate">
                  {user.full_name}
                </div>
                <div className="text-[10px] font-mono text-slate-400 truncate">
                  {user.email}
                </div>
              </div>
              <RoleBadge role={user.role} />
            </div>

            {isDemoSession && (
              <div className="flex items-center gap-1 pt-2 border-t border-[#1e293b]">
                <span className="text-[10px] text-slate-500 mr-auto">Switch:</span>
                {(["admin", "analyst", "viewer"] as UserRole[]).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => switchDemoRole(r)}
                    className={cn(
                      "text-[10px] px-1.5 py-0.5 rounded font-mono transition-colors cursor-pointer",
                      user.role === r
                        ? "bg-blue-600 text-white"
                        : "text-slate-400 hover:text-white hover:bg-[#1a2438]"
                    )}
                  >
                    {r}
                  </button>
                ))}
              </div>
            )}

            <button
              type="button"
              onClick={() => {
                logout();
                router.push("/login");
              }}
              className="w-full flex items-center justify-center gap-1.5 rounded-lg border border-[#1e293b] bg-[#0b101b] hover:border-red-500/40 hover:text-red-300 py-1.5 text-[11px] text-slate-300 transition-colors cursor-pointer"
            >
              <LogOut className="h-3 w-3" />
              Switch Role / Sign Out
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Security Bar */}
        <header className="h-14 border-b border-[#1e293b] bg-[#0d1320] px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-2.5 text-xs text-slate-400">
            <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
            <span>ThreatScope Engine</span>
            <span className="text-slate-600">/</span>
            <span className="font-semibold text-slate-100">{currentLabel}</span>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="hidden md:flex items-center gap-2 rounded-lg bg-[#0b101b] border border-[#1e293b] px-2.5 py-1 text-[11px] text-slate-300">
              <span>Role:</span>
              <RoleBadge role={user.role} />
            </div>

            <Link
              href="/alerts"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#1e293b] bg-[#121a2a] hover:border-[#334155] px-3 py-1.5 text-xs text-slate-200 transition-colors"
            >
              <Bell className="h-3.5 w-3.5 text-red-400" />
              <span>Alert Queue</span>
              {openAlertsCount > 0 && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#2a1219] text-red-400 border border-red-500/35">
                  {openAlertsCount}
                </span>
              )}
            </Link>
          </div>
        </header>

        {/* Live WebSocket Alert Toast */}
        {liveToast && (
          <div className="fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border border-red-500/40 bg-[#121a2a] p-4 shadow-2xl animate-slide-in">
            <div className="flex items-start gap-2.5">
              <div className="h-7 w-7 rounded-lg bg-[#2a1219] border border-red-500/35 flex items-center justify-center shrink-0">
                <ShieldAlert className="h-4 w-4 text-red-400" />
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider text-red-400">
                  Live SOC Alert · {liveToast.severity}
                </div>
                <div className="text-xs font-semibold text-white mt-0.5">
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
