"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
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
  HeartPulse,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  X,
  Sun,
  Moon,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { apiFetch, getStoredToken, WS_BASE } from "@/lib/api";
import { cn } from "@/lib/utils";
import { DashboardOverview, UserRole } from "@/lib/types";
import { RoleBadge } from "@/components/Motion";
import { BrandLogo } from "@/components/BrandLogo";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { useUiPreferences } from "@/lib/ui-preferences";
import { useToast } from "@/components/ToastProvider";

const NAV_ITEMS = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard, group: "OVERVIEW" },
  { href: "/system-health", label: "System Health", icon: HeartPulse, group: "OVERVIEW" },
  { href: "/events", label: "Event Explorer", icon: Activity, group: "SECURITY OPERATIONS" },
  { href: "/alerts", label: "Alerts", icon: Bell, group: "SECURITY OPERATIONS" },
  { href: "/incidents", label: "Incidents", icon: Flame, group: "SECURITY OPERATIONS" },
  { href: "/analyst", label: "AI SOC Analyst", icon: Bot, group: "ARTIFICIAL INTELLIGENCE", isAi: true },
  { href: "/intel", label: "Threat Intelligence", icon: Globe2, group: "THREAT INTELLIGENCE" },
  { href: "/reports", label: "Security Reports", icon: FileBarChart2, group: "ADMINISTRATION" },
  { href: "/admin", label: "Users & Rules", icon: Users, group: "ADMINISTRATION" },
  { href: "/settings", label: "Settings", icon: Settings, group: "ADMINISTRATION" },
];

const GROUPS = [
  "OVERVIEW",
  "SECURITY OPERATIONS",
  "ARTIFICIAL INTELLIGENCE",
  "THREAT INTELLIGENCE",
  "ADMINISTRATION",
];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, isDemoSession, switchDemoRole, logout } = useAuth();
  const { theme, toggleTheme } = useUiPreferences();
  const { showToast } = useToast();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [openAlertsCount, setOpenAlertsCount] = useState<number>(0);

  useEffect(() => {
    if (!loading && !user && pathname !== "/login") {
      router.replace("/login");
    }
  }, [loading, user, pathname, router]);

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
              showToast(`Live Alert (${String(msg.data.severity || "high").toUpperCase()})`, {
                message: msg.data.title,
                tone: msg.data.severity === "critical" ? "error" : "warning",
              });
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
  }, [pathname, user, showToast]);

  if (pathname === "/login") {
    return <>{children}</>;
  }

  if (loading || !user) {
    return (
      <div className="min-h-screen bg-[var(--bg-canvas)] ts-command-bg flex items-center justify-center p-6">
        <div className="ts-card px-6 py-5 flex items-center gap-3.5 animate-fade-up">
          <div className="h-10 w-10 rounded-xl bg-[#0B1120] border border-[#243247] flex items-center justify-center text-[#00D9FF]">
            <ShieldAlert className="h-5 w-5 animate-pulse" />
          </div>
          <div>
            <div className="font-display text-sm font-bold text-[var(--text-primary)]">
              ThreatScope 2.0
            </div>
            <div className="text-xs text-[var(--text-secondary)]">
              {loading ? "Authenticating SOC session..." : "Redirecting to role login..."}
            </div>
          </div>
        </div>
      </div>
    );
  }

  const currentLabel =
    NAV_ITEMS.find((n) => n.href === pathname)?.label || "SOC Command Center";

  const renderSidebarBody = (isMobile = false) => (
    <div className="flex flex-col justify-between h-full">
      <div className="overflow-y-auto">
        {/* Brand Header */}
        <div className="h-16 px-4 border-b border-[var(--border-default)] flex items-center justify-between gap-2">
          <Link href="/" onClick={() => setMobileOpen(false)}>
            <BrandLogo compact={collapsed && !isMobile} />
          </Link>
          {!isMobile ? (
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"
            >
              {collapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        {/* Navigation Groups */}
        <nav className="p-2.5 space-y-4">
          {GROUPS.map((group) => {
            const items = NAV_ITEMS.filter((i) => i.group === group);
            return (
              <div key={group}>
                {(!collapsed || isMobile) && (
                  <div
                    className={cn(
                      "text-[10px] font-mono font-semibold uppercase tracking-wider px-3 mb-1.5",
                      group === "ARTIFICIAL INTELLIGENCE"
                        ? "text-[#C084FC]"
                        : "text-[var(--text-muted)]"
                    )}
                  >
                    {group}
                  </div>
                )}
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
                        onClick={() => setMobileOpen(false)}
                        title={collapsed && !isMobile ? item.label : undefined}
                        className={cn(
                          "relative group flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium transition-colors",
                          active
                            ? item.isAi
                              ? "text-[#C084FC]"
                              : "text-[#00D9FF]"
                            : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
                        )}
                      >
                        {active && (
                          <motion.span
                            layoutId={isMobile ? "nav-active-mobile" : "nav-active-desktop"}
                            transition={{ type: "spring", stiffness: 380, damping: 32 }}
                            className={cn(
                              "absolute inset-0 rounded-xl border",
                              item.isAi
                                ? "bg-[#8B5CF6]/15 border-[#8B5CF6]/35"
                                : "bg-[#00D9FF]/10 border-[#00D9FF]/30"
                            )}
                          />
                        )}
                        <span className="relative z-10 flex items-center gap-2.5 truncate">
                          <Icon
                            className={cn(
                              "h-4 w-4 shrink-0 transition-transform duration-150 group-hover:scale-105",
                              active
                                ? item.isAi
                                  ? "text-[#C084FC]"
                                  : "text-[#00D9FF]"
                                : "text-[var(--text-muted)] group-hover:text-[var(--text-primary)]"
                            )}
                          />
                          {(!collapsed || isMobile) && (
                            <span className="truncate">{item.label}</span>
                          )}
                        </span>
                        {(!collapsed || isMobile) &&
                          item.href === "/alerts" &&
                          openAlertsCount > 0 && (
                            <span className="relative z-10 text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-[#EF4444]/15 text-red-400 border border-[#EF4444]/35">
                              {openAlertsCount}
                            </span>
                          )}
                        {(!collapsed || isMobile) &&
                          item.href === "/admin" &&
                          user.role !== "admin" && (
                            <span className="relative z-10 text-[9px] font-mono px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--text-muted)] border border-[var(--border-default)]">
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
      <div className="p-2.5 border-t border-[var(--border-default)] space-y-2">
        {(!collapsed || isMobile) && (
          <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-inset)] px-3 py-2 flex items-center justify-between">
            <div className="flex items-center gap-2 text-[11px]">
              {wsConnected ? (
                <Wifi className="h-3.5 w-3.5 text-[#10B981]" />
              ) : (
                <RefreshCw
                  className={cn(
                    "h-3.5 w-3.5 text-[#10B981]",
                    isSyncing && "animate-spin"
                  )}
                />
              )}
              <span className="text-[var(--text-secondary)] font-medium">Telemetry</span>
            </div>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#10B981]/15 text-emerald-400 border border-[#10B981]/30">
              {wsConnected
                ? "WS + AUTO"
                : intervalMs > 0
                ? `${Math.round(intervalMs / 1000)}S LIVE`
                : "PAUSED"}
            </span>
          </div>
        )}

        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-card)] p-2.5 space-y-2">
          <div className="flex items-start justify-between gap-2">
            {(!collapsed || isMobile) && (
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
                  {user.full_name}
                </div>
                <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                  {user.email}
                </div>
              </div>
            )}
            <RoleBadge role={user.role} />
          </div>

          {isDemoSession && (!collapsed || isMobile) && (
            <div className="flex items-center gap-1 pt-2 border-t border-[var(--border-default)]">
              <span className="text-[10px] text-[var(--text-muted)] mr-auto">Role:</span>
              {(["admin", "analyst", "viewer"] as UserRole[]).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => switchDemoRole(r)}
                  className={cn(
                    "text-[10px] px-1.5 py-0.5 rounded font-mono transition-colors cursor-pointer",
                    user.role === r
                      ? "bg-[#3B82F6] text-white"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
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
            title="Switch Role / Sign Out"
            className="w-full flex items-center justify-center gap-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] hover:border-[#EF4444]/40 hover:text-red-300 py-1.5 text-[11px] text-[var(--text-secondary)] transition-colors cursor-pointer"
          >
            <LogOut className="h-3 w-3 shrink-0" />
            {(!collapsed || isMobile) && <span>Switch Role / Sign Out</span>}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[var(--bg-canvas)] text-[var(--text-primary)] ts-command-bg">
      {/* Desktop Sidebar */}
      <aside
        className={cn(
          "hidden lg:flex shrink-0 bg-[var(--bg-sidebar)] border-r border-[var(--border-default)] flex-col sticky top-0 h-screen transition-all duration-200",
          collapsed ? "w-[74px]" : "w-64"
        )}
      >
        {renderSidebarBody(false)}
      </aside>

      {/* Mobile Drawer Sidebar */}
      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm lg:hidden"
            onClick={(e) => {
              if (e.target === e.currentTarget) setMobileOpen(false);
            }}
          >
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ type: "spring", stiffness: 320, damping: 32 }}
              className="w-64 h-full bg-[var(--bg-sidebar)] border-r border-[var(--border-default)]"
            >
              {renderSidebarBody(true)}
            </motion.aside>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-[var(--border-default)] bg-[var(--bg-secondary)]/90 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 rounded-lg border border-[var(--border-default)] text-[var(--text-primary)] cursor-pointer"
              aria-label="Open menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <ShieldCheck className="h-4 w-4 text-[#10B981] shrink-0" />
            <span className="hidden sm:inline">ThreatScope 2.0</span>
            <span className="hidden sm:inline text-[var(--text-muted)]">/</span>
            <span className="font-display font-semibold text-[var(--text-primary)] truncate">
              {currentLabel}
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="p-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
            >
              {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>

            <div className="hidden md:flex items-center gap-2 rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)]">
              <span>Role:</span>
              <RoleBadge role={user.role} />
            </div>

            <Link
              href="/alerts"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] hover:border-[var(--border-strong)] px-3 py-1.5 text-xs text-[var(--text-primary)] transition-colors"
            >
              <Bell className="h-3.5 w-3.5 text-[#EF4444]" />
              <span className="hidden sm:inline">Alert Queue</span>
              {openAlertsCount > 0 && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#EF4444]/15 text-red-400 border border-[#EF4444]/35">
                  {openAlertsCount}
                </span>
              )}
            </Link>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};
