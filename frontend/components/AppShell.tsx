"use client";

import React, { useEffect, useState, useCallback, useRef } from "react";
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
  Radio,
  Search,
  Sliders,
  BrainCircuit,
  BarChart3,
  Network,
  Grid3X3,
  HardDrive,
  ServerCog,
  FlaskConical,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";
import { apiFetch, getStoredToken, WS_BASE } from "@/lib/api";
import { cn, formatRelativeTime, severityBadgeClass } from "@/lib/utils";
import { AlertItem, DashboardOverview, Incident, IPIntelligence, SecurityEvent, UserRole } from "@/lib/types";
import { RoleBadge } from "@/components/Motion";
import { BrandLogo } from "@/components/BrandLogo";
import { PublicLandingPage } from "@/components/PublicLandingPage";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { useUiPreferences } from "@/lib/ui-preferences";
import { useToast } from "@/components/ToastProvider";

const NAV_ITEMS = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard, group: "OVERVIEW" },
  { href: "/live", label: "Live Monitoring", icon: Radio, group: "OVERVIEW" },
  { href: "/system-health", label: "System Health", icon: HeartPulse, group: "OVERVIEW" },
  { href: "/collectors", label: "Collectors", icon: ServerCog, group: "OVERVIEW" },
  { href: "/events", label: "Event Explorer", icon: Activity, group: "SECURITY OPERATIONS" },
  { href: "/alerts", label: "Alerts", icon: Bell, group: "SECURITY OPERATIONS" },
  { href: "/incidents", label: "Incidents", icon: Flame, group: "SECURITY OPERATIONS" },
  { href: "/assets", label: "Monitored Assets", icon: HardDrive, group: "SECURITY OPERATIONS" },
  { href: "/analyst", label: "AI SOC Analyst", icon: Bot, group: "ARTIFICIAL INTELLIGENCE", isAi: true },
  { href: "/ml", label: "ML Detection", icon: BrainCircuit, group: "ARTIFICIAL INTELLIGENCE", isAi: true },
  { href: "/ml-analytics", label: "Model Analytics", icon: BarChart3, group: "ARTIFICIAL INTELLIGENCE", isAi: true },
  { href: "/intel", label: "Threat Intelligence", icon: Globe2, group: "THREAT INTELLIGENCE" },
  { href: "/hunting", label: "Threat Hunting", icon: Network, group: "THREAT INTELLIGENCE" },
  { href: "/detection-lab", label: "Detection Lab", icon: FlaskConical, group: "THREAT INTELLIGENCE" },
  { href: "/mitre", label: "MITRE ATT&CK", icon: Grid3X3, group: "THREAT INTELLIGENCE" },
  { href: "/reports", label: "Security Reports", icon: FileBarChart2, group: "ADMINISTRATION" },
  { href: "/rules", label: "Detection Rules", icon: Sliders, group: "ADMINISTRATION" },
  { href: "/admin", label: "Users & Audit Logs", icon: Users, group: "ADMINISTRATION" },
  { href: "/settings", label: "Settings", icon: Settings, group: "ADMINISTRATION" },
];

const GROUPS = [
  "OVERVIEW",
  "SECURITY OPERATIONS",
  "ARTIFICIAL INTELLIGENCE",
  "THREAT INTELLIGENCE",
  "ADMINISTRATION",
];

interface SearchResults {
  events: SecurityEvent[];
  alerts: AlertItem[];
  incidents: Incident[];
  ips: IPIntelligence[];
}

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const pathname = usePathname();
  const router = useRouter();
  const { user, loading, authError, retrySession, isDemoSession, switchDemoRole, logout } = useAuth();
  const { theme, toggleTheme } = useUiPreferences();
  const { showToast } = useToast();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [openAlertsCount, setOpenAlertsCount] = useState<number>(0);
  const [recentAlerts, setRecentAlerts] = useState<AlertItem[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);

  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<SearchResults | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const publicRoutes = new Set(["/", "/login", "/about", "/architecture"]);
    if (!loading && !user && !publicRoutes.has(pathname)) {
      router.replace("/login");
    }
  }, [loading, user, pathname, router]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchRef.current?.focus();
      }
      if (e.key === "Escape") {
        setSearchOpen(false);
        setNotifOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!user || !searchQuery.trim()) {
      return;
    }
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const res = await apiFetch<SearchResults>(
          `/api/search?q=${encodeURIComponent(searchQuery.trim())}`
        );
        if (!cancelled) {
          setSearchResults(res);
          setSearchOpen(true);
        }
      } catch {
        // ignore transient search errors
      }
    }, 220);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [searchQuery, user]);

  const fetchBadgeMetrics = useCallback(async () => {
    if (!user || pathname === "/login") return;
    try {
      const [ov, al] = await Promise.all([
        apiFetch<DashboardOverview>("/api/dashboard/overview?hours=24"),
        apiFetch<AlertItem[]>("/api/alerts?status=open&limit=6"),
      ]);
      setOpenAlertsCount(ov.kpis.open_alerts);
      setRecentAlerts(al);
    } catch {
      // ignore transient errors in header badge polling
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

  if (pathname === "/login" || pathname === "/about" || pathname === "/architecture") {
    return <>{children}</>;
  }

  if (!loading && !user && pathname === "/") {
    return <PublicLandingPage />;
  }

  if (loading || !user) {
    return (
      <div className="min-h-screen bg-[var(--bg-canvas)] ts-command-bg flex items-center justify-center p-6">
        <div className="ts-glass rounded-2xl px-6 py-5 max-w-md w-full space-y-3 animate-fade-up">
          <div className="flex items-center gap-3.5">
            <div className="h-10 w-10 rounded-xl bg-[#0B1120] border border-[#243247] flex items-center justify-center text-[#00D9FF] shrink-0">
              <ShieldAlert className={loading ? "h-5 w-5 animate-pulse" : "h-5 w-5"} />
            </div>
            <div className="min-w-0">
              <div className="font-display text-sm font-bold text-[var(--text-primary)]">
                ThreatScope 3.0
              </div>
              <div className="text-xs text-[var(--text-secondary)]">
                {loading
                  ? "Authenticating SOC session..."
                  : authError
                  ? "Session verification interrupted."
                  : "Redirecting to role login..."}
              </div>
            </div>
          </div>

          {authError && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200 space-y-2">
              <div>{authError}</div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={retrySession}
                  className="px-2.5 py-1 rounded-lg bg-[#00D9FF]/15 text-[#00D9FF] border border-[#00D9FF]/35 font-medium cursor-pointer"
                >
                  Retry Session
                </button>
                <Link
                  href="/login"
                  className="px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-[var(--border-default)] font-medium"
                >
                  Sign In
                </Link>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  const currentLabel =
    NAV_ITEMS.find((n) => n.href === pathname)?.label || "SOC Command Center";

  const renderSidebarBody = (isMobile = false) => (
    <div className="flex flex-col justify-between h-full">
      <div className="overflow-y-auto">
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
      <aside
        className={cn(
          "hidden lg:flex shrink-0 bg-[var(--bg-sidebar)] border-r border-[var(--border-default)] flex-col sticky top-0 h-screen transition-all duration-200",
          collapsed ? "w-[74px]" : "w-64"
        )}
      >
        {renderSidebarBody(false)}
      </aside>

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

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-[var(--glass-border)] bg-[var(--glass-bg)] backdrop-blur-md px-4 sm:px-6 flex items-center justify-between gap-3 sticky top-0 z-30">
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
            <span className="hidden md:inline font-medium">ThreatScope 3.0</span>
            {isDemoSession && (
              <span
                title="Isolated demonstration session — not for production telemetry"
                className="px-2 py-0.5 rounded-md bg-amber-500/15 border border-amber-500/40 text-[var(--status-warning)] font-mono text-[10px] font-semibold uppercase tracking-wider shrink-0"
              >
                DEMO
              </span>
            )}
            <span className="hidden md:inline text-[var(--text-muted)]">/</span>
            <span className="font-display font-semibold text-[var(--text-primary)] truncate">
              {currentLabel}
            </span>
          </div>

          {/* Global Search */}
          <div className="relative flex-1 max-w-md hidden sm:block">
            <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-2.5" />
            <input
              ref={searchRef}
              value={searchQuery}
              onFocus={() => {
                if (searchResults && searchQuery.trim()) setSearchOpen(true);
              }}
              onChange={(e) => {
                const v = e.target.value;
                setSearchQuery(v);
                if (!v.trim()) {
                  setSearchOpen(false);
                  setSearchResults(null);
                }
              }}
              placeholder="Search IPs, events, incidents, alerts... (Ctrl+K)"
              className="ts-input w-full rounded-xl pl-8 pr-3 py-1.5 text-xs"
            />
            {searchOpen && searchResults && searchQuery.trim() && (
              <div className="absolute left-0 right-0 mt-2 ts-card p-3 shadow-2xl z-40 max-h-96 overflow-y-auto space-y-3 animate-fade-up">
                <div className="flex items-center justify-between text-[10px] font-mono text-[var(--text-muted)] uppercase">
                  <span>Global Search Results</span>
                  <button
                    type="button"
                    onClick={() => setSearchOpen(false)}
                    className="hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    Close
                  </button>
                </div>

                {searchResults.ips.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-mono text-[#00D9FF]">IP INDICATORS</div>
                    {searchResults.ips.map((ip) => (
                      <Link
                        key={ip.id}
                        href={`/intel?ip=${encodeURIComponent(ip.ip_address)}`}
                        onClick={() => setSearchOpen(false)}
                        className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
                      >
                        <span className="font-mono text-[#00D9FF]">{ip.ip_address}</span>
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          {ip.threat_category} ({ip.reputation_score}/100)
                        </span>
                      </Link>
                    ))}
                  </div>
                )}

                {searchResults.incidents.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-mono text-[#EF4444]">INCIDENTS</div>
                    {searchResults.incidents.map((inc) => (
                      <Link
                        key={inc.id}
                        href={`/incidents/${inc.id}`}
                        onClick={() => setSearchOpen(false)}
                        className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
                      >
                        <span className="truncate text-[var(--text-primary)]">
                          <span className="font-mono text-[#00D9FF] mr-1.5">{inc.incident_code}</span>
                          {inc.title}
                        </span>
                        <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${severityBadgeClass(inc.severity)}`}>
                          {inc.severity}
                        </span>
                      </Link>
                    ))}
                  </div>
                )}

                {searchResults.events.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] font-mono text-[#3B82F6]">RECENT EVENTS</div>
                    {searchResults.events.map((ev) => (
                      <Link
                        key={ev.id}
                        href="/live"
                        onClick={() => setSearchOpen(false)}
                        className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
                      >
                        <span className="truncate text-[var(--text-secondary)]">
                          <span className="font-mono text-[#00D9FF] mr-1.5">{ev.source_ip}</span>
                          {ev.event_type} ({ev.endpoint})
                        </span>
                        <span className="font-mono text-[10px] text-[var(--text-muted)]">
                          {formatRelativeTime(ev.timestamp)}
                        </span>
                      </Link>
                    ))}
                  </div>
                )}

                {searchResults.ips.length === 0 &&
                  searchResults.incidents.length === 0 &&
                  searchResults.events.length === 0 &&
                  searchResults.alerts.length === 0 && (
                    <div className="text-xs text-[var(--text-muted)] py-3 text-center">
                      No telemetry matching &ldquo;{searchQuery}&rdquo;.
                    </div>
                  )}
              </div>
            )}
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

            <div className="hidden xl:flex items-center gap-2 rounded-lg bg-[var(--bg-inset)] border border-[var(--border-default)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)]">
              <span>Role:</span>
              <RoleBadge role={user.role} />
            </div>

            {/* Notification Center Dropdown */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] hover:border-[var(--border-strong)] px-3 py-1.5 text-xs text-[var(--text-primary)] transition-colors cursor-pointer"
              >
                <Bell className="h-3.5 w-3.5 text-[#EF4444]" />
                <span className="hidden sm:inline">Alerts</span>
                {openAlertsCount > 0 && (
                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#EF4444]/15 text-red-400 border border-[#EF4444]/35">
                    {openAlertsCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 ts-card p-3.5 shadow-2xl z-40 space-y-2.5 animate-fade-up">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-mono uppercase text-[var(--text-muted)]">
                      Active Alert Notifications
                    </span>
                    <Link
                      href="/alerts"
                      onClick={() => setNotifOpen(false)}
                      className="text-[11px] text-[#00D9FF] hover:underline"
                    >
                      Open Queue →
                    </Link>
                  </div>
                  {recentAlerts.length === 0 ? (
                    <div className="text-xs text-[var(--text-muted)] py-4 text-center">
                      No open alerts awaiting triage.
                    </div>
                  ) : (
                    <div className="space-y-1.5 max-h-72 overflow-y-auto">
                      {recentAlerts.map((al) => (
                        <Link
                          key={al.id}
                          href="/alerts"
                          onClick={() => setNotifOpen(false)}
                          className="block ts-inset rounded-xl p-2.5 hover:border-[#3B82F6]/40 transition-colors"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className={`text-[9px] font-mono uppercase px-1.5 py-0.5 rounded border ${severityBadgeClass(al.severity)}`}>
                              {al.severity}
                            </span>
                            <span className="text-[10px] font-mono text-[var(--text-muted)]">
                              {formatRelativeTime(al.created_at)}
                            </span>
                          </div>
                          <div className="text-xs font-medium text-[var(--text-primary)] mt-1 truncate">
                            {al.title}
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};
