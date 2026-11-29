"use client";

import React, { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import {
  ShieldAlert,
  Shield,
  Eye,
  Lock,
  Mail,
  User as UserIcon,
  Check,
  EyeOff,
  ArrowRight,
  Activity,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { UserRole } from "@/lib/types";
import { cn } from "@/lib/utils";

interface RoleSpec {
  role: UserRole;
  title: string;
  subtitle: string;
  email: string;
  password: string;
  badgeCls: string;
  activeCardCls: string;
  icon: React.ElementType;
  permissions: string[];
}

const ROLE_SPECS: RoleSpec[] = [
  {
    role: "admin",
    title: "SOC Administrator",
    subtitle: "Full platform & RBAC governance",
    email: "admin@threatscope.io",
    password: "ThreatAdmin!2026",
    badgeCls: "bg-[#251c3d] text-violet-300 border-violet-500/40",
    activeCardCls: "border-violet-500 bg-[#18162b]",
    icon: ShieldAlert,
    permissions: [
      "Provision & manage SOC user accounts",
      "Toggle & tune detection rules",
      "Full incident response & AI approval",
    ],
  },
  {
    role: "analyst",
    title: "SOC Analyst",
    subtitle: "Tier-2 investigation & response",
    email: "analyst@threatscope.io",
    password: "SocAnalyst!2026",
    badgeCls: "bg-[#112442] text-blue-300 border-blue-500/40",
    activeCardCls: "border-blue-500 bg-[#101c33]",
    icon: Shield,
    permissions: [
      "Ingest logs & trigger live detections",
      "Triage alerts & escalate incidents",
      "Run AI Security Analyst investigations",
    ],
  },
  {
    role: "viewer",
    title: "Security Viewer",
    subtitle: "Read-only audit & executive telemetry",
    email: "viewer@threatscope.io",
    password: "SecViewer!2026",
    badgeCls: "bg-[#0e2620] text-emerald-300 border-emerald-500/40",
    activeCardCls: "border-emerald-500 bg-[#0d1f1d]",
    icon: Eye,
    permissions: [
      "View live dashboards & event logs",
      "Inspect IP intelligence & incidents",
      "Export compliance & executive reports",
    ],
  },
];

export default function LoginPage() {
  const router = useRouter();
  const { user, login, register, switchDemoRole } = useAuth();

  const [mode, setMode] = useState<"login" | "register">("login");
  const [selectedRole, setSelectedRole] = useState<UserRole>("analyst");
  const [enforceRole, setEnforceRole] = useState<boolean>(true);
  const [email, setEmail] = useState("analyst@threatscope.io");
  const [password, setPassword] = useState("SocAnalyst!2026");
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState("");
  const [registerRole, setRegisterRole] = useState<"analyst" | "viewer">("analyst");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [quickLoading, setQuickLoading] = useState<UserRole | null>(null);
  const [demoAuthEnabled, setDemoAuthEnabled] = useState<boolean>(true);

  useEffect(() => {
    apiFetch<{ enable_demo_auth: boolean }>("/api/auth/capabilities")
      .then((res) => setDemoAuthEnabled(Boolean(res.enable_demo_auth)))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (user) {
      router.replace("/");
    }
  }, [user, router]);

  const handleSelectRoleCard = (spec: RoleSpec) => {
    setSelectedRole(spec.role);
    setEmail(spec.email);
    setPassword(spec.password);
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      if (mode === "login") {
        await login(email, password, enforceRole ? selectedRole : undefined);
      } else {
        await register(email, fullName, password, registerRole);
      }
      router.push("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickRoleEnter = async (role: UserRole) => {
    setQuickLoading(role);
    setError(null);
    try {
      await switchDemoRole(role);
      router.push("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setQuickLoading(null);
    }
  };

  const activeSpec = ROLE_SPECS.find((r) => r.role === selectedRole) || ROLE_SPECS[1];

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch animate-fade-up">
        {/* Left Column: Platform & Role-Based Access Cards */}
        <div className="lg:col-span-7 soc-card p-6 sm:p-7 flex flex-col justify-between gap-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="h-10 w-10 rounded-xl bg-blue-600 flex items-center justify-center text-white shadow-sm">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <div className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
                    ThreatScope
                    <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-[#162238] text-blue-300 border border-blue-500/30">
                      RBAC SOC
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">
                    AI-Assisted Security Operations &amp; Threat Intelligence
                  </p>
                </div>
              </div>

              <span className="hidden sm:inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded-full bg-[#0e2620] text-emerald-400 border border-emerald-500/30">
                <Activity className="h-3 w-3" />
                Live Telemetry Ready
              </span>
            </div>

            <div className="pt-2">
              <h2 className="text-sm font-semibold text-slate-200">
                Select Access Role
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Choose a role to preview permissions and populate sign-in credentials, or enter directly below.
              </p>
            </div>

            <div className="space-y-3">
              {ROLE_SPECS.map((spec, idx) => {
                const Icon = spec.icon;
                const isSelected = selectedRole === spec.role;
                return (
                  <div
                    key={spec.role}
                    onClick={() => handleSelectRoleCard(spec)}
                    className={cn(
                      "rounded-xl border p-4 cursor-pointer transition-all duration-200 animate-fade-up",
                      idx === 0 ? "delay-1" : idx === 1 ? "delay-2" : "delay-3",
                      isSelected
                        ? spec.activeCardCls
                        : "border-[#1e293b] bg-[#0b101b] hover:border-[#334155]"
                    )}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-3">
                        <div
                          className={cn(
                            "h-9 w-9 rounded-lg border flex items-center justify-center shrink-0 mt-0.5",
                            spec.badgeCls
                          )}
                        >
                          <Icon className="h-4 w-4" />
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-semibold text-white">
                              {spec.title}
                            </span>
                            <span
                              className={cn(
                                "text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border",
                                spec.badgeCls
                              )}
                            >
                              {spec.role}
                            </span>
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {spec.subtitle} ·{" "}
                            <span className="font-mono text-slate-300">{spec.email}</span>
                          </div>
                          <ul className="mt-2.5 grid grid-cols-1 sm:grid-cols-3 gap-1.5">
                            {spec.permissions.map((perm) => (
                              <li
                                key={perm}
                                className="flex items-start gap-1.5 text-[11px] text-slate-300"
                              >
                                <Check className="h-3 w-3 text-emerald-400 shrink-0 mt-0.5" />
                                <span>{perm}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="pt-3 border-t border-[#1e293b] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <span>Backend-enforced JWT + Argon2 + RBAC audit logging</span>
            <span className="font-mono text-slate-500">Loghub + Live Feeds</span>
          </div>
        </div>

        {/* Right Column: Authentication Form */}
        <div className="lg:col-span-5 soc-card p-6 sm:p-7 flex flex-col justify-between space-y-5 animate-fade-up delay-2">
          <div className="space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-lg font-bold text-white">
                  {mode === "login" ? "Role-Based Sign In" : "Create SOC Account"}
                </h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  {mode === "login"
                    ? `Signing in as ${activeSpec.title}`
                    : "Register a new Analyst or Viewer account"}
                </p>
              </div>
              {mode === "login" && (
                <span
                  className={cn(
                    "text-[10px] font-mono uppercase px-2 py-1 rounded-md border",
                    activeSpec.badgeCls
                  )}
                >
                  {selectedRole}
                </span>
              )}
            </div>

            {/* Mode Switcher */}
            <div className="grid grid-cols-2 rounded-xl bg-[#0b101b] border border-[#1e293b] p-1 text-xs">
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
                className={cn(
                  "py-2 rounded-lg font-semibold transition-colors cursor-pointer",
                  mode === "login"
                    ? "bg-blue-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("register");
                  setError(null);
                }}
                className={cn(
                  "py-2 rounded-lg font-semibold transition-colors cursor-pointer",
                  mode === "register"
                    ? "bg-blue-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                Register
              </button>
            </div>

            {error && (
              <div className="rounded-xl border border-red-500/40 bg-[#2a1219] px-3.5 py-2.5 text-xs text-red-300 animate-fade-up">
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4 text-xs">
              {mode === "register" && (
                <div>
                  <label className="text-slate-300 font-medium block mb-1.5">
                    Full Name
                  </label>
                  <div className="relative">
                    <UserIcon className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] pl-9 pr-3 py-2.5 text-slate-100 focus:border-blue-500 focus:outline-none transition-colors"
                    />
                  </div>
                </div>
              )}

              <div>
                <label className="text-slate-300 font-medium block mb-1.5">
                  Work Email
                </label>
                <div className="relative">
                  <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    required
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] pl-9 pr-3 py-2.5 font-mono text-slate-100 focus:border-blue-500 focus:outline-none transition-colors"
                  />
                </div>
              </div>

              <div>
                <label className="text-slate-300 font-medium block mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    required
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] pl-9 pr-9 py-2.5 text-slate-100 focus:border-blue-500 focus:outline-none transition-colors"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-3 top-2.5 text-slate-500 hover:text-slate-300 cursor-pointer"
                    aria-label="Toggle password visibility"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              {mode === "login" ? (
                <label className="flex items-center gap-2 text-[11px] text-slate-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={enforceRole}
                    onChange={(e) => setEnforceRole(e.target.checked)}
                    className="rounded border-slate-700 bg-[#0b101b] accent-blue-600"
                  />
                  Verify account matches selected{" "}
                  <span className="font-mono text-slate-200 uppercase">
                    {selectedRole}
                  </span>{" "}
                  role
                </label>
              ) : (
                <div>
                  <label className="text-slate-300 font-medium block mb-1.5">
                    Assigned Role
                  </label>
                  <select
                    value={registerRole}
                    onChange={(e) =>
                      setRegisterRole(e.target.value as "analyst" | "viewer")
                    }
                    className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2.5 text-slate-100 focus:border-blue-500 focus:outline-none"
                  >
                    <option value="analyst">SOC Analyst (Investigate &amp; Respond)</option>
                    <option value="viewer">Security Viewer (Read-Only Reports)</option>
                  </select>
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full soc-btn-primary rounded-xl py-2.5 text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
              >
                {submitting
                  ? "Authenticating..."
                  : mode === "login"
                  ? `Sign In as ${activeSpec.title}`
                  : "Register & Enter SOC"}
                {!submitting && <ArrowRight className="h-3.5 w-3.5" />}
              </button>
            </form>
          </div>

          {mode === "login" && demoAuthEnabled && (
            <div className="pt-4 border-t border-[#1e293b] space-y-2.5">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>One-click lab role entry:</span>
                <span className="font-mono text-[10px] text-slate-500">Audited JWT</span>
              </div>
              <div className="grid grid-cols-3 gap-2 text-[11px]">
                {ROLE_SPECS.map((spec) => (
                  <button
                    key={spec.role}
                    type="button"
                    disabled={quickLoading !== null}
                    onClick={() => handleQuickRoleEnter(spec.role)}
                    className="rounded-lg border border-[#1e293b] bg-[#0b101b] hover:border-blue-500/50 hover:bg-[#141d2e] py-2 font-semibold text-slate-200 transition-all cursor-pointer disabled:opacity-50"
                  >
                    {quickLoading === spec.role ? "Entering..." : spec.role.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
