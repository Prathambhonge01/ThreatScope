"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { ShieldAlert, Lock, Mail, User as UserIcon } from "lucide-react";
import { useAuth } from "@/lib/auth-context";

export default function LoginPage() {
  const router = useRouter();
  const { login, register } = useAuth();

  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("analyst@threatscope.io");
  const [password, setPassword] = useState("SocAnalyst!2026");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState<"analyst" | "viewer">("analyst");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      if (mode === "login") {
        await login(email, password);
      } else {
        await register(email, fullName, password, role);
      }
      router.push("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#05080f] soc-grid-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0b1120]/95 p-7 shadow-2xl space-y-6">
        <div className="flex items-center gap-3">
          <div className="h-11 w-11 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
            <ShieldAlert className="h-6 w-6 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white tracking-tight">ThreatScope</h1>
            <p className="text-xs text-slate-400">
              See threats. Understand risks. Stay protected.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 rounded-xl border border-slate-800 bg-slate-950 p-1 text-xs">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={`py-2 rounded-lg font-semibold cursor-pointer ${
              mode === "login" ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setMode("register")}
            className={`py-2 rounded-lg font-semibold cursor-pointer ${
              mode === "register" ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400"
            }`}
          >
            Create Account
          </button>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          {mode === "register" && (
            <div>
              <label className="text-slate-300 block mb-1">Full Name</label>
              <div className="relative">
                <UserIcon className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 pl-9 pr-3 py-2.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          )}

          <div>
            <label className="text-slate-300 block mb-1">Work Email</label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-xl border border-slate-800 bg-slate-950 pl-9 pr-3 py-2.5 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="text-slate-300 block mb-1">Password</label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                required
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-xl border border-slate-800 bg-slate-950 pl-9 pr-3 py-2.5 text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          {mode === "register" && (
            <div>
              <label className="text-slate-300 block mb-1">Requested Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value as "analyst" | "viewer")}
                className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2.5 text-slate-100"
              >
                <option value="analyst">SOC Analyst</option>
                <option value="viewer">Compliance Viewer</option>
              </select>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 py-2.5 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
          >
            {submitting
              ? "Authenticating..."
              : mode === "login"
              ? "Sign In to ThreatScope SOC"
              : "Register & Enter SOC"}
          </button>
        </form>

        {mode === "login" && (
          <div className="pt-3 border-t border-slate-800/80 space-y-2">
            <div className="text-[11px] text-slate-400">Quick-fill demo credentials:</div>
            <div className="grid grid-cols-3 gap-2 text-[11px]">
              {[
                { label: "Admin", e: "admin@threatscope.io", p: "ThreatAdmin!2026" },
                { label: "Analyst", e: "analyst@threatscope.io", p: "SocAnalyst!2026" },
                { label: "Viewer", e: "viewer@threatscope.io", p: "SecViewer!2026" },
              ].map((cred) => (
                <button
                  key={cred.label}
                  type="button"
                  onClick={() => {
                    setEmail(cred.e);
                    setPassword(cred.p);
                  }}
                  className="rounded-lg border border-slate-800 bg-slate-900/70 py-1.5 text-cyan-300 hover:border-cyan-500/40 cursor-pointer"
                >
                  {cred.label}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

