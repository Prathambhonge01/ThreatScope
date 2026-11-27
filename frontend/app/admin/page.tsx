"use client";

import React, { useEffect, useState, useCallback } from "react";
import { Users, Shield, ClipboardList, UserPlus, Sliders, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AuditLog, DetectionRule, User, UserRole } from "@/lib/types";
import { formatRelativeTime, severityBadgeClass } from "@/lib/utils";

export default function AdminPage() {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState<User[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [audits, setAudits] = useState<AuditLog[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("SocPass!2026");
  const [role, setRole] = useState<UserRole>("analyst");
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [u, r, a] = await Promise.all([
        apiFetch<User[]>("/api/users"),
        apiFetch<DetectionRule[]>("/api/rules"),
        apiFetch<AuditLog[]>("/api/audit-logs?limit=80"),
      ]);
      setUsers(u);
      setRules(r);
      setAudits(a);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/users", {
        method: "POST",
        body: JSON.stringify({
          email,
          full_name: fullName,
          password,
          role,
          department: "Security Operations",
        }),
      });
      setShowAdd(false);
      setEmail("");
      setFullName("");
      await loadData();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const toggleUserActive = async (target: User) => {
    try {
      await apiFetch(`/api/users/${target.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !target.is_active }),
      });
      await loadData();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const toggleRule = async (rule: DetectionRule) => {
    try {
      await apiFetch(`/api/rules/${rule.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: !rule.is_enabled }),
      });
      await loadData();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Users className="h-5 w-5 text-cyan-400" />
            Governance: Users, Detection Rules &amp; Audit Logs
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Enforce backend RBAC, configure deterministic detection rules, and review audit records.
          </p>
        </div>

        <button
          onClick={() => setShowAdd(true)}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
        >
          <UserPlus className="h-4 w-4" />
          Provision User
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}{" "}
          {currentUser?.role !== "admin" && (
            <span className="text-amber-300 ml-1">
              (Switch your Demo Role to &ldquo;admin&rdquo; in the sidebar to perform Admin mutations.)
            </span>
          )}
        </div>
      )}

      {/* Detection Rules Configuration */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
        <div className="flex items-center gap-2 mb-3">
          <Sliders className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">
            Deterministic Detection Rules ({rules.length})
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Rule Name</th>
                <th className="py-2.5 px-3">Condition</th>
                <th className="py-2.5 px-3">Threshold</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 px-3">
                    <div className="font-medium text-slate-100">{r.name}</div>
                    <div className="text-[10px] font-mono text-slate-500">{r.code}</div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{r.condition_summary}</td>
                  <td className="py-2.5 px-3 font-mono text-slate-300">
                    {r.threshold} / {r.window_minutes}m
                  </td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        r.severity
                      )}`}
                    >
                      {r.severity}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <button
                      onClick={() => toggleRule(r)}
                      className={`text-[11px] font-mono px-2.5 py-1 rounded-lg border cursor-pointer ${
                        r.is_enabled
                          ? "bg-emerald-500/12 text-emerald-400 border-emerald-500/30"
                          : "bg-slate-900 text-slate-400 border-slate-700"
                      }`}
                    >
                      {r.is_enabled ? "Enabled" : "Disabled"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Users Table */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
        <div className="flex items-center gap-2 mb-3">
          <Shield className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">SOC Access Accounts</h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Name</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Department</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 px-3 font-medium text-slate-100">{u.full_name}</td>
                  <td className="py-2.5 px-3 font-mono text-cyan-300">{u.email}</td>
                  <td className="py-2.5 px-3">
                    <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700">
                      {u.role}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">{u.department}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded ${
                        u.is_active
                          ? "bg-emerald-500/15 text-emerald-400"
                          : "bg-rose-500/15 text-rose-400"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <button
                      onClick={() => toggleUserActive(u)}
                      className="text-[11px] text-slate-400 hover:text-white underline cursor-pointer"
                    >
                      {u.is_active ? "Disable" : "Enable"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit Logs */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-5">
        <div className="flex items-center gap-2 mb-3">
          <ClipboardList className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-white">Administrative Audit Logs</h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Resource</th>
                <th className="py-2.5 px-3">Details</th>
                <th className="py-2.5 px-3 text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {audits.map((log) => (
                <tr key={log.id}>
                  <td className="py-2.5 px-3 font-mono text-cyan-300">{log.action}</td>
                  <td className="py-2.5 px-3 text-slate-200">
                    {log.actor_email}{" "}
                    <span className="text-[10px] font-mono text-slate-500">
                      ({log.actor_role})
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">
                    {log.resource_type}:{log.resource_id}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{log.details}</td>
                  <td className="py-2.5 px-3 text-right font-mono text-slate-500">
                    {formatRelativeTime(log.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {showAdd && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateUser}
            className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white">Provision SOC Account</h3>
              <button
                type="button"
                onClick={() => setShowAdd(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="text-slate-300 block mb-1">Full Name</label>
                <input
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Email</label>
                <input
                  required
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-300 block mb-1">Role</label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as UserRole)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    <option value="analyst">Analyst</option>
                    <option value="admin">Admin</option>
                    <option value="viewer">Viewer</option>
                  </select>
                </div>
                <div>
                  <label className="text-slate-300 block mb-1">Password</label>
                  <input
                    required
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAdd(false)}
                className="rounded-xl border border-slate-800 px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                Create User
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
