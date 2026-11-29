"use client";

import React, { useState, useCallback } from "react";
import { Users, Shield, ClipboardList, UserPlus, Sliders, X, Lock } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { AuditLog, DetectionRule, User, UserRole } from "@/lib/types";
import { formatRelativeTime, severityBadgeClass } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/use-auto-refresh";
import { AutoSyncBar, RoleBadge } from "@/components/Motion";

export default function AdminPage() {
  const { isAdmin, canMutate, user: currentUser } = useAuth();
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
        isAdmin ? apiFetch<User[]>("/api/users") : Promise.resolve([]),
        apiFetch<DetectionRule[]>("/api/rules"),
        canMutate ? apiFetch<AuditLog[]>("/api/audit-logs?limit=80") : Promise.resolve([]),
      ]);
      setUsers(u);
      setRules(r);
      setAudits(a);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [isAdmin, canMutate]);

  const {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec,
    triggerSync,
  } = useAutoRefresh(loadData, { defaultIntervalMs: 15000 });

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin) return;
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
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const toggleUserActive = async (target: User) => {
    if (!isAdmin) return;
    try {
      await apiFetch(`/api/users/${target.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !target.is_active }),
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const toggleRule = async (rule: DetectionRule) => {
    if (!isAdmin) return;
    try {
      await apiFetch(`/api/rules/${rule.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: !rule.is_enabled }),
      });
      await triggerSync();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 animate-fade-up">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Users className="h-5 w-5 text-blue-400" />
            Governance: Users, Detection Rules &amp; Audit Logs
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Enforce backend RBAC, configure deterministic detection rules, and review audit records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <AutoSyncBar
            intervalMs={intervalMs}
            setIntervalMs={setIntervalMs}
            isSyncing={isSyncing}
            lastSyncedAt={lastSyncedAt}
            countdownSec={countdownSec}
            onSyncNow={triggerSync}
          />
          {isAdmin ? (
            <button
              type="button"
              onClick={() => setShowAdd(true)}
              className="soc-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold cursor-pointer"
            >
              <UserPlus className="h-4 w-4" />
              Provision User
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-xs text-slate-400">
              <Lock className="h-3.5 w-3.5" /> Admin Role Required
            </span>
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="rounded-xl border border-amber-500/35 bg-[#271d0f] px-4 py-2.5 text-xs text-amber-200 flex items-center justify-between gap-2">
          <span>
            You are signed in as <strong className="uppercase font-mono">{currentUser?.role}</strong>. User provisioning and rule toggles require the <strong>ADMIN</strong> role.
          </span>
          <RoleBadge role={currentUser?.role || "viewer"} />
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/35 bg-[#2a1219] px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Detection Rules */}
      <div className="soc-card p-5 animate-fade-up delay-1">
        <div className="flex items-center gap-2 mb-3">
          <Sliders className="h-4 w-4 text-blue-400" />
          <h2 className="text-sm font-semibold text-white">
            Deterministic Detection Rules ({rules.length})
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1e293b] text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Rule Name</th>
                <th className="py-2.5 px-3">Condition</th>
                <th className="py-2.5 px-3">Threshold</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-[#172033] transition-colors">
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
                      type="button"
                      disabled={!isAdmin}
                      onClick={() => toggleRule(r)}
                      className={`text-[11px] font-mono px-2.5 py-1 rounded-lg border transition-colors ${
                        isAdmin ? "cursor-pointer" : "opacity-60 cursor-not-allowed"
                      } ${
                        r.is_enabled
                          ? "bg-[#0e2620] text-emerald-400 border-emerald-500/35"
                          : "bg-[#0b101b] text-slate-400 border-[#1e293b]"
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
      <div className="soc-card p-5 animate-fade-up delay-2">
        <div className="flex items-center gap-2 mb-3">
          <Shield className="h-4 w-4 text-blue-400" />
          <h2 className="text-sm font-semibold text-white">SOC Access Accounts</h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1e293b] text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Name</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Department</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-[#172033] transition-colors">
                  <td className="py-2.5 px-3 font-medium text-slate-100">{u.full_name}</td>
                  <td className="py-2.5 px-3 font-mono text-sky-400">{u.email}</td>
                  <td className="py-2.5 px-3">
                    <RoleBadge role={u.role} />
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">{u.department}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${
                        u.is_active
                          ? "bg-[#0e2620] text-emerald-400 border-emerald-500/35"
                          : "bg-[#2a1219] text-red-400 border-red-500/35"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <button
                      type="button"
                      disabled={!isAdmin}
                      onClick={() => toggleUserActive(u)}
                      className={`text-[11px] underline ${
                        isAdmin
                          ? "text-slate-300 hover:text-white cursor-pointer"
                          : "text-slate-600 cursor-not-allowed"
                      }`}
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
      <div className="soc-card p-5 animate-fade-up delay-3">
        <div className="flex items-center gap-2 mb-3">
          <ClipboardList className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-white">Administrative Audit Logs</h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1e293b] text-[11px] uppercase font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Resource</th>
                <th className="py-2.5 px-3">Details</th>
                <th className="py-2.5 px-3 text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e293b]">
              {audits.map((log) => (
                <tr key={log.id} className="hover:bg-[#172033] transition-colors">
                  <td className="py-2.5 px-3 font-mono text-sky-400">{log.action}</td>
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
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateUser}
            className="w-full max-w-md rounded-2xl border border-[#334155] bg-[#121a2a] p-6 space-y-4 shadow-2xl animate-modal-in"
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
                  className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Email</label>
                <input
                  required
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-300 block mb-1">Role</label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as UserRole)}
                    className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-slate-100"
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
                    className="w-full rounded-xl border border-[#1e293b] bg-[#0b101b] px-3 py-2 text-slate-100"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAdd(false)}
                className="rounded-xl border border-[#1e293b] bg-[#0b101b] px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="soc-btn-primary rounded-xl px-4 py-2 text-xs font-semibold cursor-pointer"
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
