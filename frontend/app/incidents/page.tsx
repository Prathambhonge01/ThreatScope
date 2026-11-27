"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { Flame, PlusCircle, Send, X, ArrowUpRight } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { Incident } from "@/lib/types";
import {
  formatRelativeTime,
  severityBadgeClass,
  statusBadgeClass,
} from "@/lib/utils";

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [noteInput, setNoteInput] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newIp, setNewIp] = useState("");
  const [newSev, setNewSev] = useState<"critical" | "high" | "medium" | "low">("high");
  const [newDesc, setNewDesc] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    try {
      const list = await apiFetch<Incident[]>("/api/incidents");
      setIncidents(list);
      setSelected((prev) =>
        prev ? list.find((item) => item.id === prev.id) || list[0] || null : list[0] || null
      );
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  useEffect(() => {
    const onWs = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (detail?.type === "incident" || detail?.type === "incident_update") {
        loadIncidents();
      }
    };
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [loadIncidents]);

  const updateIncident = async (
    id: number,
    patch: { status?: string; assignee_name?: string; resolution_notes?: string }
  ) => {
    try {
      await apiFetch(`/api/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      await loadIncidents();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const addNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteInput.trim()) return;
    try {
      await apiFetch(`/api/incidents/${selected.id}/notes`, {
        method: "POST",
        body: JSON.stringify({ note: noteInput.trim() }),
      });
      setNoteInput("");
      await loadIncidents();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const createIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiFetch("/api/incidents", {
        method: "POST",
        body: JSON.stringify({
          title: newTitle,
          source_ip: newIp,
          severity: newSev,
          description: newDesc,
          assignee_name: "Alex Rivera",
          affected_assets: ["edge-gateway"],
        }),
      });
      setShowCreate(false);
      setNewTitle("");
      setNewIp("");
      setNewDesc("");
      await loadIncidents();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Flame className="h-5 w-5 text-rose-400" />
            Incident Management &amp; Response
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Track active investigations, open full evidence workspaces, and assign SOC responders.
          </p>
        </div>

        <button
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
        >
          <PlusCircle className="h-4 w-4" />
          Open New Incident
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="space-y-2.5">
          {incidents.map((inc) => (
            <button
              key={inc.id}
              onClick={() => setSelected(inc)}
              className={`w-full text-left rounded-2xl border p-4 transition-all cursor-pointer ${
                selected?.id === inc.id
                  ? "border-cyan-500/50 bg-cyan-500/10"
                  : "border-slate-800/80 bg-[#0b1120]/90 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono text-cyan-400">
                  {inc.incident_code}
                </span>
                <span
                  className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                    inc.severity
                  )}`}
                >
                  {inc.severity}
                </span>
              </div>
              <div className="text-sm font-semibold text-white mt-1 line-clamp-2">
                {inc.title}
              </div>
              <div className="mt-2.5 flex items-center justify-between text-[11px] text-slate-400">
                <span
                  className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                    inc.status
                  )}`}
                >
                  {inc.status}
                </span>
                <span className="font-mono">{formatRelativeTime(inc.updated_at)}</span>
              </div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 p-6 space-y-5">
          {selected ? (
            <>
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 border-b border-slate-800/80 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono text-cyan-400">
                      {selected.incident_code}
                    </span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${severityBadgeClass(
                        selected.severity
                      )}`}
                    >
                      {selected.severity}
                    </span>
                    <span
                      className={`text-[10px] uppercase font-mono px-2 py-0.5 rounded border ${statusBadgeClass(
                        selected.status
                      )}`}
                    >
                      {selected.status}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-white mt-1">{selected.title}</h2>
                  <p className="text-xs text-slate-400 mt-1">{selected.description}</p>
                </div>

                <Link
                  href={`/incidents/${selected.id}`}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-white shrink-0"
                >
                  Full Investigation <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <label className="text-slate-400 block mb-1">Investigation Status</label>
                  <select
                    value={selected.status}
                    onChange={(e) =>
                      updateIncident(selected.id, { status: e.target.value })
                    }
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="resolved">Resolved</option>
                  </select>
                </div>

                <div>
                  <label className="text-slate-400 block mb-1">Assigned Responder</label>
                  <select
                    value={selected.assignee_name}
                    onChange={(e) =>
                      updateIncident(selected.id, { assignee_name: e.target.value })
                    }
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    <option value="Alex Rivera">Alex Rivera (Tier-2 SOC)</option>
                    <option value="Elena Vance">Elena Vance (CISO Admin)</option>
                    <option value="Unassigned">Unassigned</option>
                  </select>
                </div>

                <div>
                  <label className="text-slate-400 block mb-1">Source Indicator</label>
                  <div className="rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-cyan-300">
                    {selected.source_ip || "N/A"}
                  </div>
                </div>
              </div>

              <div className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Investigation Timeline
                </h3>
                <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                  {(selected.timeline || []).map((entry, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-slate-800/70 bg-slate-900/40 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between text-[11px] text-slate-400">
                        <span className="font-semibold text-cyan-300">{entry.actor}</span>
                        <span className="font-mono">
                          {new Date(entry.ts).toLocaleString()}
                        </span>
                      </div>
                      <p className="text-slate-200 mt-1">{entry.message}</p>
                    </div>
                  ))}
                </div>

                <form onSubmit={addNote} className="flex gap-2">
                  <input
                    value={noteInput}
                    onChange={(e) => setNoteInput(e.target.value)}
                    placeholder="Append investigation finding or containment note..."
                    className="flex-1 rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                  >
                    <Send className="h-3.5 w-3.5" />
                    Add Note
                  </button>
                </form>
              </div>
            </>
          ) : (
            <div className="text-xs text-slate-500 py-16 text-center">
              Select an incident to inspect its investigation details.
            </div>
          )}
        </div>
      </div>

      {showCreate && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={createIncident}
            className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#0b1120] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white">Create Security Incident</h3>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="text-slate-300 block mb-1">Incident Title</label>
                <input
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-300 block mb-1">Severity</label>
                  <select
                    value={newSev}
                    onChange={(e) =>
                      setNewSev(e.target.value as "critical" | "high" | "medium" | "low")
                    }
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="text-slate-300 block mb-1">Source IP</label>
                  <input
                    value={newIp}
                    onChange={(e) => setNewIp(e.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label className="text-slate-300 block mb-1">Description</label>
                <textarea
                  rows={3}
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-slate-100 resize-none"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="rounded-xl border border-slate-800 px-4 py-2 text-xs text-slate-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                Create Incident
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
