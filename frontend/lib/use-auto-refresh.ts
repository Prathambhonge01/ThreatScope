"use client";

import { useEffect, useRef, useState, useCallback } from "react";

export const SYNC_INTERVAL_KEY = "threatscope_sync_interval_ms";
export const SYNC_OPTIONS = [
  { label: "5s", ms: 5000 },
  { label: "10s", ms: 10000 },
  { label: "30s", ms: 30000 },
  { label: "Paused", ms: 0 },
] as const;

export function getSavedSyncInterval(defaultMs = 10000): number {
  if (typeof window === "undefined") return defaultMs;
  const raw = localStorage.getItem(SYNC_INTERVAL_KEY);
  if (raw === null) return defaultMs;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : defaultMs;
}

export function saveSyncInterval(ms: number) {
  if (typeof window === "undefined") return;
  localStorage.setItem(SYNC_INTERVAL_KEY, String(ms));
  window.dispatchEvent(new CustomEvent("threatscope:sync-config", { detail: ms }));
}

interface UseAutoRefreshOptions {
  defaultIntervalMs?: number;
  wsTypes?: string[];
  enabled?: boolean;
}

/**
 * Automatically fetches data on mount, on a configurable interval, on tab focus,
 * and on incoming WebSocket telemetry notifications.
 */
export function useAutoRefresh(
  fetchFn: () => Promise<void> | void,
  options: UseAutoRefreshOptions = {}
) {
  const { defaultIntervalMs = 10000, wsTypes, enabled = true } = options;
  const [intervalMs, setIntervalMsState] = useState<number>(() =>
    getSavedSyncInterval(defaultIntervalMs)
  );
  const [isSyncing, setIsSyncing] = useState(false);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);
  const [countdownSec, setCountdownSec] = useState<number>(Math.round(defaultIntervalMs / 1000));

  const fetchRef = useRef(fetchFn);
  const inFlightRef = useRef(false);

  useEffect(() => {
    fetchRef.current = fetchFn;
  }, [fetchFn]);

  const runFetch = useCallback(async () => {
    if (inFlightRef.current || !enabled) return;
    inFlightRef.current = true;
    setIsSyncing(true);
    try {
      await fetchRef.current();
      setLastSyncedAt(new Date());
    } finally {
      inFlightRef.current = false;
      setIsSyncing(false);
    }
  }, [enabled]);

  const setIntervalMs = useCallback((ms: number) => {
    setIntervalMsState(ms);
    saveSyncInterval(ms);
    setCountdownSec(ms > 0 ? Math.round(ms / 1000) : 0);
  }, []);

  // Listen for global sync interval updates across components
  useEffect(() => {
    const onConfig = (e: Event) => {
      const next = (e as CustomEvent<number>).detail;
      if (typeof next === "number") {
        setIntervalMsState(next);
        setCountdownSec(next > 0 ? Math.round(next / 1000) : 0);
      }
    };
    const onManualAll = () => {
      void runFetch();
    };
    window.addEventListener("threatscope:sync-config", onConfig);
    window.addEventListener("threatscope:sync-now", onManualAll);
    return () => {
      window.removeEventListener("threatscope:sync-config", onConfig);
      window.removeEventListener("threatscope:sync-now", onManualAll);
    };
  }, [runFetch]);

  // Initial fetch + automatic interval timer + visibility focus refresh
  useEffect(() => {
    if (!enabled) return;
    const initTimer = setTimeout(() => {
      void runFetch();
    }, 0);

    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void runFetch();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);

    if (intervalMs <= 0) {
      return () => {
        clearTimeout(initTimer);
        document.removeEventListener("visibilitychange", onVisibility);
      };
    }

    const totalSec = Math.max(1, Math.round(intervalMs / 1000));
    const ticker = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      setCountdownSec((prev) => {
        if (prev <= 1) {
          void runFetch();
          return totalSec;
        }
        return prev - 1;
      });
    }, 1000);

    return () => {
      clearTimeout(initTimer);
      clearInterval(ticker);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [enabled, intervalMs, runFetch]);

  // WebSocket fast-path refresh
  useEffect(() => {
    if (!enabled) return;
    const onWs = (e: Event) => {
      const detail = (e as CustomEvent).detail;
      if (!wsTypes || wsTypes.length === 0 || wsTypes.includes(detail?.type)) {
        void runFetch();
      }
    };
    window.addEventListener("threatscope:ws", onWs);
    return () => window.removeEventListener("threatscope:ws", onWs);
  }, [enabled, wsTypes, runFetch]);

  return {
    intervalMs,
    setIntervalMs,
    isSyncing,
    lastSyncedAt,
    countdownSec: intervalMs <= 0 ? 0 : countdownSec,
    triggerSync: runFetch,
  };
}
