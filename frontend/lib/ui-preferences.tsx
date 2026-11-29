"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { MotionConfig } from "framer-motion";

export type ThemeMode = "dark" | "light";
export type ReducedMotionPref = "system" | "on" | "off";
export type VisualMode = "minimal" | "balanced" | "cinematic";

interface UiPreferencesContextValue {
  theme: ThemeMode;
  setTheme: (t: ThemeMode) => void;
  toggleTheme: () => void;
  effectsEnabled: boolean;
  setEffectsEnabled: (v: boolean) => void;
  visualMode: VisualMode;
  setVisualMode: (m: VisualMode) => void;
  reducedMotion: ReducedMotionPref;
  setReducedMotion: (v: ReducedMotionPref) => void;
  shouldAnimate: boolean;
  pageVisible: boolean;
}

const UiPreferencesContext = createContext<UiPreferencesContextValue | null>(null);

const THEME_KEY = "threatscope_theme";
const EFFECTS_KEY = "threatscope_effects";
const VISUAL_MODE_KEY = "threatscope_visual_mode";
const REDUCED_KEY = "threatscope_reduced_motion";

export function UiPreferencesProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(() => {
    if (typeof window === "undefined") return "dark";
    return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
  });
  const [effectsEnabled, setEffectsState] = useState<boolean>(() => {
    if (typeof window === "undefined") return true;
    return localStorage.getItem(EFFECTS_KEY) !== "0";
  });
  const [visualMode, setVisualModeState] = useState<VisualMode>(() => {
    if (typeof window === "undefined") return "balanced";
    const stored = localStorage.getItem(VISUAL_MODE_KEY);
    if (stored === "minimal" || stored === "balanced" || stored === "cinematic") {
      return stored;
    }
    return localStorage.getItem(EFFECTS_KEY) === "0" ? "minimal" : "balanced";
  });
  const [reducedMotion, setReducedState] = useState<ReducedMotionPref>(() => {
    if (typeof window === "undefined") return "system";
    const stored = localStorage.getItem(REDUCED_KEY);
    return stored === "on" || stored === "off" ? stored : "system";
  });
  const [pageVisible, setPageVisible] = useState<boolean>(() => {
    if (typeof document === "undefined") return true;
    return document.visibilityState !== "hidden";
  });

  useEffect(() => {
    const onVis = () => setPageVisible(document.visibilityState !== "hidden");
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute("data-theme", theme);
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle("ts-effects-enabled", effectsEnabled && visualMode !== "minimal");
    root.classList.toggle("ts-cinematic", effectsEnabled && visualMode === "cinematic");
    root.classList.toggle("ts-visual-minimal", !effectsEnabled || visualMode === "minimal");
    localStorage.setItem(EFFECTS_KEY, effectsEnabled ? "1" : "0");
    localStorage.setItem(VISUAL_MODE_KEY, visualMode);
  }, [effectsEnabled, visualMode]);

  useEffect(() => {
    const root = document.documentElement;
    if (reducedMotion === "on") {
      root.classList.add("reduce-motion");
    } else {
      root.classList.remove("reduce-motion");
    }
    localStorage.setItem(REDUCED_KEY, reducedMotion);
  }, [reducedMotion]);

  const setVisualMode = (mode: VisualMode) => {
    setVisualModeState(mode);
    setEffectsState(mode !== "minimal");
  };

  const motionSetting =
    reducedMotion === "on" || visualMode === "minimal"
      ? "always"
      : reducedMotion === "off"
      ? "never"
      : "user";

  const shouldAnimate = reducedMotion !== "on" && visualMode !== "minimal" && pageVisible;

  return (
    <UiPreferencesContext.Provider
      value={{
        theme,
        setTheme: setThemeState,
        toggleTheme: () => setThemeState((t) => (t === "dark" ? "light" : "dark")),
        effectsEnabled,
        setEffectsEnabled: setEffectsState,
        visualMode,
        setVisualMode,
        reducedMotion,
        setReducedMotion: setReducedState,
        shouldAnimate,
        pageVisible,
      }}
    >
      <MotionConfig reducedMotion={motionSetting}>{children}</MotionConfig>
    </UiPreferencesContext.Provider>
  );
}

export function useUiPreferences() {
  const ctx = useContext(UiPreferencesContext);
  if (!ctx) throw new Error("useUiPreferences must be used inside UiPreferencesProvider");
  return ctx;
}

