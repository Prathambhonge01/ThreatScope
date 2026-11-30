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
  const [theme, setThemeState] = useState<ThemeMode>("dark");
  const [effectsEnabled, setEffectsState] = useState<boolean>(true);
  const [visualMode, setVisualModeState] = useState<VisualMode>("balanced");
  const [reducedMotion, setReducedState] = useState<ReducedMotionPref>("system");
  const [pageVisible, setPageVisible] = useState<boolean>(true);
  const [hydrated, setHydrated] = useState<boolean>(false);

  useEffect(() => {
    const storedTheme = localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
    const storedEffects = localStorage.getItem(EFFECTS_KEY) !== "0";
    const storedMode = localStorage.getItem(VISUAL_MODE_KEY);
    const resolvedMode: VisualMode =
      storedMode === "minimal" || storedMode === "balanced" || storedMode === "cinematic"
        ? storedMode
        : storedEffects
        ? "balanced"
        : "minimal";
    const storedReduced = localStorage.getItem(REDUCED_KEY);
    const resolvedReduced: ReducedMotionPref =
      storedReduced === "on" || storedReduced === "off" ? storedReduced : "system";

    const timer = setTimeout(() => {
      setThemeState(storedTheme);
      setEffectsState(storedEffects);
      setVisualModeState(resolvedMode);
      setReducedState(resolvedReduced);
      setPageVisible(document.visibilityState !== "hidden");
      setHydrated(true);
    }, 0);

    const onVis = () => setPageVisible(document.visibilityState !== "hidden");
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    const root = document.documentElement;
    root.setAttribute("data-theme", theme);
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    localStorage.setItem(THEME_KEY, theme);
  }, [theme, hydrated]);

  useEffect(() => {
    if (!hydrated) return;
    const root = document.documentElement;
    root.classList.toggle("ts-effects-enabled", effectsEnabled && visualMode !== "minimal");
    root.classList.toggle("ts-cinematic", effectsEnabled && visualMode === "cinematic");
    root.classList.toggle("ts-visual-minimal", !effectsEnabled || visualMode === "minimal");
    localStorage.setItem(EFFECTS_KEY, effectsEnabled ? "1" : "0");
    localStorage.setItem(VISUAL_MODE_KEY, visualMode);
  }, [effectsEnabled, visualMode, hydrated]);

  useEffect(() => {
    if (!hydrated) return;
    const root = document.documentElement;
    if (reducedMotion === "on") {
      root.classList.add("reduce-motion");
    } else {
      root.classList.remove("reduce-motion");
    }
    localStorage.setItem(REDUCED_KEY, reducedMotion);
  }, [reducedMotion, hydrated]);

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

