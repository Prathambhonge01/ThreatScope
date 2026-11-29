"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { MotionConfig } from "framer-motion";

export type ThemeMode = "dark" | "light";
export type ReducedMotionPref = "system" | "on" | "off";

interface UiPreferencesContextValue {
  theme: ThemeMode;
  setTheme: (t: ThemeMode) => void;
  toggleTheme: () => void;
  effectsEnabled: boolean;
  setEffectsEnabled: (v: boolean) => void;
  reducedMotion: ReducedMotionPref;
  setReducedMotion: (v: ReducedMotionPref) => void;
}

const UiPreferencesContext = createContext<UiPreferencesContextValue | null>(null);

const THEME_KEY = "threatscope_theme";
const EFFECTS_KEY = "threatscope_effects";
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
  const [reducedMotion, setReducedState] = useState<ReducedMotionPref>(() => {
    if (typeof window === "undefined") return "system";
    const stored = localStorage.getItem(REDUCED_KEY);
    return stored === "on" || stored === "off" ? stored : "system";
  });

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
    if (effectsEnabled) {
      root.classList.add("ts-effects-enabled");
    } else {
      root.classList.remove("ts-effects-enabled");
    }
    localStorage.setItem(EFFECTS_KEY, effectsEnabled ? "1" : "0");
  }, [effectsEnabled]);

  useEffect(() => {
    const root = document.documentElement;
    if (reducedMotion === "on") {
      root.classList.add("reduce-motion");
    } else {
      root.classList.remove("reduce-motion");
    }
    localStorage.setItem(REDUCED_KEY, reducedMotion);
  }, [reducedMotion]);

  const motionSetting =
    reducedMotion === "on" ? "always" : reducedMotion === "off" ? "never" : "user";

  return (
    <UiPreferencesContext.Provider
      value={{
        theme,
        setTheme: setThemeState,
        toggleTheme: () => setThemeState((t) => (t === "dark" ? "light" : "dark")),
        effectsEnabled,
        setEffectsEnabled: setEffectsState,
        reducedMotion,
        setReducedMotion: setReducedState,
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

