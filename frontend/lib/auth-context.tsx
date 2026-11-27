"use client";

import React, { createContext, useContext, useEffect, useState, useCallback } from "react";
import { apiFetch, getStoredToken, setStoredToken } from "./api";
import { User, UserRole } from "./types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  isDemoSession: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, fullName: string, password: string, role: "analyst" | "viewer") => Promise<void>;
  switchDemoRole: (role: UserRole) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const SIGNED_OUT_KEY = "threatscope_explicit_logout";

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [isDemoSession, setIsDemoSession] = useState(false);

  const bootstrapAuth = useCallback(async () => {
    setLoading(true);
    try {
      const existingToken = getStoredToken();
      if (existingToken) {
        const me = await apiFetch<User>("/api/auth/me");
        setUser(me);
        setIsDemoSession(localStorage.getItem("threatscope_demo_mode") === "1");
        return;
      }

      // If visitor hasn't explicitly signed out, auto-initialize a Demo Analyst SOC session
      if (localStorage.getItem(SIGNED_OUT_KEY) !== "1") {
        const res = await apiFetch<{ access_token: string; user: User }>(
          "/api/auth/demo-session?role=analyst",
          { method: "POST" }
        );
        setStoredToken(res.access_token);
        localStorage.setItem("threatscope_demo_mode", "1");
        setUser(res.user);
        setIsDemoSession(true);
      }
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    bootstrapAuth();
  }, [bootstrapAuth]);

  const login = async (email: string, password: string) => {
    const res = await apiFetch<{ access_token: string; user: User }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    localStorage.removeItem(SIGNED_OUT_KEY);
    localStorage.removeItem("threatscope_demo_mode");
    setStoredToken(res.access_token);
    setUser(res.user);
    setIsDemoSession(false);
  };

  const register = async (
    email: string,
    fullName: string,
    password: string,
    role: "analyst" | "viewer"
  ) => {
    const res = await apiFetch<{ access_token: string; user: User }>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name: fullName, password, role }),
    });
    localStorage.removeItem(SIGNED_OUT_KEY);
    localStorage.removeItem("threatscope_demo_mode");
    setStoredToken(res.access_token);
    setUser(res.user);
    setIsDemoSession(false);
  };

  const switchDemoRole = async (role: UserRole) => {
    const res = await apiFetch<{ access_token: string; user: User }>(
      `/api/auth/demo-session?role=${role}`,
      { method: "POST" }
    );
    localStorage.removeItem(SIGNED_OUT_KEY);
    localStorage.setItem("threatscope_demo_mode", "1");
    setStoredToken(res.access_token);
    setUser(res.user);
    setIsDemoSession(true);
  };

  const logout = () => {
    localStorage.setItem(SIGNED_OUT_KEY, "1");
    localStorage.removeItem("threatscope_demo_mode");
    setStoredToken(null);
    setUser(null);
    setIsDemoSession(false);
  };

  return (
    <AuthContext.Provider
      value={{ user, loading, isDemoSession, login, register, switchDemoRole, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

