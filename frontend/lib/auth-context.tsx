"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { apiFetch, getStoredToken, setStoredToken } from "./api";
import { User, UserRole } from "./types";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  isDemoSession: boolean;
  canMutate: boolean;
  isAdmin: boolean;
  login: (email: string, password: string, expectedRole?: UserRole) => Promise<void>;
  register: (
    email: string,
    fullName: string,
    password: string,
    role: "analyst" | "viewer"
  ) => Promise<void>;
  switchDemoRole: (role: UserRole) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [isDemoSession, setIsDemoSession] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const existingToken = getStoredToken();
        if (existingToken) {
          const info = await apiFetch<{ user: User; is_demo: boolean }>("/api/auth/session-info");
          if (!cancelled) {
            setUser(info.user);
            setIsDemoSession(Boolean(info.is_demo));
            if (info.is_demo) localStorage.setItem("threatscope_demo_mode", "1");
            else localStorage.removeItem("threatscope_demo_mode");
          }
        } else if (!cancelled) {
          setUser(null);
        }
      } catch {
        setStoredToken(null);
        localStorage.removeItem("threatscope_demo_mode");
        if (!cancelled) {
          setUser(null);
          setIsDemoSession(false);
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const login = async (email: string, password: string, expectedRole?: UserRole) => {
    const res = await apiFetch<{ access_token: string; user: User }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email,
        password,
        ...(expectedRole ? { expected_role: expectedRole } : {}),
      }),
    });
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
    localStorage.setItem("threatscope_demo_mode", "1");
    setStoredToken(res.access_token);
    setUser(res.user);
    setIsDemoSession(true);
    window.dispatchEvent(new CustomEvent("threatscope:sync-now"));
  };

  const logout = () => {
    const token = getStoredToken();
    if (token) {
      void apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    }
    localStorage.removeItem("threatscope_demo_mode");
    setStoredToken(null);
    setUser(null);
    setIsDemoSession(false);
  };

  const canMutate = user?.role === "admin" || user?.role === "analyst";
  const isAdmin = user?.role === "admin";

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isDemoSession,
        canMutate,
        isAdmin,
        login,
        register,
        switchDemoRole,
        logout,
      }}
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
