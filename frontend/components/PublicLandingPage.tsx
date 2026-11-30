"use client";

import React, { useState } from "react";
import Link from "next/link";
import Image from "next/image";
import {
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  Terminal,
  Shield,
  Database,
  BrainCircuit,
  Bot,
} from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";
import { Button } from "@/components/ui/Button";
import { useAuth } from "@/lib/auth-context";

const GITHUB_URL = "https://github.com/Prathambhonge01/ThreatScope";

const STACK_GROUPS = [
  { label: "Frontend", items: "Next.js 16, React 19, TypeScript, Tailwind CSS, Recharts" },
  { label: "Backend", items: "FastAPI, SQLAlchemy, Pydantic, Argon2, WebSockets" },
  { label: "Data & Queue", items: "PostgreSQL 16, Alembic, Redis 7, Celery" },
  { label: "ML & AI", items: "Scikit-learn (LR, RF, Isolation Forest), Joblib, Guardrails" },
];

const VERIFIED_CHECKS = [
  {
    check: "Backend Regression Suite (pytest)",
    result: "38 passed, 0 failed",
    source: "TEST_REPORT.md / CI Run 46364755716",
    date: "2026-11-30",
  },
  {
    check: "Frontend TypeScript, ESLint & Build",
    result: "0 errors, 26/26 routes",
    source: "CI Run 46364755716",
    date: "2026-11-30",
  },
  {
    check: "Docker Compose 5-Container Stack",
    result: "Postgres, Redis, Celery, API, Web healthy",
    source: "Infra CI Run 46364248172",
    date: "2026-11-30",
  },
  {
    check: "Playwright UI & Responsive Audit",
    result: "19/19 routes, 0 console errors",
    source: "FINAL_RELEASE_AUDIT.md",
    date: "2026-11-30",
  },
];

export const PublicLandingPage: React.FC = () => {
  const { switchDemoRole } = useAuth();
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState<string | null>(null);

  const handleLaunchDemo = async () => {
    setDemoLoading(true);
    setDemoError(null);
    try {
      await switchDemoRole("analyst");
    } catch (err) {
      setDemoError(
        err instanceof Error
          ? err.message
          : "Demo mode is disabled on this server. Please sign in with authorized credentials."
      );
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="min-h-screen overflow-x-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Compact Developer Navigation Bar */}
      <header className="sticky top-0 z-30 border-b border-[var(--border-default)] bg-[var(--bg-secondary)]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <Link href="/">
              <BrandLogo />
            </Link>
            <span className="hidden sm:inline-block font-mono text-[11px] px-2 py-0.5 rounded border border-[var(--border-default)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
              v3.0.0
            </span>
          </div>

          <nav className="hidden lg:flex items-center gap-5 text-xs text-[var(--text-secondary)]">
            <a href="#overview" className="hover:text-[var(--text-primary)] transition-colors">
              Overview
            </a>
            <Link href="/architecture" className="hover:text-[var(--text-primary)] transition-colors">
              Architecture
            </Link>
            <a href="#ml-pipeline" className="hover:text-[var(--text-primary)] transition-colors">
              Machine Learning
            </a>
            <a href="#documentation" className="hover:text-[var(--text-primary)] transition-colors">
              Documentation
            </a>
            <Link href="/about" className="hover:text-[var(--text-primary)] transition-colors">
              About
            </Link>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-[#58A6FF] transition-colors"
            >
              GitHub <ExternalLink className="h-3 w-3" />
            </a>
          </nav>

          <div className="flex items-center gap-2">
            <Link
              href="/login"
              className="px-3 py-1.5 rounded-md border border-[var(--border-default)] bg-[var(--bg-elevated)] hover:border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] transition-colors"
            >
              Sign In
            </Link>
            <Button
              type="button"
              variant="primary"
              size="sm"
              loading={demoLoading}
              onClick={handleLaunchDemo}
            >
              Launch Demo
            </Button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-8 sm:py-12 space-y-12">
        {/* Restrained Engineering Hero */}
        <section id="overview" className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-5 space-y-4">
            <div className="flex items-center gap-2 text-xs font-mono text-[var(--text-secondary)]">
              <GitBranch className="h-3.5 w-3.5 text-[#58A6FF]" />
              <span>Release v3.0.0</span>
              <span>•</span>
              <span>Computer Engineering Project</span>
            </div>

            <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-[var(--text-primary)]">
              ThreatScope
            </h1>

            <p className="text-base font-medium text-[var(--text-primary)] leading-snug">
              An AI-assisted security monitoring and threat detection platform.
            </p>

            <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
              A computer engineering project exploring hybrid machine learning detection, security
              event analysis and evidence-grounded AI investigations.
            </p>

            {demoError && (
              <div className="rounded-md border border-[#D29922]/50 bg-[#D29922]/10 px-3 py-2 text-xs text-[#D29922]">
                {demoError}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <Button
                type="button"
                variant="primary"
                loading={demoLoading}
                onClick={handleLaunchDemo}
              >
                Launch Demo
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-[var(--border-default)] bg-[var(--bg-card)] hover:bg-[var(--bg-elevated)] text-xs font-medium text-[var(--text-primary)] transition-colors"
              >
                <Terminal className="h-3.5 w-3.5 text-[#58A6FF]" />
                View Source Code
              </a>
              <Link
                href="/about"
                className="px-3 py-2 text-xs text-[var(--text-secondary)] hover:text-[#58A6FF] transition-colors"
              >
                About the Project &rarr;
              </Link>
            </div>

            <div className="border-t border-[var(--border-default)] pt-4 space-y-2">
              {STACK_GROUPS.map((g) => (
                <div key={g.label} className="grid grid-cols-12 gap-2 text-xs">
                  <span className="col-span-4 font-mono text-[var(--text-muted)]">{g.label}</span>
                  <span className="col-span-8 text-[var(--text-secondary)]">{g.items}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Actual Application Screenshot */}
          <div className="lg:col-span-7 space-y-2">
            <div className="rounded-md border border-[var(--border-default)] bg-[var(--bg-card)] overflow-hidden">
              <div className="px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-elevated)] flex items-center justify-between text-[11px] font-mono text-[var(--text-secondary)]">
                <span>ThreatScope SOC Overview — Isolated Demo Workspace (Synthetic Data)</span>
                <span className="text-[#3FB950]">captured 2026-11-30</span>
              </div>
              <Image
                src="/screenshots/dashboard-preview.png"
                alt="ThreatScope 3.0 SOC Dashboard showing security KPIs, event timeline, severity distribution, and recent incidents"
                width={1440}
                height={900}
                className="w-full h-auto block"
                priority
              />
            </div>
            <p className="text-[11px] text-[var(--text-muted)] font-mono">
              Screenshot of the live ThreatScope 3.0 isolated demonstration workspace using synthetic telemetry.
            </p>
          </div>
        </section>

        {/* Core Engineering Modules (Flat Table / Section Layout, not floating card grid) */}
        <section id="ml-pipeline" className="border-t border-[var(--border-default)] pt-8 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
            <div>
              <h2 className="font-display text-lg font-semibold text-[var(--text-primary)]">
                Core Engineering Subsystems
              </h2>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Modular monolith separating telemetry normalization, deterministic rules, ML scoring, and AI investigation.
              </p>
            </div>
            <Link href="/architecture" className="text-xs font-mono text-[#58A6FF] hover:underline">
              Full Architecture Specification &rarr;
            </Link>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] divide-y md:divide-y-0 md:divide-x divide-[var(--border-default)]">
            <div className="p-5 space-y-4">
              <div className="flex items-start gap-3">
                <Shield className="h-4 w-4 text-[#58A6FF] mt-0.5 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Ingestion &amp; Hybrid Rule Engine
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                    Normalizes syslog, JSON/NDJSON, and CSV logs with idempotency keys, correlation
                    windows, and versioned detection rules. Falls back to rule-only scoring if ML
                    artifacts are unavailable or incompatible.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3 pt-3 border-t border-[var(--border-default)]">
                <Database className="h-4 w-4 text-[#3FB950] mt-0.5 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Isolated Detection Lab
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                    Evaluates curated synthetic fixture packs and read-only historical event snapshots
                    with Precision, Recall, F1, and FPR reporting while preserving zero production DB writes.
                  </p>
                </div>
              </div>
            </div>

            <div className="p-5 space-y-4">
              <div className="flex items-start gap-3">
                <BrainCircuit className="h-4 w-4 text-[#A78BFA] mt-0.5 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Leak-Free Machine Learning Lifecycle
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                    Extracts 16 strictly pre-detection features, splits data chronologically (train /
                    validation / test), compares Logistic Regression, Random Forest, and Isolation
                    Forest, and verifies joblib bundles via SHA-256 hashes.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3 pt-3 border-t border-[var(--border-default)]">
                <Bot className="h-4 w-4 text-[#A78BFA] mt-0.5 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Evidence-Grounded AI SOC Analyst
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                    Uses 14 allowlisted read-only/draft tools, NFKC prompt-injection isolation,
                    secret redaction, deterministic local fallback (`ALLOW_EXTERNAL_AI_PROVIDERS=false`),
                    and mandatory human approval before incident creation.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Verified Checks & Documentation */}
        <section id="documentation" className="border-t border-[var(--border-default)] pt-8 grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 space-y-3">
            <h2 className="font-display text-lg font-semibold text-[var(--text-primary)]">
              Verification Ledger
            </h2>
            <div className="ts-table-shell">
              <table className="w-full text-left text-xs ts-tabular">
                <thead className="border-b border-[var(--border-default)] bg-[var(--bg-elevated)] font-mono text-[11px] text-[var(--text-secondary)]">
                  <tr>
                    <th className="px-3.5 py-2.5">Check</th>
                    <th className="px-3.5 py-2.5">Observed Result</th>
                    <th className="px-3.5 py-2.5">Source / Date</th>
                  </tr>
                </thead>
                <tbody>
                  {VERIFIED_CHECKS.map((row) => (
                    <tr key={row.check} className="ts-table-row">
                      <td className="px-3.5 py-2.5 font-medium text-[var(--text-primary)]">
                        {row.check}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-[#3FB950]">{row.result}</td>
                      <td className="px-3.5 py-2.5 font-mono text-[11px] text-[var(--text-muted)]">
                        {row.source} ({row.date})
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="lg:col-span-5 space-y-3">
            <h2 className="font-display text-lg font-semibold text-[var(--text-primary)]">
              Project Documentation
            </h2>
            <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] divide-y divide-[var(--border-default)] text-xs">
              {[
                { label: "About the Project & Developer", href: "/about", internal: true },
                { label: "System & ML Architecture", href: "/architecture", internal: true },
                { label: "Release v3.0.0 on GitHub", href: `${GITHUB_URL}/releases/tag/v3.0.0`, internal: false },
                { label: "Final Release Audit (FINAL_RELEASE_AUDIT.md)", href: `${GITHUB_URL}/blob/main/FINAL_RELEASE_AUDIT.md`, internal: false },
                { label: "Test Report (TEST_REPORT.md)", href: `${GITHUB_URL}/blob/main/TEST_REPORT.md`, internal: false },
              ].map((item) =>
                item.internal ? (
                  <Link
                    key={item.label}
                    href={item.href}
                    className="px-3.5 py-2.5 flex items-center justify-between text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
                  >
                    <span className="flex items-center gap-2">
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#58A6FF]" />
                      {item.label}
                    </span>
                    <ArrowRight className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                  </Link>
                ) : (
                  <a
                    key={item.label}
                    href={item.href}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3.5 py-2.5 flex items-center justify-between text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
                  >
                    <span className="flex items-center gap-2">
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#3FB950]" />
                      {item.label}
                    </span>
                    <ExternalLink className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                  </a>
                )
              )}
            </div>
            <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
              Public Vercel instance runs in isolated synthetic demonstration mode on ephemeral SQLite
              (`/tmp`). Full persistent PostgreSQL, Redis, Celery, and WebSocket execution requires
              the Docker Compose stack.
            </p>
          </div>
        </section>
      </main>
    </div>
  );
};
