"use client";

import React, { useState } from "react";
import Link from "next/link";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  ArrowRight,
  Bot,
  BrainCircuit,
  FlaskConical,
  Network,
  Lock,
  Activity,
  ExternalLink,
  CheckCircle2,
  Layers,
  Terminal,
  Sparkles,
  FileText,
} from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { SocCard } from "@/components/ui/Card";
import { useAuth } from "@/lib/auth-context";
import { cn } from "@/lib/utils";

const PREVIEW_TABS = [
  {
    id: "overview",
    label: "SOC Overview",
    badge: "SYNTHETIC PREVIEW",
    title: "Real-Time Posture & Correlation",
    metrics: [
      { label: "Posture Score", val: "88 / 100", tone: "text-[#10B981]" },
      { label: "Active Rules", val: "12 Enabled", tone: "text-[#00D9FF]" },
      { label: "ML Model", val: "rf_classifier v3", tone: "text-[#C084FC]" },
      { label: "Verified Blocks", val: "Human-Gated", tone: "text-[var(--text-primary)]" },
    ],
    summary:
      "Normalizes syslog, JSON/NDJSON, and CSV streams with idempotency guarantees, GeoIP context, and human-reviewed containment.",
  },
  {
    id: "hybrid",
    label: "Hybrid ML Engine",
    badge: "16 LEAK-FREE FEATURES",
    title: "Rule + Scikit-Learn Signal Fusion",
    metrics: [
      { label: "Rule Floor", val: "84 / 100", tone: "text-[#F59E0B]" },
      { label: "RF Probability", val: "89.7%", tone: "text-[#00D9FF]" },
      { label: "Fused Score", val: "86 / 100", tone: "text-[#EF4444]" },
      { label: "Artifact Check", val: "SHA-256 Verified", tone: "text-[#10B981]" },
    ],
    summary:
      "Chronological 3-way splits prevent data leakage. Incompatible schemas or missing models fall back safely to deterministic rules.",
  },
  {
    id: "ai",
    label: "AI SOC Analyst 3.0",
    badge: "GUARDRAILS + CITATIONS",
    title: "Evidence-Grounded Copilot",
    metrics: [
      { label: "Tool Policy", val: "14 Allowlisted", tone: "text-[#00D9FF]" },
      { label: "Prompt Guard", val: "NFKC + Isolation", tone: "text-[#10B981]" },
      { label: "Privacy Mode", val: "Local Deterministic", tone: "text-[#C084FC]" },
      { label: "Approval", val: "Human Required", tone: "text-[#F59E0B]" },
    ],
    summary:
      "Streams allowlisted investigation steps over SSE, redacts secrets, isolates untrusted telemetry, and cites verified observed facts.",
  },
  {
    id: "lab",
    label: "Detection Lab",
    badge: "ZERO PROD WRITES",
    title: "Isolated Replay & Fixture Harness",
    metrics: [
      { label: "Isolation", val: "Read-Only Rules", tone: "text-[#10B981]" },
      { label: "Fixture Packs", val: "Curated + JSON", tone: "text-[#00D9FF]" },
      { label: "Metrics", val: "Precision / F1 / FPR", tone: "text-[#C084FC]" },
      { label: "Prod DB Impact", val: "0 Rows Mutated", tone: "text-[#10B981]" },
    ],
    summary:
      "Evaluate deterministic rules and active ML models against synthetic attack packs or read-only historical snapshots safely.",
  },
] as const;

const CAPABILITIES = [
  {
    icon: Activity,
    title: "Hybrid Detection Engine",
    desc: "Combines versioned deterministic rules, window correlation, threat intelligence, and SHA-256-verified ML models.",
    accent: "cyan" as const,
  },
  {
    icon: Bot,
    title: "AI SOC Analyst 3.0",
    desc: "Multi-layer prompt-injection guardrails, secret redaction, allowlisted tools, and deterministic offline fallback.",
    accent: "ai" as const,
  },
  {
    icon: BrainCircuit,
    title: "Leak-Free ML Pipeline",
    desc: "16 pre-detection features, chronological 3-way splits, Logistic Regression, Random Forest, and Isolation Forest.",
    accent: "blue" as const,
  },
  {
    icon: FlaskConical,
    title: "ThreatScope Detection Lab",
    desc: "Isolated defensive validation workspace for synthetic fixtures and read-only replay with zero production writes.",
    accent: "emerald" as const,
  },
  {
    icon: Network,
    title: "Hunting Graph & MITRE ATT&CK",
    desc: "Zoomable, pannable entity topology (IP -> User -> Endpoint -> Host) and live MITRE tactic coverage.",
    accent: "amber" as const,
  },
  {
    icon: Lock,
    title: "Hardened RBAC & Sessions",
    desc: "Argon2 hashing, JWT jti revocation, least-privilege onboarding, WebSocket limits, and immutable audit logs.",
    accent: "critical" as const,
  },
];

const STACK = [
  "Next.js 16 + React 19",
  "TypeScript + Tailwind CSS",
  "FastAPI + SQLAlchemy",
  "PostgreSQL 16 + Alembic",
  "Redis 7 + Celery",
  "Scikit-learn + Joblib",
  "Argon2 + WebSockets",
  "Docker Compose + CI",
];

const GITHUB_URL = "https://github.com/Prathambhonge01/ThreatScope";

export const PublicLandingPage: React.FC = () => {
  const { switchDemoRole } = useAuth();
  const [activeTab, setActiveTab] = useState<(typeof PREVIEW_TABS)[number]["id"]>("overview");
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState<string | null>(null);

  const preview = PREVIEW_TABS.find((t) => t.id === activeTab) || PREVIEW_TABS[0];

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
    <div className="min-h-screen overflow-x-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)] ts-command-bg">
      {/* Public Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-[var(--glass-border)] bg-[var(--glass-bg)] backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <BrandLogo />
            <Badge variant="cyan" size="xs" className="hidden sm:inline-flex">
              v3.0.0
            </Badge>
          </div>

          <nav className="hidden lg:flex items-center gap-6 text-xs text-[var(--text-secondary)]">
            <a href="#capabilities" className="hover:text-[var(--text-primary)] transition-colors">
              Capabilities
            </a>
            <a href="#architecture" className="hover:text-[var(--text-primary)] transition-colors">
              Architecture
            </a>
            <a href="#verification" className="hover:text-[var(--text-primary)] transition-colors">
              Verification
            </a>
            <a
              href={`${GITHUB_URL}/releases/tag/v3.0.0`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-[#00D9FF] transition-colors"
            >
              GitHub Release <ExternalLink className="h-3 w-3" />
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              loading={demoLoading}
              onClick={handleLaunchDemo}
            >
              <Sparkles className="h-3.5 w-3.5 text-[#F59E0B]" />
              Try Demo
            </Button>
            <Link
              href="/login"
              className="ts-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold"
            >
              Sign In <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-10 sm:py-14 space-y-16">
        {/* Hero Section */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35 }}
            className="lg:col-span-6 space-y-5"
          >
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="cyan" dot pulse>
                THREATSCOPE 3.0 RELEASE
              </Badge>
              <Badge variant="ai">MIDNIGHT INTELLIGENCE</Badge>
            </div>

            <h1 className="font-display text-3xl sm:text-5xl font-bold tracking-tight text-white leading-[1.1]">
              See threats.{" "}
              <span className="bg-gradient-to-r from-[#00D9FF] via-[#3B82F6] to-[#C084FC] bg-clip-text text-transparent">
                Understand risks.
              </span>{" "}
              Stay protected.
            </h1>

            <p className="text-sm sm:text-base text-[var(--text-secondary)] leading-relaxed max-w-xl">
              An evidence-grounded Security Operations Center platform uniting deterministic
              detection rules, leak-free scikit-learn models, an isolated Detection Lab, and a
              guardrailed AI SOC Analyst.
            </p>

            {demoError && (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
                {demoError}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href="/login"
                className="ts-btn-primary inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-semibold"
              >
                <ShieldCheck className="h-4 w-4" />
                Sign In to Command Center
              </Link>
              <Button
                type="button"
                variant="ai"
                loading={demoLoading}
                onClick={handleLaunchDemo}
              >
                <Sparkles className="h-4 w-4" />
                Launch Isolated Demo (Synthetic)
              </Button>
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-[var(--border-default)] bg-[var(--bg-card)] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
              >
                <Terminal className="h-3.5 w-3.5 text-[#00D9FF]" />
                View Source
              </a>
            </div>
          </motion.div>

          {/* Interactive Synthetic Workspace Preview */}
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: 0.08 }}
            className="lg:col-span-6"
          >
            <SocCard glass className="p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {PREVIEW_TABS.map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setActiveTab(tab.id)}
                      className={cn(
                        "px-2.5 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer",
                        activeTab === tab.id
                          ? "bg-[#00D9FF]/15 text-[#00D9FF] border border-[#00D9FF]/40"
                          : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-transparent"
                      )}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
                <Badge variant="demo" size="xs">
                  {preview.badge}
                </Badge>
              </div>

              <div className="ts-inset rounded-xl p-4 space-y-3">
                <div className="font-display text-sm font-semibold text-[var(--text-primary)]">
                  {preview.title}
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  {preview.metrics.map((m) => (
                    <div
                      key={m.label}
                      className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-card)] p-3"
                    >
                      <div className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                        {m.label}
                      </div>
                      <div className={cn("text-sm font-mono font-bold mt-0.5 ts-tabular", m.tone)}>
                        {m.val}
                      </div>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                  {preview.summary}
                </p>
              </div>
            </SocCard>
          </motion.div>
        </section>

        {/* Capabilities Grid */}
        <section id="capabilities" className="space-y-5">
          <div>
            <div className="ts-eyebrow">PLATFORM CAPABILITIES</div>
            <h2 className="font-display text-2xl font-bold text-[var(--text-primary)] mt-1">
              Built for Defensive Clarity &amp; Scientific Rigor
            </h2>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <SocCard key={cap.title} interactive accent={cap.accent} className="p-5 space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <div className="h-8 w-8 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-default)] flex items-center justify-center text-[#00D9FF]">
                      <Icon className="h-4 w-4" />
                    </div>
                    <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">
                      {cap.title}
                    </h3>
                  </div>
                  <p className="text-xs text-[var(--text-secondary)] leading-relaxed">{cap.desc}</p>
                </SocCard>
              );
            })}
          </div>
        </section>

        {/* Architecture & Technology Stack */}
        <section id="architecture" className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <SocCard glass className="lg:col-span-7 p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-[#8B5CF6]" />
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Modular Security Architecture
              </h2>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="ts-inset rounded-xl p-3.5 space-y-1">
                <div className="font-mono text-[10px] text-[#00D9FF] uppercase">1. Edge &amp; UI</div>
                <div className="font-semibold text-[var(--text-primary)]">Next.js 16 + App Router</div>
                <p className="text-[var(--text-secondary)]">
                  25 routes, Midnight Intelligence design tokens, Playwright-audited responsive views.
                </p>
              </div>
              <div className="ts-inset rounded-xl p-3.5 space-y-1">
                <div className="font-mono text-[10px] text-[#C084FC] uppercase">2. Core API</div>
                <div className="font-semibold text-[var(--text-primary)]">FastAPI + Hybrid Engine</div>
                <p className="text-[var(--text-secondary)]">
                  JWT `jti` sessions, RBAC, rule + ML fusion, and allowlisted AI SOC Analyst tools.
                </p>
              </div>
              <div className="ts-inset rounded-xl p-3.5 space-y-1">
                <div className="font-mono text-[10px] text-[#10B981] uppercase">3. Data &amp; Workers</div>
                <div className="font-semibold text-[var(--text-primary)]">Postgres + Redis + Celery</div>
                <p className="text-[var(--text-secondary)]">
                  Alembic-managed schema, isolated Docker internal network, and async ML/retention jobs.
                </p>
              </div>
            </div>
          </SocCard>

          <SocCard className="lg:col-span-5 p-6 space-y-4">
            <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
              Technology Stack
            </h2>
            <div className="flex flex-wrap gap-2">
              {STACK.map((item) => (
                <span
                  key={item}
                  className="px-2.5 py-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-inset)] text-xs font-mono text-[var(--text-secondary)]"
                >
                  {item}
                </span>
              ))}
            </div>
            <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
              Note: Public Vercel deployments run FastAPI serverless with ephemeral SQLite (`/tmp`)
              for isolated demonstration; persistent PostgreSQL, Redis, Celery workers, and live
              WebSockets run in the full Docker Compose deployment.
            </p>
          </SocCard>
        </section>

        {/* Verified Engineering Achievements & Documentation */}
        <section id="verification" className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <SocCard accent="emerald" className="lg:col-span-7 p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Verified Engineering Milestones (v3.0.0)
              </h2>
              <Badge variant="success">CI + INFRA PASSED</Badge>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="ts-inset rounded-xl p-3">
                <div className="font-mono text-lg font-bold text-[#10B981]">38 / 38</div>
                <div className="text-[11px] text-[var(--text-secondary)]">Backend pytest suite</div>
              </div>
              <div className="ts-inset rounded-xl p-3">
                <div className="font-mono text-lg font-bold text-[#00D9FF]">25 / 25</div>
                <div className="text-[11px] text-[var(--text-secondary)]">Next.js routes built</div>
              </div>
              <div className="ts-inset rounded-xl p-3">
                <div className="font-mono text-lg font-bold text-[#C084FC]">19 / 19</div>
                <div className="text-[11px] text-[var(--text-secondary)]">Playwright UI routes</div>
              </div>
              <div className="ts-inset rounded-xl p-3">
                <div className="font-mono text-lg font-bold text-[#F59E0B]">5 / 5</div>
                <div className="text-[11px] text-[var(--text-secondary)]">Docker Compose CI</div>
              </div>
            </div>
          </SocCard>

          <SocCard className="lg:col-span-5 p-6 space-y-3">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-[#00D9FF]" />
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Documentation &amp; Release
              </h2>
            </div>
            <div className="space-y-2 text-xs">
              {[
                { label: "Release Tag v3.0.0", href: `${GITHUB_URL}/releases/tag/v3.0.0` },
                { label: "Final Release Audit (FINAL_RELEASE_AUDIT.md)", href: `${GITHUB_URL}/blob/main/FINAL_RELEASE_AUDIT.md` },
                { label: "System Architecture (ARCHITECTURE.md)", href: `${GITHUB_URL}/blob/main/ARCHITECTURE.md` },
                { label: "Repository README & Setup Guide", href: `${GITHUB_URL}/blob/main/README.md` },
              ].map((doc) => (
                <a
                  key={doc.label}
                  href={doc.href}
                  target="_blank"
                  rel="noreferrer"
                  className="ts-inset rounded-xl px-3.5 py-2 flex items-center justify-between text-[var(--text-secondary)] hover:text-[#00D9FF] hover:border-[#00D9FF]/45 transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#10B981]" />
                    {doc.label}
                  </span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              ))}
            </div>
          </SocCard>
        </section>
      </main>
    </div>
  );
};

