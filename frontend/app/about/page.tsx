import React from "react";
import Link from "next/link";
import Image from "next/image";
import { ArrowLeft, ExternalLink, GitBranch, User, GraduationCap } from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";

const GITHUB_URL = "https://github.com/Prathambhonge01/ThreatScope";

const MILESTONES = [
  { phase: "Phase 1", title: "Security Hardening & Foundation", commit: "8f2e855", summary: "Strict production config gate, JWT jti session revocation, RBAC, demo isolation, WS limits." },
  { phase: "Phase 2", title: "Machine Learning Correctness", commit: "68d798e", summary: "Dataset quality/provenance, 16 leak-free features, chronological 3-way splits, SHA-256 bundles." },
  { phase: "Phase 3", title: "Hybrid Detection Engine", commit: "b8ee4da", summary: "Deterministic rule + ML fusion with schema-mismatch skip and rule-only fallback." },
  { phase: "Phase 4", title: "AI SOC Analyst 3.0", commit: "6060bca", summary: "Unicode Cf stripping, secret redaction, allowlisted tools, deterministic local fallback." },
  { phase: "Phase 5", title: "Backend & Database Reliability", commit: "5d727f1", summary: "IntegrityError idempotency fallback, Celery error classification, multi-component health." },
  { phase: "Phase 6–8", title: "Design System, Motion & Workspaces", commit: "e7f7111", summary: "DataTable/Badge primitives, custom dashboard widgets, saved event views, graph zoom/pan." },
  { phase: "Phase 9", title: "ThreatScope Detection Lab", commit: "04226a6", summary: "Isolated synthetic & read-only historical replay evaluation with zero production DB writes." },
  { phase: "Phase 10–12", title: "Performance, QA & Hardened Compose", commit: "693ae68", summary: "ML LRU bundle cache, GZipMiddleware, 38-test QA suite, internal Docker network & limits." },
  { phase: "Phase 13–14", title: "Release Validation & Linux Infra CI", commit: "31d1089", summary: "Ubuntu 5-container Docker Compose CI (46364248172) + v3.0.0 release tag." },
  { phase: "UI Polish", title: "Graphite Engineering Redesign", commit: "c342f5c", summary: "Replaced generic SaaS styling with #0D1117 Graphite tokens, /about, and /architecture." },
];

export default function AboutProjectPage() {
  return (
    <div className="min-h-screen overflow-x-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <header className="border-b border-[var(--border-default)] bg-[var(--bg-secondary)]">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-2">
          <div className="flex items-center gap-3 min-w-0">
            <Link href="/">
              <BrandLogo />
            </Link>
            <span className="hidden sm:inline-block font-mono text-[11px] px-2 py-0.5 rounded border border-[var(--border-default)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
              About
            </span>
          </div>
          <div className="flex items-center gap-2 sm:gap-3 text-xs shrink-0">
            <Link href="/" className="inline-flex items-center gap-1 text-[var(--text-secondary)] hover:text-[#58A6FF]">
              <ArrowLeft className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Overview</span>
            </Link>
            <Link href="/architecture" className="hidden sm:inline text-[var(--text-secondary)] hover:text-[#58A6FF]">
              Architecture
            </Link>
            <Link
              href="/login"
              className="px-3 py-1.5 rounded-md border border-[var(--border-default)] bg-[var(--bg-elevated)] text-[var(--text-primary)]"
            >
              Sign In
            </Link>
          </div>
        </div>
      </header>

      <main className="max-w-5xl mx-auto px-4 sm:px-6 py-10 space-y-8">
        {/* Header & Developer Identity */}
        <section className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="font-display text-2xl font-bold text-[var(--text-primary)]">
                About ThreatScope
              </h1>
              <p className="text-sm text-[var(--text-secondary)] mt-1">
                Full-stack cybersecurity monitoring, hybrid ML detection, and evidence-grounded AI investigation platform.
              </p>
            </div>
            <a
              href={`${GITHUB_URL}/releases/tag/v3.0.0`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-[var(--border-default)] bg-[var(--bg-elevated)] font-mono text-xs text-[#58A6FF]"
            >
              <GitBranch className="h-3.5 w-3.5" /> v3.0.0 <ExternalLink className="h-3 w-3" />
            </a>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 border-t border-[var(--border-default)] text-xs">
            <div className="ts-inset p-3 space-y-1">
              <div className="font-mono text-[11px] text-[var(--text-muted)] flex items-center gap-1.5">
                <User className="h-3.5 w-3.5 text-[#58A6FF]" /> Developer
              </div>
              <div className="font-semibold text-[var(--text-primary)]">Pratham Vijay Bhonge</div>
            </div>
            <div className="ts-inset p-3 space-y-1">
              <div className="font-mono text-[11px] text-[var(--text-muted)] flex items-center gap-1.5">
                <GraduationCap className="h-3.5 w-3.5 text-[#3FB950]" /> Institution
              </div>
              <div className="font-semibold text-[var(--text-primary)]">
                Bajaj Institute of Technology, Wardha
              </div>
            </div>
            <div className="ts-inset p-3 space-y-1">
              <div className="font-mono text-[11px] text-[var(--text-muted)]">Department</div>
              <div className="font-semibold text-[var(--text-primary)]">Computer Engineering</div>
            </div>
          </div>
        </section>

        {/* Motivation, Problem Statement & Objectives */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs leading-relaxed">
          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2.5">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Project Motivation &amp; Problem Statement
            </h2>
            <p className="text-[var(--text-secondary)]">
              Modern Security Operations Centers (SOCs) deal with noisy telemetry fragmented across
              log collectors, rule engines, machine learning classifiers, and incident trackers.
              Standalone rule engines struggle with subtle multi-event anomalies, while uncalibrated
              ML or unconstrained LLM wrappers risk target leakage, hallucinated findings, and
              unsafe automated actions.
            </p>
            <p className="text-[var(--text-secondary)]">
              ThreatScope was built to study how deterministic rules, scientifically valid ML
              pipelines, and guardrailed AI assistants can operate together in a single transparent,
              human-reviewed engineering platform.
            </p>
          </div>

          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2.5">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Development Objectives
            </h2>
            <ul className="space-y-1.5 text-[var(--text-secondary)] list-disc pl-4">
              <li>Build a reliable ingestion, normalization, correlation, and incident triage pipeline.</li>
              <li>Eliminate ML data leakage using 16 pre-detection features and chronological 3-way splits.</li>
              <li>Constrain AI investigations to allowlisted read-only tools with prompt-injection isolation and deterministic local fallback.</li>
              <li>Provide an isolated Detection Lab for synthetic and read-only replay evaluation without mutating production tables.</li>
              <li>Verify security, reliability, and containerized deployment via automated CI.</li>
            </ul>
          </div>
        </section>

        {/* Development Methodology (Human + AI-Assisted Transparency) */}
        <section className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-6 space-y-3 text-xs leading-relaxed">
          <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
            Development Methodology (Human &amp; AI-Assisted Contributions)
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="ts-inset p-4 space-y-1.5">
              <div className="font-semibold text-[#58A6FF]">Human Engineering Contributions</div>
              <p className="text-[var(--text-secondary)]">
                System architecture, security requirements, RBAC and session lifecycle design, ML
                leakage prevention rules, UI/UX direction (Graphite Engineering system), manual
                testing, review of all generated code, and final release governance.
              </p>
            </div>
            <div className="ts-inset p-4 space-y-1.5">
              <div className="font-semibold text-[#A78BFA]">AI-Assisted Tooling</div>
              <p className="text-[var(--text-secondary)]">
                AI coding assistants were used to accelerate boilerplate refactoring, test
                scaffolding, and documentation drafting. Every behavioral change, security boundary,
                and verification claim was executed and checked against real command and CI outputs.
              </p>
            </div>
          </div>
        </section>

        {/* Technical Challenges, ML, Testing & Release History */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs leading-relaxed">
          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Technical Challenges &amp; Engineering Decisions
            </h2>
            <ul className="space-y-1.5 text-[var(--text-secondary)] list-disc pl-4">
              <li>
                <strong>Target Leakage Prevention:</strong> Excluded post-detection fields
                (`risk_score`, `severity`, `rule_triggered`) from ML feature vectors.
              </li>
              <li>
                <strong>Concurrent Ingestion Races:</strong> Added SQLAlchemy `IntegrityError`
                rollback fallback for duplicate `idempotency_key` submissions.
              </li>
              <li>
                <strong>Bounded Resource Footprint:</strong> Added bounded `lru_cache(maxsize=4)`
                on SHA-256-verified ML bundles and calibrated Docker Compose limits for 8 GB RAM hosts.
              </li>
              <li>
                <strong>AI Safety:</strong> Stripped invisible Unicode `Cf` characters, redacted
                secrets, and required human approval before incident creation.
              </li>
            </ul>
          </div>

          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Testing, Known Limitations &amp; Release History
            </h2>
            <ul className="space-y-1.5 text-[var(--text-secondary)] list-disc pl-4">
              <li>
                <strong>Testing:</strong> 38/38 backend `pytest` checks, Playwright 19-route audit,
                and `ubuntu-latest` 5-container Docker Compose CI (`v3.0.0`).
              </li>
              <li>
                <strong>Limitations:</strong> Vercel public demo runs on ephemeral `/tmp` SQLite
                without persistent Redis/Celery workers; GeoIP uses approximate local/cached lookups;
                external LLM APIs are disabled by default.
              </li>
              <li>
                <strong>Releases:</strong> ThreatScope 2.0 foundation &rarr; ThreatScope 3.0
                (`v3.0.0`, 14 engineering &amp; validation phases).
              </li>
            </ul>
            <div className="pt-2 flex flex-wrap gap-3 font-mono text-[11px]">
              <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="text-[#58A6FF] hover:underline">
                GitHub Repository &rarr;
              </a>
              <Link href="/architecture" className="text-[#58A6FF] hover:underline">
                Architecture Page &rarr;
              </Link>
            </div>
          </div>
        </section>

        {/* Genuine Development Milestones & Commit References */}
        <section className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Development Milestones &amp; Commit History
          </h2>
          <div className="ts-table-shell">
            <table className="w-full text-left text-xs ts-tabular">
              <thead className="border-b border-[var(--border-default)] bg-[var(--bg-elevated)] font-mono text-[11px] text-[var(--text-secondary)]">
                <tr>
                  <th className="px-3 py-2">Phase</th>
                  <th className="px-3 py-2">Milestone</th>
                  <th className="px-3 py-2">Commit</th>
                  <th className="px-3 py-2">Engineering Summary</th>
                </tr>
              </thead>
              <tbody>
                {MILESTONES.map((m) => (
                  <tr key={m.phase} className="ts-table-row">
                    <td className="px-3 py-2 font-mono text-[var(--text-muted)] whitespace-nowrap">{m.phase}</td>
                    <td className="px-3 py-2 font-medium text-[var(--text-primary)] whitespace-nowrap">{m.title}</td>
                    <td className="px-3 py-2 font-mono">
                      <a
                        href={`${GITHUB_URL}/commit/${m.commit}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[#58A6FF] hover:underline"
                      >
                        {m.commit}
                      </a>
                    </td>
                    <td className="px-3 py-2 text-[var(--text-secondary)]">{m.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Before & After UI Engineering Comparison */}
        <section className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Interface Evolution: SaaS Template &rarr; Graphite Engineering
            </h2>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Captured from live Vercel deployments before (`59fcfd7`) and after (`565f0a1`) removing glowing gradients and glassmorphism.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="border border-[var(--border-default)] rounded-md overflow-hidden bg-[var(--bg-inset)]">
              <div className="px-3 py-1.5 border-b border-[var(--border-default)] font-mono text-[11px] text-[var(--text-muted)]">
                Before — Midnight SaaS Landing (59fcfd7)
              </div>
              <Image
                src="/screenshots/before-midnight-landing.png"
                alt="Previous Midnight SaaS landing page design"
                width={1440}
                height={900}
                className="w-full h-auto block"
              />
            </div>
            <div className="border border-[var(--border-default)] rounded-md overflow-hidden bg-[var(--bg-inset)]">
              <div className="px-3 py-1.5 border-b border-[var(--border-default)] font-mono text-[11px] text-[#3FB950]">
                After — Graphite Engineering Landing (565f0a1)
              </div>
              <Image
                src="/screenshots/after-graphite-landing.png"
                alt="Graphite Engineering landing page design"
                width={1440}
                height={900}
                className="w-full h-auto block"
              />
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}

