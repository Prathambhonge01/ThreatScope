import React from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";

export default function ArchitecturePage() {
  return (
    <div className="min-h-screen overflow-x-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <header className="border-b border-[var(--border-default)] bg-[var(--bg-secondary)]">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-2">
          <div className="flex items-center gap-3 min-w-0">
            <Link href="/">
              <BrandLogo />
            </Link>
            <span className="hidden sm:inline-block font-mono text-[11px] px-2 py-0.5 rounded border border-[var(--border-default)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
              Architecture
            </span>
          </div>
          <div className="flex items-center gap-2 sm:gap-3 text-xs shrink-0">
            <Link href="/" className="inline-flex items-center gap-1 text-[var(--text-secondary)] hover:text-[#58A6FF]">
              <ArrowLeft className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Overview</span>
            </Link>
            <Link href="/about" className="hidden sm:inline text-[var(--text-secondary)] hover:text-[#58A6FF]">
              About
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

      <main className="max-w-5xl mx-auto px-4 sm:px-6 py-10 space-y-8 text-xs leading-relaxed">
        <section className="space-y-2">
          <h1 className="font-display text-2xl font-bold text-[var(--text-primary)]">
            ThreatScope 3.0 System Architecture
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Modular monolith architecture separating edge presentation, authenticated APIs, hybrid
            detection, machine learning pipelines, and asynchronous background workers.
          </p>
        </section>

        {/* Clean Technical Diagram */}
        <section className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Component Topology &amp; Data Flow
          </h2>
          <div className="overflow-x-auto">
            <svg viewBox="0 0 880 230" className="w-full min-w-[660px] bg-[var(--bg-inset)] border border-[var(--border-default)] rounded-md">
              <rect x="24" y="70" width="170" height="90" rx="6" fill="#161B22" stroke="#30363D" />
              <text x="109" y="102" textAnchor="middle" fill="#E6EDF3" fontSize="13" fontWeight="bold">Next.js 16 Frontend</text>
              <text x="109" y="122" textAnchor="middle" fill="#8B949E" fontSize="11" fontFamily="monospace">26 App Router Routes</text>
              <text x="109" y="140" textAnchor="middle" fill="#58A6FF" fontSize="11" fontFamily="monospace">HTTPS / SSE / WSS</text>

              <line x1="194" y1="115" x2="254" y2="115" stroke="#58A6FF" strokeWidth="1.5" />

              <rect x="254" y="40" width="210" height="150" rx="6" fill="#161B22" stroke="#30363D" />
              <text x="359" y="68" textAnchor="middle" fill="#E6EDF3" fontSize="13" fontWeight="bold">FastAPI Backend</text>
              <text x="359" y="90" textAnchor="middle" fill="#8B949E" fontSize="11" fontFamily="monospace">JWT jti + RBAC + Rate Limit</text>
              <text x="359" y="112" textAnchor="middle" fill="#58A6FF" fontSize="11" fontFamily="monospace">Hybrid Detection Engine</text>
              <text x="359" y="134" textAnchor="middle" fill="#A78BFA" fontSize="11" fontFamily="monospace">ML Pipeline (LR / RF / IF)</text>
              <text x="359" y="156" textAnchor="middle" fill="#A78BFA" fontSize="11" fontFamily="monospace">AI Analyst (14 Tools + Guardrails)</text>
              <text x="359" y="176" textAnchor="middle" fill="#3FB950" fontSize="11" fontFamily="monospace">Isolated Detection Lab</text>

              <line x1="464" y1="80" x2="544" y2="58" stroke="#30363D" strokeWidth="1.5" />
              <line x1="464" y1="150" x2="544" y2="165" stroke="#30363D" strokeWidth="1.5" />

              <rect x="544" y="20" width="310" height="76" rx="6" fill="#161B22" stroke="#30363D" />
              <text x="699" y="48" textAnchor="middle" fill="#E6EDF3" fontSize="13" fontWeight="bold">PostgreSQL 16 + Alembic</text>
              <text x="699" y="68" textAnchor="middle" fill="#8B949E" fontSize="11" fontFamily="monospace">16 Tables • Idempotency • Audit Logs</text>

              <rect x="544" y="124" width="310" height="84" rx="6" fill="#161B22" stroke="#30363D" />
              <text x="699" y="152" textAnchor="middle" fill="#E6EDF3" fontSize="13" fontWeight="bold">Redis 7 + Celery Worker</text>
              <text x="699" y="172" textAnchor="middle" fill="#8B949E" fontSize="11" fontFamily="monospace">Async ML Jobs • Retention • TTL Cache</text>
              <text x="699" y="190" textAnchor="middle" fill="#3FB950" fontSize="11" fontFamily="monospace">threatscope_internal Docker Network</text>
            </svg>
          </div>
        </section>

        {/* Detailed Workflows */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              1. Next.js Frontend &amp; FastAPI Backend
            </h2>
            <p className="text-[var(--text-secondary)]">
              The Next.js 16 App Router frontend communicates with FastAPI over REST, SSE (`/api/agent/investigate/stream`),
              and authenticated WebSockets (`/ws/feed`). All private routes enforce Argon2-hashed
              credentials, JWT `jti` session revocation checks, and `admin` / `analyst` / `viewer` RBAC.
            </p>
          </div>

          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              2. PostgreSQL, Alembic, Redis &amp; Celery
            </h2>
            <p className="text-[var(--text-secondary)]">
              Alembic manages the 16-table schema (`0001_initial`). Concurrent duplicate ingestion
              races resolve cleanly via `IntegrityError` rollback on `idempotency_key`. Redis brokers
              Celery tasks (`train_ml_pipeline_task`, `apply_retention_task`, `worker_ping_task`)
              with transient error classification and soft/hard time limits.
            </p>
          </div>

          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              3. Hybrid Detection &amp; ML Lifecycle
            </h2>
            <p className="text-[var(--text-secondary)]">
              Normalized telemetry is evaluated against versioned `DetectionRule` rows and
              point-in-time correlation windows, then fused with compatible active scikit-learn
              models (`fuse_detection_signals()`). Training uses 16 pre-detection features,
              chronological 3-way splits, and SHA-256-verified joblib artifacts cached via `lru_cache(maxsize=4)`.
            </p>
          </div>

          <div className="border border-[var(--border-default)] rounded-md bg-[var(--bg-card)] p-5 space-y-2">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              4. AI Workflow, Docker &amp; Vercel Demo Scope
            </h2>
            <p className="text-[var(--text-secondary)]">
              The AI SOC Analyst runs 14 allowlisted read-only/draft tools behind Unicode `Cf`
              stripping and secret redaction, defaulting to deterministic local synthesis. In Docker
              Compose, `postgres` and `redis` reside on an `internal: true` network; on public
              Vercel, FastAPI runs serverless with ephemeral `/tmp` SQLite for isolated synthetic
              demonstrations only.
            </p>
          </div>
        </section>
      </main>
    </div>
  );
}

