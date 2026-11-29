# ThreatScope 3.0 — Implementation Plan

## Scope & Principles

ThreatScope 3.0 is an incremental engineering maturity, intelligence, and UX upgrade built on top of ThreatScope 2.0 (`Next.js 16`, `React`, `TypeScript`, `Tailwind CSS`, `Framer Motion`, `Recharts`, `FastAPI`, `SQLAlchemy`, `Alembic`, `PostgreSQL/SQLite`, `Redis/Celery`, `scikit-learn`).

- Preserve all existing working endpoints, pages, and tests.
- Never fabricate telemetry, AI conclusions, or ML metrics.
- Execute and verify one phase at a time before proceeding.

---

## Confirmed Faults Identified During Repository Inspection (Baseline: v2.0.0)

| # | Area | Confirmed Fault | Affected Components |
|---|---|---|---|
| F1 | Production Config | `lifespan` only logs a warning when `IS_PRODUCTION` uses default `JWT_SECRET`; wildcard CORS or `ENABLE_DEMO_AUTH=true` in strict `production`/`prod` are not blocked at startup. | `backend/app/config.py`, `backend/app/main.py` |
| F2 | Account Onboarding | `/api/auth/register` defaults new self-registered users to `analyst` (mutating role) instead of least-privilege `viewer`. | `backend/app/routers/auth_users.py` |
| F3 | Session Lifecycle | JWTs have no `jti` and no server-side `UserSession` store; no `/api/auth/logout`, `/api/auth/sessions`, or token revocation exists. Failed logins are not audited. | `backend/app/models.py`, `backend/app/auth.py`, `backend/app/routers/auth_users.py`, `frontend/lib/auth-context.tsx` |
| F4 | Admin Separation | `POST /api/ml/models/{version_id}/activate` uses `require_analyst` instead of `require_admin`. | `backend/app/routers/ml.py`, `frontend/app/ml-analytics/page.tsx` |
| F5 | Demo Isolation | Demo JWTs carry no `is_demo` claim; UI lacks an explicit `DEMO` environment banner when demo sessions are active. | `backend/app/routers/auth_users.py`, `frontend/components/AppShell.tsx` |
| F6 | WebSocket Hardening | `ConnectionManager` has no global or per-user connection caps and does not reject revoked sessions (`jti`). | `backend/app/ws.py`, `backend/app/main.py` |
| F7 | ML Scientific Rigor | No 3-way train/validation/test split, no dataset registry/provenance/duplicate checks, synchronous training blocks request workers, no artifact SHA-256 integrity verification. | `backend/app/ml/*` (Phase 2) |
| F8 | Hybrid Detection | Rule-based ingestion does not yet fuse compatible trained ML model predictions as an independently traceable signal. | `backend/app/services/ingestion.py` (Phase 3) |
| F9 | AI Evidence Verification | AI Analyst relies primarily on regex guardrails and lacks explicit fact vs. hypothesis vs. uncertainty verification and provider budget/timeout telemetry. | `backend/app/agent.py`, `backend/app/services/ai_guardrails.py` (Phase 4) |

---

## Phased Roadmap & Acceptance Criteria

### Phase 1 — Security Hardening & Foundation (Active)
- **Changes**:
  - Add `validate_production_configuration()` in `backend/app/config.py` (strict fail-fast in `production`/`prod` for default `JWT_SECRET`, wildcard CORS, and unsafe `ENABLE_DEMO_AUTH=true`) without exposing secret values.
  - Add `UserSession` model (`jti`, `user_id`, `role`, `ip_address`, `user_agent`, `is_demo`, `expires_at`, `revoked_at`, `created_at`), JWT `jti` + `is_demo` claims, `POST /api/auth/logout`, `POST /api/auth/logout-all`, `GET /api/auth/sessions`, `POST /api/auth/sessions/{jti}/revoke`, and `AUTH_LOGIN_FAILED` audit logging.
  - Enforce least-privilege `viewer` role on `/api/auth/register`.
  - Restrict `POST /api/ml/models/{version_id}/activate` to `require_admin` and update UI button gating (`isAdmin`).
  - Add WebSocket global/per-user connection caps, revoked-session enforcement, and connection stats in `backend/app/ws.py` + `main.py`.
  - Update `frontend/lib/auth-context.tsx` to revoke server sessions on `logout()`, and display a clear `DEMO` environment indicator in `frontend/components/AppShell.tsx`.
- **Acceptance Criteria**:
  - Production config validator rejects default secrets, wildcard CORS, and demo auth in strict `production`/`prod` mode.
  - Revoked or logged-out tokens are rejected with `401` on HTTP endpoints and `1008` on WebSockets.
  - Self-registration always assigns `viewer`.
  - Only `admin` can activate ML models (`analyst` receives `403`).
  - WebSocket enforces per-user and global limits cleanly.
  - All existing + new security tests pass, frontend lint and production build pass.

### Phase 2 — Machine Learning Correctness
- Dataset registry & quality checks (provenance, missing values, duplicates, schema version, training readiness), chronological 3-way train/val/test split, background training jobs with status tracking, SHA-256 artifact integrity verification, rollback/comparison.

### Phase 3 — ThreatScope Hybrid Detection Engine
- Independent rule + compatible ML prediction fusion inside ingestion with traceable per-signal evidence, graceful fallback when ML is untrained/incompatible, and strict detection-vs-containment separation.

### Phase 4 — AI SOC Analyst 3.0
- Multi-layer prompt-injection defense, structured fact/hypothesis/uncertainty verification, execution budgets, sensitive-data redaction, provider diagnostics, and synthetic AI evaluation suite.

### Phase 5 — Backend & Database Reliability
- Consolidate legacy modules, authoritative Alembic migrations, concurrency-safe idempotency, Celery job states/retries, real multi-component health checks.

### Phase 6 — Premium UI/UX Design System (Midnight Intelligence)
- Refined `#050810`–`#162033` dark & light palette tokens, glass surfaces, typography scale, responsive tables/dialogs.

### Phase 7 — Advanced Animations & Visual Effects
- Standardized motion timing tokens, state-accurate AI Intelligence Orb, Minimal/Balanced/Cinematic modes, offscreen pausing, reduced-motion compliance.

### Phase 8 — Dashboard & Workspace Improvements
- Customizable dashboard widget visibility/order/density, Event Explorer saved views & columns, Investigation Graph zoom/pan/timeline filters, split-panel AI workspace.

### Phase 9 — ThreatScope Detection Lab
- Isolated defensive lab workspace for synthetic fixture & historical replay evaluation without touching production telemetry.

### Phase 10 — Performance Optimization
- Measured frontend bundle/render optimization and backend query/model-caching improvements targeting 8 GB RAM laptops.

### Phase 11 — Testing & Quality Assurance
- Expanded backend, security, ML, AI, accessibility, and E2E verification with full `TEST_REPORT.md` ledger.

### Phase 12 — Deployment & Documentation
- Final Docker/Compose resource limits, private networking, migration verification, updated `README.md`, and limitations disclosure.

