# Changelog

All notable changes to ThreatScope are documented in this file.

## [3.0.0] — 2026-11-30 (Phases 12–14: Deployment, Release Validation & Linux Infra CI)

### Added
- `.github/workflows/infra-integration.yml` — Isolated `ubuntu-latest` Docker Compose integration workflow validating all 5 containers (`postgres`, `redis`, `api`, `worker`, `web`), Alembic migrations, Redis & Celery worker ping, authenticated `/ws/feed` WebSocket, ML training & hybrid detection, AI deterministic fallback, `pg_dump` backup/restore, and `docker stats`.
- `FINAL_RELEASE_AUDIT.md` — Complete release validation ledger covering local runtime, Playwright 19-route/4-viewport audit, memory/latency measurements, and explicit infrastructure blockers on Windows.

### Changed
- `backend/app/routers/telemetry.py` — Reduced Redis health-probe `socket_connect_timeout` and `socket_timeout` to `0.15s` without misrepresenting unreachable services as healthy.
- `backend/app/config.py` & `frontend/components/BrandLogo.tsx` — Aligned runtime API `VERSION` (`3.0.0`) and UI brand badge (`3.0`).
- `docker-compose.yml` — Added isolated `threatscope_internal` (`internal: true`) network for PostgreSQL and Redis, `127.0.0.1`-bound edge ports for `api` and `web`, `ALLOW_EXTERNAL_AI_PROVIDERS` and `JWT_SECRET` environment wiring, and 8 GB RAM-calibrated `mem_limit` / `cpus` caps across all 5 services.
- `README.md` & `ARCHITECTURE.md` — Upgraded documentation to ThreatScope 3.0 (Hybrid Detection Engine, AI SOC Analyst 3.0, ThreatScope Detection Lab, Midnight Intelligence UI, Performance Optimizations, and Known Limitations & Scope Boundaries).

## [3.0.0-alpha.11] — 2026-11-29 (Phase 11: Testing & Quality Assurance)

### Added
- `backend/tests/test_phase11_qa_suite.py` — Cross-layer E2E & security QA suite (`test_e2e_ingest_lab_ai_incident_and_report_export`, `test_security_headers_and_private_api_auth_gate`, `test_gzip_compression_and_large_response_integrity`).
- Full Phase 11 QA ledger in `TEST_REPORT.md` covering 38/38 backend tests, strict TypeScript (`tsc --noEmit`), ESLint, and 25/25 Next.js production routes.

## [3.0.0-alpha.10] — 2026-11-29 (Phase 10: Performance Optimization)

### Added
- Bounded `@lru_cache(maxsize=4)` ML artifact bundle cache (`_load_verified_bundle_cached`, `clear_model_bundle_cache()`) in `backend/app/ml/registry.py` keyed by `(resolved_path, mtime_ns, expected_sha256)`.
- `GZipMiddleware(minimum_size=1024)` in `backend/app/main.py` for automatic compression of telemetry/graph/dashboard JSON payloads.
- `experimental.optimizePackageImports` (`lucide-react`, `recharts`, `framer-motion`) in `frontend/next.config.ts` and dynamic lazy-loading (`next/dynamic`, `ssr: false`) of `GeoThreatMap` in `frontend/app/page.tsx`.
- `test_ml_model_bundle_lru_cache_avoids_redundant_disk_loads` in `backend/tests/test_performance.py`.

## [3.0.0-alpha.9] — 2026-11-29 (Phase 9: ThreatScope Detection Lab)

### Added
- `backend/app/services/detection_lab.py` — Isolated defensive evaluation engine with curated synthetic fixture packs (`core_defensive_suite`, `auth_and_spray_suite`), custom JSON fixture support, optional read-only historical event replay, and Precision / Recall / F1 / FPR metrics without writing to `SecurityEvent`, `Alert`, `Incident`, `IPIntelligence`, or `MLPredictionLog`.
- `backend/app/routers/lab.py` & registration in `backend/app/main.py` — `GET /api/lab/fixtures` (authenticated) and `POST /api/lab/evaluate` (`require_analyst`).
- `frontend/app/detection-lab/page.tsx` & navigation link in `frontend/components/AppShell.tsx` — Dedicated ThreatScope Detection Lab workspace with isolation badge, fixture pack selector, threshold slider, custom JSON editor, and explainable outcome trace table.
- `backend/tests/test_phase9_detection_lab.py` — Regression test verifying auth, viewer `403` enforcement, synthetic + historical replay evaluation, and zero production DB mutations.

## [3.0.0-alpha.8] — 2026-11-29 (Phase 8: Dashboard & Workspace Improvements)

### Added
- **Customizable Dashboard** in `frontend/app/page.tsx`: Workspace Layout & Widget Customizer (`threatscope_dashboard_prefs_v1`) supporting per-widget visibility toggles, up/down section reordering, `comfortable`/`compact` density, and reset-to-default.
- **Event Explorer Saved Views & Column Controls** in `frontend/app/events/page.tsx`: Built-in + custom saved filter views (`threatscope_events_saved_views_v1`) and dynamic column visibility menu (`threatscope_events_cols_v1`).
- **Investigation Graph Zoom, Pan & Filters** in `frontend/app/hunting/page.tsx`: Interactive zoom (`60%`–`220%` buttons + Ctrl/wheel), drag-to-pan SVG canvas, entity-type filter (`all`/`ip`/`user`/`endpoint`/`host`), and minimum-risk slider (`0`–`90`).
- **Split-Panel AI Workspace** in `frontend/app/analyst/page.tsx`: `Split Panel: ON/OFF` layout toggle (`threatscope_analyst_split`) with independent scrollable launcher/queue and evidence inspector panes.

## [3.0.0-alpha.7] — 2026-11-29 (Phase 7: Advanced Animations & Visual Effects)

### Added
- `MOTION_TOKENS`, `useInViewPause()`, and state-accurate `AiIntelligenceOrb` (`idle`, `analyzing`, `streaming`, `verified`, `error`) in `frontend/components/Motion.tsx` with automatic offscreen, tab-visibility, and reduced-motion pausing.
- `VisualMode` (`minimal`, `balanced`, `cinematic`) and `shouldAnimate` / `pageVisible` state in `frontend/lib/ui-preferences.tsx`, plus a 3-mode Visual Effects selector in `frontend/app/settings/page.tsx`.
- `.ts-visual-minimal` and `.ts-cinematic` rules in `frontend/app/globals.css`.

### Changed
- Wired `AiIntelligenceOrb` into `frontend/app/analyst/page.tsx` (updated header to `AI SOC Analyst 3.0`) and `frontend/components/AnalystAgentPanel.tsx` driven by live investigation/streaming/approval/error states.
- Hardened `backend/tests/test_phase3_hybrid.py` against persistent-DB alert deduplication collisions using a 62,500-address `100.64.x.y` range and explicit pre-test alert cleanup.

## [3.0.0-alpha.6] — 2026-11-29 (Phase 6: Premium UI/UX Design System)

### Added
- `frontend/components/ui/Badge.tsx` — Semantic status/severity/environment badge primitive (`neutral`, `cyan`, `blue`, `ai`, `success`, `warning`, `critical`, `demo`) with optional animated dot indicator.
- `frontend/components/ui/DataTable.tsx` — Responsive `DataTableShell`, `DataTableHead` (with sticky backdrop-blur), `DataTableRow`, and `DataTableCell` (compact/comfortable density) with loading skeletons and empty state.
- Midnight Intelligence design tokens in `frontend/app/globals.css`: `--bg-canvas: #050810`, `--glass-bg`, `--glass-border`, `--surface-highlight`, `--status-critical-text`, `.ts-glass`, `.ts-tabular`, `.ts-eyebrow`, `.ts-kbd`, `.ts-table-shell`, `.ts-table-row`, and global `:focus-visible` ring.

### Changed
- Updated `frontend/app/layout.tsx` metadata title to `ThreatScope 3.0 — AI-Powered Cybersecurity Command Center`.
- Upgraded `SocCard` (`glass` prop) & `ErrorBanner` (theme-aware critical text) in `frontend/components/ui/Card.tsx`, `Button` (`focus-visible` ring & theme-aware danger text) in `frontend/components/ui/Button.tsx`, `Modal` (body scroll-lock & `ts-glass` surface) in `frontend/components/ui/Modal.tsx`, `PageHeader` (`glass` surface & `.ts-eyebrow`) in `frontend/components/ui/PageHeader.tsx`, and glass topbar/DEMO badge in `frontend/components/AppShell.tsx`.

## [3.0.0-alpha.5] — 2026-11-29 (Phase 5: Backend and Database Reliability)

### Added
- `TRANSIENT_ERRORS` (`ConnectionError`, `TimeoutError`, `OSError`) and `classify_task_error()` in `backend/app/celery_app.py`, alongside `worker_ping_task`, `train_ml_pipeline_task`, `apply_retention_task`, and TTL-cached `get_celery_worker_status()`.
- Multi-component `GET /api/system/health` diagnostics in `backend/app/routers/telemetry.py` with live `SELECT 1` database probe, `celery_worker` status, `components` matrix (`api`, `database`, `redis`, `celery_worker`, `websockets`, `ai_provider`, `ml_pipeline`), and `job_queues` counts from `MLTrainingJob`.
- 7-column **Platform Component Health Matrix** card in `frontend/app/system-health/page.tsx`.
- Phase 5 regression suite `backend/tests/test_phase5_reliability.py` (3 tests covering Celery error classification/registration, concurrent duplicate idempotency fallback, and multi-component system health).

### Changed
- `analyze_and_ingest_event()` in `backend/app/services/ingestion.py` now catches `IntegrityError`, rolls back, and resolves concurrent duplicate `idempotency_key` races cleanly to the existing `SecurityEvent` with `deduplicated=True`.
- Celery worker configuration in `backend/app/celery_app.py` now enables `worker_cancel_long_running_tasks_on_connection_loss=True`, `task_soft_time_limit=240`, and `task_time_limit=300`.

## [3.0.0-alpha.4] — 2026-11-29 (Phase 4: AI SOC Analyst 3.0)
### AI Engineering & Safety
- Upgraded `backend/app/services/ai_guardrails.py` with Unicode NFKC + invisible `Cf` character stripping, credential/JWT/API-key redaction (`redact_sensitive_data`), structural role-impersonation neutralization, `InvestigationBudget` tool/time limits, and `validate_structured_verification`.
- Added explicit `evidence_verification` (`observed_facts`, `model_assessments`, `hypotheses`, `uncertainty_notes`, `unsupported_claims_filtered`) and `provider_telemetry` (`provider`, `privacy_mode`, `token_usage`, `ALLOW_EXTERNAL_AI_PROVIDERS`) in `backend/app/agent.py`.
- Surfaced Verified Observed Facts, Hypotheses, Uncertainty Notes, and Privacy Mode badges in `frontend/app/analyst/page.tsx`.
- Added AI evaluation test suite (`backend/tests/test_phase4_ai_eval.py`).

## [3.0.0-alpha.3] — 2026-11-29 (Phase 3: ThreatScope Hybrid Detection Engine)
### Detection Engineering
- Added `backend/app/services/hybrid_detection.py` (`fuse_detection_signals`) combining deterministic rule scores, correlation signals, IP threat intel, and compatible active ML model predictions + companion Isolation Forest anomaly scores.
- Integrated hybrid fusion into `analyze_and_ingest_event()` (`backend/app/services/ingestion.py`), storing per-signal evidence and uncertainty in `detection_evidence["hybrid_assessment"]` and enriching generated alerts with rule + model explanations.
- Preserved rule-only fallback when ML is untrained, schema-incompatible, or fails SHA-256 integrity checks, and kept `response_status` strictly separated (`pending_review` vs. verified containment).

## [3.0.0-alpha.2] — 2026-11-29 (Phase 2: Machine Learning Correctness)
### Machine Learning & Data Engineering
- Added `DatasetVersion` model and `analyze_and_register_dataset()` (`backend/app/ml/datasets.py`) with schema versioning (`3.0.0`), duplicate detection & removal, missing/finite checks, explicit verified vs. weak label accounting, and training readiness status (`POST /api/ml/datasets/check`, `GET /api/ml/datasets`).
- Added chronological 3-way splitting (`chronological_three_way_split`) so model selection uses only the validation partition while keeping the final test partition untouched.
- Extended `evaluate_supervised_model()` with `false_negative_rate`, `dataset_size`, `evaluation_date`, and `model_version`.
- Added SHA-256 artifact digest generation (`save_model_bundle`) and pre-load integrity verification (`load_model_bundle`) rejecting tampered `.joblib` bundles.
- Added `MLTrainingJob` background job queue (`POST /api/ml/train-async`, `GET /api/ml/jobs`, `GET /api/ml/jobs/{job_uid}`, `POST /api/ml/jobs/{job_uid}/cancel`).
- Updated `/ml-analytics` UI to surface Dataset Quality, Background Training Job progress, 3-way split counts, FNR, and SHA-256 artifact fingerprints.

## [3.0.0-alpha.1] — 2026-11-29 (Phase 1: Security Hardening & Foundation)
### Security
- Added strict production configuration validation (`validate_production_configuration`) rejecting default `JWT_SECRET`, wildcard CORS origins, and enabled demo auth in strict `production`/`prod` mode.
- Added database-backed `UserSession` tracking with JWT `jti` claims, server-side logout (`/api/auth/logout`, `/api/auth/logout-all`), active session listing (`/api/auth/sessions`), and individual session revocation (`/api/auth/sessions/{jti}/revoke`).
- Added `AUTH_LOGIN_FAILED`, `AUTH_LOGOUT`, `AUTH_LOGOUT_ALL`, and `AUTH_SESSION_REVOKED` audit trail records.
- Enforced least-privilege `viewer` role on self-registration (`/api/auth/register`).
- Restricted ML model activation (`POST /api/ml/models/{version_id}/activate`) to `admin` users (`require_admin`).
- Tagged demonstration sessions with explicit `is_demo` JWT claims and surfaced a clear `DEMO` mode badge in the UI.
- Hardened WebSocket `/ws/feed` with revoked-session validation and global/per-user connection limits.

## [2.0.0] — 2026-11-29
- Completed ThreatScope 2.0 Phases 1–10: JWT/RBAC/WS auth, modular services + Alembic, Midnight SOC UI design system, 8-KPI dashboard & Live Monitoring, versioned detection rules & verified containment, scikit-learn ML pipeline & analytics, AI SOC Analyst 2.0 (guardrails, runbooks, MITRE, SSE), zoom/pan GeoMap, hunting graph, MITRE matrix, assets, collectors, Kanban incidents, SQL-aggregated performance improvements, hardened Dockerfiles, CI/CD, and deployment runbook.

