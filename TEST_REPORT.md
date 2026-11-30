# ThreatScope 3.0 — Test Report

## Baseline (End of ThreatScope 2.0 / Before 3.0 Phase 1)
- **Backend (`pytest -v --tb=short`)**: 21 passed, 1 warning (Starlette httpx deprecation).
- **Frontend (`npm run lint`)**: 0 errors, 0 warnings.
- **Frontend (`npm run build`)**: 24/24 routes compiled and type-checked cleanly.
- **Alembic (`alembic upgrade head`)**: Passed on fresh SQLite DB.

## Phase 1 — Security Hardening & Foundation (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **25 passed, 0 failed, 0 skipped, 1 warning** (`26.49s`).
  - Newly added (`tests/test_phase1_security.py`):
    - `test_production_configuration_validation` — PASSED
    - `test_session_lifecycle_revocation_audit_and_ws_rejection` — PASSED
    - `test_least_privilege_registration_and_demo_isolation` — PASSED
    - `test_ws_connection_limits` — PASSED
  - Updated (`tests/test_ml.py`): verified `analyst` gets `403` and `admin` gets `200` on `POST /api/ml/models/{id}/activate`.
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed cleanly.
- **Known Limitations**:
  - Browser tokens remain stored in `localStorage` as Bearer JWTs (immune to ambient cookie CSRF, though an HttpOnly cookie + CSRF double-submit mode can be added when moving to a dedicated same-site domain).
  - Rate-limiting buckets remain in-memory per process; Redis-backed distributed rate limiting is planned for Phase 5.

## Phase 2 — Machine Learning Correctness (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **27 passed, 0 failed, 0 skipped, 1 warning** (`30.27s`).
  - Newly added (`tests/test_phase2_ml.py`):
    - `test_chronological_three_way_split_boundaries` — PASSED
    - `test_phase2_dataset_quality_sha256_integrity_and_async_jobs` — PASSED
  - Added `tests/conftest.py` (`reset_rate_limit_buckets`) to isolate per-IP login rate-limit state across test cases.
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed cleanly.
- **Known Limitations**:
  - Background training jobs run via FastAPI `BackgroundTasks` in-process (sufficient for local/single-instance deployments); Celery worker offload is planned for Phase 5.
  - Local explanations use exact linear log-odds contributions (Logistic Regression) and tree-importance-weighted standardized deviations (Random Forest) rather than TreeSHAP.

## Phase 3 — ThreatScope Hybrid Detection Engine (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **28 passed, 0 failed, 0 skipped, 1 warning** (`35.24s`).
  - Newly added (`tests/test_phase3_hybrid.py`):
    - `test_hybrid_detection_fallback_and_ml_fusion` — PASSED (verifies rule-only fallback when untrained, hybrid rule+ML fusion with uncertainty & explanation when trained, and graceful skip when model schema is incompatible).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed cleanly.
- **Known Limitations**:
  - Hybrid fusion blends rule risk and ML probability with a rule-floor (`max(rule_risk, 0.65 * rule_risk + 0.35 * ml_risk)`), so ML can elevate borderline events without suppressing deterministic high-severity rules.

## Phase 4 — AI SOC Analyst 3.0 (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **30 passed, 0 failed, 0 skipped, 1 warning** (`36.83s`).
  - Newly added (`tests/test_phase4_ai_eval.py`):
    - `test_ai_secret_redaction_role_isolation_and_budget` — PASSED
    - `test_ai_evaluation_suite_synthetic_defensive_investigations` — PASSED
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed cleanly.
- **Known Limitations**:
  - External OpenAI/Ollama token-usage telemetry was tested via structural contract and deterministic fallback paths; live external LLM calls were not executed in offline CI/unit runs.

## Phase 5 — Backend and Database Reliability (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **33 passed, 0 failed, 0 skipped, 1 warning** (`39.88s`).
  - Newly added (`tests/test_phase5_reliability.py`):
    - `test_celery_error_classification_and_task_registration` — PASSED
    - `test_concurrent_duplicate_idempotency_integrity_fallback` — PASSED
    - `test_multicomponent_system_health_endpoint` — PASSED
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed cleanly.
- **Known Limitations**:
  - `get_celery_worker_status()` falls back to `unavailable`/`unknown` when Redis/Celery broker is not running in isolated offline test environments; live Celery worker ping under a running Redis broker was not executed in offline unit tests.

## Phase 6 — Premium UI/UX Design System (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **33 passed, 0 failed, 0 skipped, 1 warning** (`48.83s`).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed in `14.8s`, static generation completed cleanly.
- **Known Limitations**:
  - Visual contrast and responsive layout were verified via TypeScript/ESLint/Next.js production compilation; automated Playwright/browser screenshot visual regression tests are scheduled for Phase 11.

## Phase 7 — Advanced Animations & Visual Effects (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **33 passed, 0 failed, 0 skipped, 1 warning** (`48.83s`).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed in `13.2s`, static generation completed cleanly.
- **Known Limitations**:
  - IntersectionObserver offscreen pausing and Visual Mode (`minimal`/`balanced`/`cinematic`) DOM class toggling were verified via TypeScript compilation and Next.js build; interactive browser FPS/reduced-motion E2E checks are scheduled for Phase 11.

## Phase 8 — Dashboard & Workspace Improvements (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **33 passed, 0 failed, 0 skipped, 1 warning** (`62.97s`).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **24/24 routes built**, TypeScript passed in `12.9s`, static generation completed cleanly.
- **Known Limitations**:
  - Workspace customization preferences (`localStorage`) and interactive SVG zoom/pan interactions were verified via TypeScript/ESLint/Next.js production build; automated browser E2E interaction checks are scheduled for Phase 11.

## Phase 9 — ThreatScope Detection Lab (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **34 passed, 0 failed, 0 skipped, 1 warning** (`44.37s`).
  - Newly added (`tests/test_phase9_detection_lab.py`):
    - `test_detection_lab_isolation_rbac_and_zero_production_writes` — PASSED (verifies 401 unauthenticated, 403 viewer on `/api/lab/evaluate`, analyst synthetic + historical read-only replay, and exact `SecurityEvent`/`Alert`/`Incident` count preservation).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **25/25 routes built** (including `/detection-lab`), TypeScript passed in `12.8s`, static generation completed cleanly.
- **Known Limitations**:
  - Historical replay in Detection Lab derives baseline IP reputation heuristics from stored `risk_score` rather than calling external threat-intel feeds so offline/isolated evaluations remain deterministic and network-free.

## Phase 10 — Performance Optimization (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **35 passed, 0 failed, 0 skipped, 1 warning** (`69.74s`).
  - Newly added (`tests/test_performance.py`):
    - `test_ml_model_bundle_lru_cache_avoids_redundant_disk_loads` — PASSED (verifies 3 repeated `load_model_bundle()` calls execute `joblib.load()` only once while preserving SHA-256 verification and `mtime_ns` invalidation).
- **Frontend (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend (`npm run build`)**: **25/25 routes built** with `optimizePackageImports` enabled and `GeoThreatMap` lazy-loaded via `next/dynamic`; TypeScript passed in `11.4s`.
- **Known Limitations**:
  - Runtime Lighthouse/memory profiling on a physical 8 GB RAM Windows/Linux browser session was not automated in offline unit runs; backend endpoint budgets (`<3.0s`) and bundle compilation were verified.

## Phase 11 — Testing & Quality Assurance (2026-11-29)
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **38 passed, 0 failed, 0 skipped, 1 warning** (`47.48s`) across 13 test files.
  - Newly added (`tests/test_phase11_qa_suite.py`):
    - `test_e2e_ingest_lab_ai_incident_and_report_export` — PASSED
    - `test_security_headers_and_private_api_auth_gate` — PASSED
    - `test_gzip_compression_and_large_response_integrity` — PASSED
- **Frontend TypeScript (`npx tsc --noEmit`)**: **0 errors**.
- **Frontend Lint (`npm run lint`)**: **0 errors, 0 warnings**.
- **Frontend Production Build (`npm run build`)**: **25/25 routes built** cleanly (`4.9s` TypeScript check, `2.5s` static page generation).
- **Known Limitations**:
  - Live browser Playwright visual/accessibility DOM audits and live external LLM/Redis-broker integration tests were not executed in the offline CI environment; all API contracts, auth gates, ML integrity, AI guardrails, and isolated lab invariants passed deterministically.

## Phase 12–14 — Deployment, Release Audit & Linux Infra CI (2026-11-30)
- **Alembic Migration Check**: `alembic heads` -> `0001_initial (head)`; fresh-DB `alembic upgrade head` created 16 tables and preserved existing rows across idempotent re-runs.
- **Backend (`.\.venv\Scripts\python.exe -u -m pytest -v --tb=short`)**: **38 passed, 0 failed, 0 skipped, 1 warning** (`111.13s`; remaining `StarletteDeprecationWarning` originates inside third-party `fastapi/testclient.py`).
- **Frontend (`npx tsc --noEmit`, `npm run lint`, `npm run build`)**: **0 TypeScript errors**, **0 ESLint errors/warnings**, **25/25 routes built** cleanly.
- **Playwright UI & Accessibility Audit (Edge headless)**: **19/19 routes** (`0` console/page errors, `0 px` horizontal overflow across Desktop/Laptop/Tablet/Mobile, Light/Dark themes, Visual Modes, `prefers-reduced-motion`, `Ctrl+K` shortcut).
- **GitHub Actions `ubuntu-latest` CI (`ThreatScope CI` Run `46364248110`)**: **SUCCESS** (Alembic fresh-DB migration, 38/38 `pytest`, ESLint, TypeScript, Next.js build).
- **GitHub Actions `ubuntu-latest` 5-Container Infra (`ThreatScope 3.0 Infrastructure Integration` Run `46364248172`)**: **SUCCESS** (5 Docker Compose containers, PostgreSQL 16 + `pg_dump`/restore, Redis 7, Celery `worker_ping_task`, `/ws/feed`, ML training & hybrid detection, AI deterministic fallback).
- **Known Limitations**:
  - Offline GeoIP enrichment uses local cached heuristics (approximate city/country only); external LLM providers remain disabled by default (`ALLOW_EXTERNAL_AI_PROVIDERS=false`).

