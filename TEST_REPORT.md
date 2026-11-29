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

