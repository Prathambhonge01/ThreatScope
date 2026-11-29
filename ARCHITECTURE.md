# ThreatScope 3.0 — System Architecture

## Overview

ThreatScope is a modular monolith composed of a Next.js 16 SOC frontend and a FastAPI security backend backed by SQLAlchemy (PostgreSQL in production, SQLite in local dev/test), Redis + Celery for asynchronous tasks, and local/mounted `joblib` artifacts for scikit-learn models.

```mermaid
flowchart TB
  Browser["Next.js 16 SOC Command Center"]
  API["FastAPI Backend (JWT + UserSession jti + RBAC + Rate Limit)"]
  WS["WebSocket ConnectionManager (Capped + Revocation-Aware)"]
  Services["Modular Services: Normalization, Enrichment, Correlation, Detection, Retention, Runbooks, Guardrails"]
  ML["Scikit-learn Pipeline (Features, Validation, Preprocessing, Training, Evaluation, Registry, Inference, Monitoring)"]
  DB[("PostgreSQL / SQLite (Alembic Managed)")]
  Redis[("Redis Broker")]
  Celery["Celery Worker"]

  Browser -- "HTTPS Bearer JWT / SSE" --> API
  Browser <-- "WSS JWT" --> WS
  API --> Services --> DB
  API --> ML --> DB
  API --> Redis --> Celery --> DB
```

## Security Boundaries (Phase 1)

1. **Configuration Gate (`backend/app/config.py`)**: Strict `production`/`prod` startup validates `JWT_SECRET`, explicit `CORS_ORIGINS` (no `*`), and disabled `ENABLE_DEMO_AUTH` before serving traffic.
2. **Identity & Session Lifecycle (`backend/app/auth.py`, `UserSession`)**:
   - Passwords hashed with Argon2.
   - Access tokens carry `sub`, `email`, `role`, `jti`, `is_demo`, `iat`, `exp`.
   - Every authenticated HTTP and WebSocket request verifies that the user is active and that the `jti` session has not been revoked or expired.
   - Self-registration always assigns least-privilege `viewer`.
3. **Role-Based Access Control**:
   - `viewer`: Read-only access to dashboards, events, alerts, incidents, intel, hunting, MITRE, ML predictions, and reports.
   - `analyst`: Investigation workflows (log ingestion, alert triage/containment, incident management, AI investigations, ML training & feedback).
   - `admin`: Governance and production-impacting configuration (user management, detection rule updates, retention policies, ML model activation).
4. **Demonstration Isolation**:
   - Demo sessions are disabled by default in `production`/`prod`, marked with `is_demo=True`, and clearly badged `DEMO` in the frontend header.
5. **WebSocket Protection (`backend/app/ws.py`)**:
   - Requires valid non-revoked JWT on handshake (`code=1008` on failure).
   - Enforces global (`MAX_WS_CONNECTIONS`) and per-user (`MAX_WS_PER_USER`) limits (`code=1013` Try Again Later when exceeded).

