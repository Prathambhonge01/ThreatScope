# ThreatScope 3.0 — AI-Powered Security Operations & Threat Intelligence Platform

**See threats. Understand risks. Stay protected.**

ThreatScope 3.0 is a full-stack Security Operations Center (SOC), Hybrid Rule + Machine Learning detection, and evidence-grounded AI investigation platform built with **Next.js 16 (React, TypeScript, Tailwind CSS, Framer Motion, Recharts)** and **FastAPI (Python, SQLAlchemy, Alembic, PostgreSQL/SQLite, Redis, Celery, Scikit-learn, Argon2, WebSockets)**.

---

## System Architecture

```mermaid
flowchart LR
  subgraph Client["Frontend — Next.js 16 SOC Command Center"]
    UI["Dashboard & Live Stream"]
    OPS["Events, Alerts, Incidents (Kanban), Assets"]
    AIUI["AI SOC Analyst 2.0 (SSE) & ML Workspaces"]
    TIUI["Geo Map (Zoom/Pan), Hunting Graph, MITRE"]
  end

  subgraph API["Backend — FastAPI (JWT + RBAC + Rate Limiting)"]
    ING["Ingestion & Normalization Pipeline"]
    DET["Correlation & Versioned Rules Engine"]
    ML["Scikit-learn Pipeline (LR, RF, Isolation Forest)"]
    AG["AI Analyst 2.0 (14 Allowlisted Tools + Guardrails)"]
    WS["Authenticated WebSocket Broadcaster"]
  end

  subgraph Data["Persistence & Async Workers"]
    DB[("PostgreSQL / SQLite + Alembic")]
    RD[("Redis Broker")]
    WK["Celery Background Worker"]
    ART["Versioned ML Artifacts (joblib)"]
  end

  Client -- "HTTPS + Bearer JWT / SSE" --> API
  Client <-- "WSS + JWT" --> WS
  ING --> DET --> DB
  ML --> DB
  ML --> ART
  AG --> DB
  AG --> ML
  API --> RD --> WK --> DB
```

---

## Key Capabilities

### Security Operations & Telemetry
- `/` — **SOC Overview Dashboard**: Real backend KPIs, 24-hour event timeline, severity breakdown, attack vectors, incident status overview, AI queue, and approximate GeoIP threat map.
- `/live` — **Live Security Monitoring**: Authenticated WebSocket telemetry stream with pause/resume, severity filters, and event inspection drawer.
- `/events` — **Event Explorer & Log Import**: Paginated search/filtering plus CSV, JSON/NDJSON, Linux `sshd`/PAM syslog, and Nginx access log ingestion (`POST /api/events/import`) with idempotency keys and parse-status tracking.
- `/alerts` — **Alert Triage & Containment**: Alert grouping (`occurrence_count`), false-positive feedback, escalation, and human-verified containment (`POST /api/alerts/{id}/contain`) separated from automated detection status.
- `/incidents` & `/incidents/[id]` — **Incident Management**: Split List and Kanban Board (`open`, `investigating`, `contained`, `resolved`), linked `incident_events`, timeline notes, and Markdown/print reports.
- `/assets` & `/collectors` — **Asset Exposure & Collector Health**: Host/gateway exposure inventory and per-collector normalization parse-rate telemetry.

### Machine Learning Pipeline (Scikit-learn)
- `/ml` — **ML Threat Detection**: Live scoring for recorded events or custom telemetry probes using 16 leak-free pre-detection features (explicitly excluding `risk_score`, `severity`, `detection_status`, `response_status`, and `rule_triggered`). Displays calibrated supervised probabilities separately from uncalibrated Isolation Forest anomaly scores, with per-prediction feature attributions and analyst feedback buttons.
- `/ml-analytics` — **Model Analytics & Drift**: Chronological train/test split validation metrics (Precision, Recall, F1, PR-AUC, Confusion Matrix, FPR, inference latency), multi-model comparison (Logistic Regression baseline, Random Forest, Isolation Forest), global feature importances, anomaly score histograms, standardized feature drift (`|z|` shift), and versioned model activation.

### AI SOC Analyst 2.0
- `/analyst` — **Evidence-Grounded Investigation Copilot**:
  - 14 validated read-only/draft allowlisted tools (`get_alert`, `search_events`, `check_ip_reputation`, `check_ml_threat_score`, `map_mitre_techniques`, `retrieve_soc_runbooks`, `assess_risk`, `create_incident_draft`, etc.).
  - Prompt-injection isolation (`ai_guardrails.py`) neutralizing untrusted directives before passing data inside an explicit `UNTRUSTED_TELEMETRY_DATA` boundary.
  - Real-time Server-Sent Events (`POST /api/agent/investigate/stream`) streaming each tool step as it executes.
  - Grounded SOC playbooks (`RB-AUTH-01` through `RB-MAL-01`), MITRE ATT&CK evidence citations, human-in-the-loop incident approval, analyst quality feedback, and Markdown report export.
  - Optional Ollama or OpenAI summarization with deterministic evidence-grounded fallback when no external LLM key is configured.

### Threat Intelligence & Governance
- `/intel` — **Threat Intelligence**: Interactive zoom/pan/heatmap GeoIP visualization (with approximate-location disclaimer) and IP reputation inspection (Blocklist.de, Abuse.ch Feodo Tracker, Emerging Threats, plus optional AbuseIPDB / OTX).
- `/hunting` — **Threat Hunting Graph**: Interactive entity correlation topology (`Source IP -> User -> Endpoint -> Host`) with zoom, drag-to-pan, entity-type & risk filters, and IP subgraph isolation.
- `/detection-lab` — **ThreatScope Detection Lab**: Isolated defensive evaluation workspace (`GET /api/lab/fixtures`, `POST /api/lab/evaluate`) for testing deterministic rules and hybrid ML fusion against curated synthetic fixtures, custom JSON payloads, or read-only historical snapshots with zero production DB writes.
- `/mitre` — **MITRE ATT&CK Matrix**: Live tactic/technique hit counts and active detection rule coverage.
- `/rules`, `/reports`, `/admin`, `/system-health`, `/settings` — Versioned detection rules with measured precision, executive report exports, RBAC user administration, immutable audit logs, multi-component system health matrix, and Midnight Intelligence UI / Visual Mode (`Minimal` / `Balanced` / `Cinematic`) controls.

---

## Security Posture

- **Authentication & RBAC**: Argon2 password hashing, JWT Bearer auth across all private HTTP and WebSocket endpoints (`code=1008` rejection for unauthorized WS clients), and least-privilege `admin` / `analyst` / `viewer` guards.
- **Production Hardening**: `ENABLE_DEMO_AUTH` defaults to `false` when `THREATSCOPE_ENV=production`; explicit CORS allowlist (no wildcard); security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on auth routes); SSRF-safe public IP validation before outbound enrichment; per-route rate limiting.

---

## Local Development Setup

### 1. Backend (FastAPI)
```powershell
cd backend
copy .env.example .env
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend (Next.js)
```powershell
cd frontend
copy .env.example .env.local
npm ci
npm run dev
```

### Default Development Accounts
*(Disabled for quick-login in production when `ENABLE_DEMO_AUTH=false`; change passwords immediately in any shared environment.)*

| Role | Email | Password |
|---|---|---|
| Admin | `admin@threatscope.io` | `ThreatAdmin!2026` |
| SOC Analyst | `analyst@threatscope.io` | `SocAnalyst!2026` |
| Viewer | `viewer@threatscope.io` | `SecViewer!2026` |

---

## Testing & Benchmarking

```powershell
# Backend test suite (security, pipeline, ML, AI analyst, workspaces, E2E, performance)
cd backend
.\.venv\Scripts\python.exe -u -m pytest -v --tb=short

# Optional synthetic 20k-event SQLite endpoint benchmark (uses a throwaway temp DB)
.\.venv\Scripts\python.exe -u scripts\benchmark_endpoints.py 20000

# Frontend lint & production build
cd frontend
npm run lint
npm run build
```

---

## Deployment & Operations

- **Docker Compose**: `docker compose up --build -d` runs PostgreSQL 16, Redis 7, FastAPI API, Celery worker, and Next.js web frontend on an isolated `threatscope_internal` network with `no-new-privileges`, `127.0.0.1`-bound edge ports, and 8 GB RAM-calibrated resource limits (~3.3 GB combined ceiling across all 5 services). Automated via `.github/workflows/infra-integration.yml` on `ubuntu-latest`.
- **Render + Vercel**: Deploy `backend/` via `render.yaml` and `frontend/` on Vercel via `vercel.json`.
- See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the production security checklist, PostgreSQL backup/restore commands, Alembic migrations, ML artifact recovery, and dependency audit procedures.

---

## Known Limitations & Scope Boundaries

- **Offline / Local-First Defaults**: `ALLOW_EXTERNAL_AI_PROVIDERS` defaults to `false`; external LLM APIs (OpenAI / Ollama) and live Redis/Celery broker pings are optional and fall back to deterministic evidence-grounded summarization when unavailable.
- **GeoIP & Historical Replay**: Built-in GeoIP enrichment uses local cached lookup heuristics when offline (approximate city/country level only). Detection Lab historical replay derives baseline IP reputation from stored `risk_score` to avoid external network calls during isolated testing.
- **No Autonomous Offensive or Unverified Blocking**: ThreatScope 3.0 separates detection from human-reviewed containment and never executes autonomous offensive actions or claims a threat was blocked without verified responder confirmation.
