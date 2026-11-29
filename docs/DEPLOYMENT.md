# ThreatScope 2.0 — Production Deployment, Backup & Operations Guide

## 1. Pre-Deployment Security Checklist

Before exposing ThreatScope outside localhost:

1. **Set production environment flags**:
   - `THREATSCOPE_ENV=production`
   - `ENABLE_DEMO_AUTH=false`
2. **Generate a strong `JWT_SECRET`** (>= 32 random bytes):
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
3. **Use PostgreSQL** instead of SQLite:
   - Set `DATABASE_URL=postgresql+psycopg://<user>:<strong-password>@<host>:5432/threatscope`
4. **Restrict CORS**:
   - Set `CORS_ORIGINS` to your exact frontend origin(s), e.g. `https://soc.example.com`.
   - Clear `CORS_ORIGIN_REGEX=` unless you intentionally host preview subdomains.
5. **Rotate seeded accounts**:
   - Sign in as `admin@threatscope.io` on first boot, create named operator accounts under `/admin`, and disable or rotate default passwords.
6. **Terminate TLS**:
   - Place the API and frontend behind HTTPS/WSS (Vercel, Render, Nginx, or cloud load balancer) and configure `NEXT_PUBLIC_API_URL` (`https://...`) and `NEXT_PUBLIC_WS_URL` (`wss://...`).

---

## 2. Docker Compose Deployment

Create a `.env` file next to `docker-compose.yml` with non-default secrets:

```env
THREATSCOPE_ENV=production
ENABLE_DEMO_AUTH=false
POSTGRES_USER=threatscope
POSTGRES_PASSWORD=replace-with-strong-db-password
POSTGRES_DB=threatscope
JWT_SECRET=replace-with-48-byte-random-secret
CORS_ORIGINS=https://soc.example.com
NEXT_PUBLIC_API_URL=https://api.soc.example.com
NEXT_PUBLIC_WS_URL=wss://api.soc.example.com
```

Start the stack:

```bash
docker compose up --build -d
docker compose ps
```

Verify container health:

```bash
curl -fsS http://127.0.0.1:8000/health
```

Containers run as non-root users (`threatscope` UID `10001` in `backend/Dockerfile`, `nextjs` UID `10001` in `frontend/Dockerfile`) with `no-new-privileges:true` and built-in `HEALTHCHECK` probes.

---

## 3. Database Migrations (Alembic)

Apply schema migrations before rolling out a new backend release:

```bash
# Inside backend/ or inside the api container
docker compose exec api alembic upgrade head
```

Inspect current revision:

```bash
docker compose exec api alembic current
```

---

## 4. Backup & Disaster Recovery

### PostgreSQL Backup (`pg_dump`)
Schedule daily logical backups (custom compressed format supports selective restore):

```bash
mkdir -p backups
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc \
  > "backups/threatscope_$(date +%Y%m%d_%H%M%S).dump"
```

### PostgreSQL Restore (`pg_restore`)
Test restores regularly against a staging database:

```bash
docker compose exec -T postgres pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists \
  < backups/threatscope_YYYYMMDD_HHMMSS.dump
```

### ML Model Artifacts (`ml_artifacts`)
- Trained `joblib` bundles are stored in `ML_ARTIFACT_DIR` (`/app/ml_artifacts` in Docker Compose, mounted on the `ml_artifacts` volume).
- Back up the `ml_artifacts` volume alongside PostgreSQL, or retrain fresh versions at any time via `POST /api/ml/train` (or the **ML Detection** UI) using the persisted `security_events` and `ml_prediction_logs` feedback tables.

### Data Retention Policies
- Configure retention windows per resource type (`security_events`, `alerts`, `audit_logs`) via `PATCH /api/admin/retention/{resource_type}` (Admin role) and apply via `POST /api/admin/retention/apply`.

---

## 5. Dependency & Vulnerability Checks

GitHub Actions (`.github/workflows/ci.yml`) runs automated backend tests, Alembic migration checks, frontend ESLint/build, and advisory `pip-audit` + `npm audit` scans on every push and PR to `main`.

Run locally before releases:

```bash
# Backend dependency audit
cd backend
pip install pip-audit
pip-audit -r requirements.txt

# Frontend dependency audit
cd frontend
npm audit --audit-level=high
```

---

## 6. Monitoring & Troubleshooting

- **Liveness endpoint**: `GET /health` (unauthenticated, returns service status and version).
- **Pipeline health**: `GET /api/system/health` (authenticated; reports DB driver, cached Redis reachability, active WebSocket clients, parse status counts, and retention policies).
- **Request tracing**: Every response includes `X-Request-ID`, correlated with structured JSON logs from `threatscope.api` and `threatscope.ingestion`.
- **Redis unreachable**: `/api/system/health` caches Redis probe state for 15 seconds so API health checks do not stall when Redis is offline.

