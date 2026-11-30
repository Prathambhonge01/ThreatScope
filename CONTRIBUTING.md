# Contributing to ThreatScope

Thank you for your interest in ThreatScope. All contributions should preserve existing security controls, deterministic test coverage, and documentation accuracy.

## Local Development Setup

### Backend (FastAPI)
```bash
cd backend
cp .env.example .env
python -m venv .venv
# Activate venv, then:
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend (Next.js)
```bash
cd frontend
cp .env.example .env.local
npm ci
npm run dev
```

## Verification Gates Before Opening a Pull Request

Run the full local checks before committing:

```bash
# Backend tests & dependency audit
cd backend
pytest -v --tb=short
pip-audit -r requirements.txt

# Frontend typecheck, lint, build & dependency audit
cd ../frontend
npx tsc --noEmit
npm run lint
npm run build
npm audit --audit-level=moderate
```

## Commit & Branch Conventions

- Use descriptive branch names (e.g., `fix/...`, `security/...`, `docs/...`).
- Follow Conventional Commits (`feat:`, `fix:`, `security:`, `docs:`, `test:`, `ci:`, `chore:`).
- Never commit `.env` files, real API keys, database dumps, or fabricated test metrics.

