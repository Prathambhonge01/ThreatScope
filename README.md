# ThreatScope — AI-Assisted Security Operations & Threat Intelligence Platform

**See threats. Understand risks. Stay protected.**

ThreatScope is a full-stack Security Operations Center (SOC) & Threat Intelligence SaaS platform built with **Next.js 16 (TypeScript, Tailwind CSS, Recharts)** and **FastAPI (Python, SQLAlchemy, PostgreSQL/SQLite, Argon2, WebSockets, Celery)**.

---

## Real Datasets & Live Threat Feeds

ThreatScope ingests and analyzes real-world public cybersecurity datasets and live threat feeds stored in `backend/data/`:
- **Loghub OpenSSH (`openssh_2k.log`)** & **Linux System/PAM (`linux_2k.log`)** server authentication logs
- **Blocklist.de SSH Attackers** (`https://lists.blocklist.de/lists/ssh.txt`)
- **Abuse.ch Feodo Tracker Botnet C2 Blocklist** (`https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt`)
- **Emerging Threats Compromised IPs** (`https://rules.emergingthreats.net/blockrules/compromised-ips.txt`)
- Optional live **AbuseIPDB** and **AlienVault OTX** API enrichment (`ABUSEIPDB_API_KEY`, `OTX_API_KEY`)

---

## Core Modules

- `/` — **Security Posture Dashboard**: Real event volume, critical counts, open incidents, blocked threats, Event Timeline, DB-backed Detection Summary, Geographic Threat Origins, and live WebSocket feed
- `/events` — **Security Events & Log Ingestion**: Search/filter normalized logs and import CSV, JSON/NDJSON, Linux `sshd`/PAM, or Windows Event logs (`POST /api/events/import`)
- `/intel` — **IP Investigation**: Reputation scoring, geolocation, ISP/ASN lookup, live feed sync, and correlated activity
- `/alerts` — **Alert Center**: Triage queue with analyst assignment, acknowledge, escalate, resolve, and AI investigation
- `/incidents` & `/incidents/[id]` — **Incident Management**: Full evidence workspace, linked `incident_events`, responder workflow, timeline notes, and printable PDF/Markdown reports
- `/analyst` — **AI Security Analyst**: Controlled Python tool copilot (11 allowlisted tools, Ollama/OpenAI or deterministic evidence grounding, human-in-the-loop approval, and Markdown report export)
- `/reports` — **Security Reports**: Detection rule effectiveness summary and Markdown / CSV / JSON / Print-PDF exports
- `/admin` — **Governance**: RBAC user management, configurable detection rules, and immutable audit logs

---

## Local Setup

### 1. Backend (FastAPI)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend (Next.js)
```powershell
cd frontend
npm install
npm run dev
```

### Default SOC Accounts
| Role | Email | Password |
|---|---|---|
| Admin | `admin@threatscope.io` | `ThreatAdmin!2026` |
| SOC Analyst | `analyst@threatscope.io` | `SocAnalyst!2026` |
| Viewer | `viewer@threatscope.io` | `SecViewer!2026` |

---

## Deployment
- **Docker Compose**: `docker compose up --build` (PostgreSQL 16 + Redis 7 + FastAPI + Celery worker + Next.js)
- **Render + Vercel**: Deploy `backend/` using `render.yaml` and `frontend/` on Vercel with `NEXT_PUBLIC_API_URL` and `NEXT_PUBLIC_WS_URL`.
