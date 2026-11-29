# Changelog

All notable changes to ThreatScope are documented in this file.

## [3.0.0-alpha.1] — In Progress (Phase 1: Security Hardening & Foundation)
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

