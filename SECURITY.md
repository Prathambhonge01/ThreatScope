# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `3.0.x` (`v3.0.0`) | Yes |
| `2.0.x` | No (upgraded to 3.0) |

## Reporting a Vulnerability

If you discover a security vulnerability in ThreatScope, please do **not** open a public GitHub issue with exploit details. Instead:

1. Report it privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) or contact the maintainer (`prathambhonge3@gmail.com`).
2. Include steps to reproduce, affected endpoints or components, and potential impact.
3. Allow reasonable time for triage and remediation before public disclosure.

## Security Architecture & Controls

- **Production Configuration Gate**: When `THREATSCOPE_ENV=production` or `prod`, startup enforces a non-default `JWT_SECRET` (>= 32 characters), explicit `CORS_ORIGINS` (no wildcard `*`), and `ENABLE_DEMO_AUTH=false`.
- **Authentication & Session Lifecycle**: Passwords are hashed with Argon2. JWT access tokens include `jti` session identifiers tracked in `user_sessions` for server-side revocation and expiration checks across both HTTP and WebSocket (`/ws/feed`) connections.
- **Role-Based Access Control**: Least-privilege `viewer` self-registration; separation between `viewer`, `analyst`, and `admin` permissions.
- **AI & ML Guardrails**: Prompt-injection normalization (Unicode NFKC / `Cf` stripping), secret redaction, strict read-only/draft tool allowlists, `ALLOW_EXTERNAL_AI_PROVIDERS=false` by default, 16 leak-free ML features, and SHA-256 verification of ML artifacts.
- **Public Demo Scope**: The public Vercel deployment runs in isolated demonstration mode with ephemeral `/tmp` SQLite storage and synthetic telemetry; it is not intended for production telemetry.
- **Browser Token Storage Trade-Off**: JWT tokens are stored in `localStorage` to support cross-origin frontend/backend deployments (such as Vercel + external API). Compensating controls include zero `dangerouslySetInnerHTML` usage, strict input validation, short-lived revocable `jti` sessions, and explicit CORS allowlists.

