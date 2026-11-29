import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import (
    ConfigurationError,
    Settings,
    enforce_production_configuration,
    get_settings,
    validate_production_configuration,
)
from app.main import app
from app.ws import ws_manager


def _login_full(client: TestClient, email: str, password: str) -> dict:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()


def test_production_configuration_validation(monkeypatch):
    # Unsafe strict production config must fail fast without leaking secret values
    monkeypatch.setenv("THREATSCOPE_ENV", "production")
    monkeypatch.setenv("ENABLE_DEMO_AUTH", "true")
    monkeypatch.setenv("JWT_SECRET", "short-secret")
    monkeypatch.setenv("CORS_ORIGINS", "*")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./threatscope.db")
    monkeypatch.setenv("ALLOW_SQLITE_IN_PRODUCTION", "false")

    unsafe_cfg = Settings()
    issues = validate_production_configuration(unsafe_cfg)
    assert len(issues) == 4
    assert all("short-secret" not in msg for msg in issues)

    with pytest.raises(ConfigurationError):
        enforce_production_configuration(unsafe_cfg)

    # Hardened strict production config must pass cleanly
    monkeypatch.setenv("ENABLE_DEMO_AUTH", "false")
    monkeypatch.setenv("JWT_SECRET", "A" * 48)
    monkeypatch.setenv("CORS_ORIGINS", "https://soc.example.com")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@db.internal:5432/threatscope")
    safe_cfg = Settings()
    assert validate_production_configuration(safe_cfg) == []
    enforce_production_configuration(safe_cfg)


def test_session_lifecycle_revocation_audit_and_ws_rejection():
    with TestClient(app) as client:
        # Failed login produces audit entry
        bad = client.post(
            "/api/auth/login",
            json={"email": "analyst@threatscope.io", "password": "wrong-password-123"},
        )
        assert bad.status_code == 401

        analyst_login = _login_full(client, "analyst@threatscope.io", "SocAnalyst!2026")
        viewer_login = _login_full(client, "viewer@threatscope.io", "SecViewer!2026")
        analyst_headers = {"Authorization": f"Bearer {analyst_login['access_token']}"}
        viewer_headers = {"Authorization": f"Bearer {viewer_login['access_token']}"}

        # Active sessions list marks current jti
        sess_res = client.get("/api/auth/sessions", headers=analyst_headers)
        assert sess_res.status_code == 200
        sessions = sess_res.json()
        assert any(s["jti"] == analyst_login["session_id"] and s["is_current"] for s in sessions)

        # Resource-level authorization: viewer cannot revoke analyst's session
        cross_revoke = client.post(
            f"/api/auth/sessions/{analyst_login['session_id']}/revoke",
            headers=viewer_headers,
        )
        assert cross_revoke.status_code == 403

        # Logout revokes server-side session immediately
        out = client.post("/api/auth/logout", headers=viewer_headers)
        assert out.status_code == 200
        assert out.json()["status"] == "logged_out"

        # Revoked token is rejected on HTTP and WebSocket
        assert client.get("/api/auth/me", headers=viewer_headers).status_code == 401
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect(f"/ws/feed?token={viewer_login['access_token']}"):
                pass
        assert exc_info.value.code == 1008

        # Failed login + logout audited
        audits = client.get("/api/audit-logs?limit=40", headers=analyst_headers).json()
        actions = {a["action"] for a in audits}
        assert "AUTH_LOGIN_FAILED" in actions
        assert "AUTH_LOGOUT" in actions


def test_least_privilege_registration_and_demo_isolation(monkeypatch):
    with TestClient(app) as client:
        unique_email = f"newbie_{uuid.uuid4().hex[:8]}@threatscope.io"
        reg = client.post(
            "/api/auth/register",
            json={
                "email": unique_email,
                "full_name": "New Operator",
                "password": "StrongPassword!2026",
                "role": "analyst",  # Requested elevated role must be downgraded to viewer
            },
        )
        assert reg.status_code == 201, reg.text
        body = reg.json()
        assert body["user"]["role"] == "viewer"
        assert body["is_demo"] is False

        # Demo session carries explicit is_demo=True flag
        demo = client.post("/api/auth/demo-session?role=viewer")
        assert demo.status_code == 200, demo.text
        assert demo.json()["is_demo"] is True
        demo_headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}
        info = client.get("/api/auth/session-info", headers=demo_headers)
        assert info.status_code == 200
        assert info.json()["is_demo"] is True

        # Demo sessions blocked in strict production
        settings = get_settings()
        monkeypatch.setattr(settings, "STRICT_PRODUCTION", True)
        blocked = client.post("/api/auth/demo-session?role=viewer")
        assert blocked.status_code == 403


def test_ws_connection_limits(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "MAX_WS_PER_USER", 1)
    monkeypatch.setattr(settings, "MAX_WS_CONNECTIONS", 2)

    dummy_ws = object()
    ws_manager.active_connections.append(dummy_ws)  # type: ignore[arg-type]
    ws_manager._meta[dummy_ws] = {"user_id": 999, "email": "u@t.io", "role": "viewer", "jti": "j1"}  # type: ignore[index]
    try:
        allowed_same, reason_same = ws_manager.can_accept(999)
        assert allowed_same is False
        assert "Per-user" in reason_same

        allowed_other, _ = ws_manager.can_accept(1000)
        assert allowed_other is True
    finally:
        ws_manager.disconnect(dummy_ws)  # type: ignore[arg-type]

