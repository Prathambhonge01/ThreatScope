import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import get_settings
from app.detection import is_public_routable_ip
from app.main import app


def _login(client: TestClient, email: str, password: str, expected_role: str | None = None) -> dict[str, str]:
    payload: dict[str, str] = {"email": email, "password": password}
    if expected_role:
        payload["expected_role"] = expected_role
    res = client.post("/api/auth/login", json=payload)
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_private_endpoints_require_authentication():
    protected_gets = [
        "/api/dashboard/overview",
        "/api/events",
        "/api/alerts",
        "/api/incidents",
        "/api/intel/ips",
        "/api/intel/ip/183.62.140.253",
        "/api/rules",
        "/api/reports/summary",
        "/api/reports/export?format=json",
        "/api/agent/status",
        "/api/agent/runs",
        "/api/users",
        "/api/users/responders",
        "/api/audit-logs",
    ]
    with TestClient(app) as client:
        for path in protected_gets:
            res = client.get(path)
            assert res.status_code == 401, f"Expected 401 for {path}, got {res.status_code}"

        assert client.post("/api/intel/lookup", json={"ip_address": "8.8.8.8"}).status_code == 401


def test_least_privilege_rbac_and_role_mismatch():
    with TestClient(app) as client:
        # Role mismatch must be rejected
        mismatch = client.post(
            "/api/auth/login",
            json={
                "email": "analyst@threatscope.io",
                "password": "SocAnalyst!2026",
                "expected_role": "admin",
            },
        )
        assert mismatch.status_code == 403

        viewer_headers = _login(client, "viewer@threatscope.io", "SecViewer!2026", "viewer")
        analyst_headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026", "analyst")
        admin_headers = _login(client, "admin@threatscope.io", "ThreatAdmin!2026", "admin")

        # Viewer can read telemetry/reports/responders, cannot read user accounts or audit logs or mutate
        assert client.get("/api/dashboard/overview", headers=viewer_headers).status_code == 200
        assert client.get("/api/users/responders", headers=viewer_headers).status_code == 200
        assert client.get("/api/users", headers=viewer_headers).status_code == 403
        assert client.get("/api/audit-logs", headers=viewer_headers).status_code == 403
        assert (
            client.post(
                "/api/incidents",
                json={"title": "Viewer blocked attempt", "severity": "low"},
                headers=viewer_headers,
            ).status_code
            == 403
        )

        # Analyst can read audit logs, cannot manage users or toggle rules
        assert client.get("/api/audit-logs", headers=analyst_headers).status_code == 200
        assert client.get("/api/users", headers=analyst_headers).status_code == 403
        assert (
            client.patch(
                "/api/rules/1",
                json={"is_enabled": True},
                headers=analyst_headers,
            ).status_code
            == 403
        )

        # Admin has governance access
        assert client.get("/api/users", headers=admin_headers).status_code == 200
        assert client.patch("/api/rules/1", json={"is_enabled": True}, headers=admin_headers).status_code == 200


def test_ip_validation_and_ssrf_protection():
    assert is_public_routable_ip("8.8.8.8") is True
    assert is_public_routable_ip("183.62.140.253") is True
    assert is_public_routable_ip("127.0.0.1") is False
    assert is_public_routable_ip("10.0.0.5") is False
    assert is_public_routable_ip("169.254.169.254") is False
    assert is_public_routable_ip("192.168.1.10") is False
    assert is_public_routable_ip("not-an-ip") is False

    with TestClient(app) as client:
        analyst_headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")

        bad_lookup = client.post(
            "/api/intel/lookup",
            json={"ip_address": "169.254.169.254/latest/meta-data"},
            headers=analyst_headers,
        )
        assert bad_lookup.status_code == 422

        bad_get = client.get("/api/intel/ip/invalid_ip_payload", headers=analyst_headers)
        assert bad_get.status_code == 422

        # Link-local metadata IP stays non-routable locally and never hits external APIs
        local_lookup = client.post(
            "/api/intel/lookup",
            json={"ip_address": "169.254.169.254", "enrich_external": True},
            headers=analyst_headers,
        )
        assert local_lookup.status_code == 200
        assert local_lookup.json()["country_code"] == "INT"


def test_websocket_requires_valid_jwt():
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/feed") as ws:
                ws.receive_json()
        assert exc_info.value.code == 1008

        headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        token = headers["Authorization"].split(" ", 1)[1]
        with client.websocket_connect(f"/ws/feed?token={token}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "connected"
            assert msg["data"]["role"] == "analyst"


def test_demo_session_disabled_in_production_and_security_headers():
    settings = get_settings()
    orig_demo = settings.ENABLE_DEMO_AUTH
    try:
        settings.ENABLE_DEMO_AUTH = False
        with TestClient(app) as client:
            caps = client.get("/api/auth/capabilities")
            assert caps.status_code == 200
            assert caps.json()["enable_demo_auth"] is False

            res = client.post("/api/auth/demo-session?role=analyst")
            assert res.status_code == 403

            auth_res = client.post(
                "/api/auth/login",
                json={"email": "analyst@threatscope.io", "password": "SocAnalyst!2026"},
            )
            assert auth_res.status_code == 200
            assert auth_res.headers.get("cache-control") == "no-store"
    finally:
        settings.ENABLE_DEMO_AUTH = orig_demo

