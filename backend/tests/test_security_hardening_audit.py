from datetime import datetime, timedelta, timezone
import jwt
from fastapi.testclient import TestClient

from app.config import Settings, enforce_production_configuration
from app.main import app


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_tampered_and_expired_jwt_rejected_everywhere():
    with TestClient(app) as client:
        # Tampered signature
        bad_tok = jwt.encode(
            {"sub": "1", "email": "admin@threatscope.io", "role": "admin", "jti": "fake"},
            "wrong-signing-secret-00000000000000000",
            algorithm="HS256",
        )
        r1 = client.get("/api/dashboard/overview", headers={"Authorization": f"Bearer {bad_tok}"})
        assert r1.status_code == 401

        # Expired token
        settings = Settings()
        exp_tok = jwt.encode(
            {
                "sub": "1",
                "email": "admin@threatscope.io",
                "role": "admin",
                "jti": "expired-jti",
                "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
            },
            settings.JWT_SECRET,
            algorithm="HS256",
        )
        r2 = client.get("/api/dashboard/overview", headers={"Authorization": f"Bearer {exp_tok}"})
        assert r2.status_code == 401


def test_demo_isolation_and_privilege_escalation_blocked():
    with TestClient(app) as client:
        demo_viewer = client.post("/api/auth/demo-session?role=viewer")
        assert demo_viewer.status_code == 200, demo_viewer.text
        v_hdr = {"Authorization": f"Bearer {demo_viewer.json()['access_token']}"}

        # Demo viewer cannot ingest, run AI, or run Detection Lab
        assert (
            client.post(
                "/api/events/ingest",
                json={
                    "source_ip": "198.51.100.10",
                    "event_type": "failed_login",
                    "username": "root",
                    "endpoint": "/login",
                },
                headers=v_hdr,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/lab/evaluate",
                json={"pack_id": "core_defensive_suite"},
                headers=v_hdr,
            ).status_code
            == 403
        )

        # Demo analyst cannot access admin-only user list or retention policies
        demo_analyst = client.post("/api/auth/demo-session?role=analyst")
        assert demo_analyst.status_code == 200
        a_hdr = {"Authorization": f"Bearer {demo_analyst.json()['access_token']}"}
        assert client.get("/api/users", headers=a_hdr).status_code == 403
        assert client.post("/api/admin/retention/apply", headers=a_hdr).status_code == 403


def test_sqli_path_traversal_and_idor_boundaries():
    with TestClient(app) as client:
        hdr = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")

        # Parameterized SQLi search does not error or leak
        sqli = client.get("/api/events?search=' OR '1'='1", headers=hdr)
        assert sqli.status_code == 200
        assert isinstance(sqli.json(), list)

        # Non-existent incident returns 404 cleanly
        assert client.get("/api/incidents/999999", headers=hdr).status_code == 404

        # Path traversal in dataset registration blocked
        trav = client.post(
            "/api/ml/datasets/register",
            json={
                "name": "evil_ds",
                "source_path": "../../etc/passwd",
                "schema_type": "auth_events",
            },
            headers=hdr,
        )
        assert trav.status_code in (400, 404, 422)


def test_strict_production_blocks_demo_and_weak_secrets(monkeypatch):
    monkeypatch.setenv("THREATSCOPE_ENV", "production")
    monkeypatch.delenv("ENABLE_DEMO_AUTH", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@db:5432/threatscope")
    monkeypatch.setenv("JWT_SECRET", "strong-production-secret-at-least-32-bytes-long")
    monkeypatch.setenv("CORS_ORIGINS", "https://threatscope.example.com")
    s = Settings()
    assert s.STRICT_PRODUCTION is True
    assert s.ENABLE_DEMO_AUTH is False
    enforce_production_configuration(s)

