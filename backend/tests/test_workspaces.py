from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_workspace_endpoints_require_auth_and_return_real_data():
    endpoints = [
        "/api/intel/geo",
        "/api/hunting/graph",
        "/api/mitre/matrix",
        "/api/assets",
        "/api/collectors",
    ]
    with TestClient(app) as client:
        for path in endpoints:
            assert client.get(path).status_code == 401

        headers = _login(client, "viewer@threatscope.io", "SecViewer!2026")

        geo = client.get("/api/intel/geo", headers=headers)
        assert geo.status_code == 200
        assert isinstance(geo.json(), list)

        graph = client.get("/api/hunting/graph", headers=headers)
        assert graph.status_code == 200
        g_body = graph.json()
        assert len(g_body["nodes"]) > 0
        assert len(g_body["edges"]) > 0
        assert g_body["summary"]["events_analyzed"] > 0

        mitre = client.get("/api/mitre/matrix", headers=headers)
        assert mitre.status_code == 200
        m_body = mitre.json()
        assert len(m_body["techniques"]) >= 5
        assert m_body["active_techniques"] >= 1

        assets = client.get("/api/assets", headers=headers)
        assert assets.status_code == 200
        assert len(assets.json()) >= 1
        assert "max_risk" in assets.json()[0]

        collectors = client.get("/api/collectors", headers=headers)
        assert collectors.status_code == 200
        assert len(collectors.json()) >= 1
        assert "parse_success_pct" in collectors.json()[0]

