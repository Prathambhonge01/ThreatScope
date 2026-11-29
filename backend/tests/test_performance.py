"""Performance regression guards.

Thresholds are deliberately generous (they catch order-of-magnitude regressions such as a reintroduced
full-table ORM load or a blocking network probe on every request, not small timing noise).
"""
import time

from fastapi.testclient import TestClient

from app.main import app
from app.routers import telemetry


def _login(client: TestClient) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": "viewer@threatscope.io", "password": "SecViewer!2026"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_redis_status_probe_is_cached(monkeypatch):
    calls = {"n": 0}

    class FakeRedis:
        @classmethod
        def from_url(cls, *_args, **_kwargs):
            calls["n"] += 1
            return cls()

        def ping(self):
            return True

    import redis

    monkeypatch.setattr(redis, "Redis", FakeRedis)
    monkeypatch.setattr(telemetry, "_redis_status_cache", (0.0, "not_configured"))

    assert telemetry._cached_redis_status() == "connected"
    assert telemetry._cached_redis_status() == "connected"
    assert calls["n"] == 1, "Redis must be probed at most once per TTL window"


def test_health_endpoint_does_not_probe_redis_on_every_request(monkeypatch):
    calls = {"n": 0}
    original = telemetry._cached_redis_status

    def counting_probe():
        calls["n"] += 1
        return "unreachable"

    monkeypatch.setattr(telemetry, "_cached_redis_status", counting_probe)
    with TestClient(app) as client:
        headers = _login(client)
        for _ in range(3):
            assert client.get("/api/system/health", headers=headers).status_code == 200
    assert calls["n"] == 3  # endpoint delegates to the cached helper (cache itself is covered above)
    assert original is not None


def test_workspace_endpoints_respond_within_budget():
    budget_seconds = 3.0
    with TestClient(app) as client:
        headers = _login(client)
        for path in ("/api/intel/geo", "/api/mitre/matrix", "/api/assets", "/api/collectors", "/api/system/health"):
            client.get(path, headers=headers)  # warm-up
            start = time.perf_counter()
            res = client.get(path, headers=headers)
            elapsed = time.perf_counter() - start
            assert res.status_code == 200
            assert elapsed < budget_seconds, f"{path} took {elapsed:.2f}s (budget {budget_seconds}s)"


def test_ml_model_bundle_lru_cache_avoids_redundant_disk_loads(monkeypatch, tmp_path):
    from app.ml import registry

    registry.clear_model_bundle_cache()
    artifact_path, sha = registry.save_model_bundle("perf_cache_test", {"weights": [1, 2, 3]})
    # save_model_bundle writes into get_artifact_dir(); clean up after test
    import os
    calls = {"n": 0}
    orig_load = registry.joblib.load

    def counting_load(p):
        calls["n"] += 1
        return orig_load(p)

    monkeypatch.setattr(registry.joblib, "load", counting_load)
    try:
        for _ in range(3):
            loaded = registry.load_model_bundle(artifact_path, expected_sha256=sha)
            assert loaded["weights"] == [1, 2, 3]
        assert calls["n"] == 1, "Bounded LRU cache should serve repeated artifact loads from memory"
    finally:
        registry.clear_model_bundle_cache()
        if os.path.exists(artifact_path):
            os.remove(artifact_path)

