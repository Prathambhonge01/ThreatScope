import uuid

import pytest
from fastapi.testclient import TestClient

from app.celery_app import TRANSIENT_ERRORS, celery_app, classify_task_error
from app.database import SessionLocal
from app.main import app
from app.services.ingestion import analyze_and_ingest_event


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_celery_error_classification_and_task_registration():
    assert classify_task_error(ConnectionError("redis down")) == "transient"
    assert classify_task_error(TimeoutError("timed out")) == "transient"
    assert classify_task_error(ValueError("bad payload")) == "permanent"
    assert TRANSIENT_ERRORS == (ConnectionError, TimeoutError, OSError)

    assert "threatscope.ping" in celery_app.tasks
    assert "threatscope.train_ml" in celery_app.tasks
    assert "threatscope.apply_retention" in celery_app.tasks


@pytest.mark.anyio
async def test_concurrent_duplicate_idempotency_integrity_fallback(monkeypatch):
    tag = uuid.uuid4().hex[:8]
    idem = f"race-{tag}"

    with SessionLocal() as db1:
        first = await analyze_and_ingest_event(
            db=db1,
            source_ip="198.51.100.77",
            event_type="failed_login",
            username="alice",
            data_origin="synthetic",
            idempotency_key=idem,
        )
        assert first["deduplicated"] is False

    # Simulate a race where the pre-insert check missed the key and hit DB IntegrityError on insert
    with SessionLocal() as db2:
        orig_query = db2.query
        first_filter_call = {"done": False}

        class EmptyFirstQuery:
            def __init__(self, real_q):
                self._real = real_q

            def filter(self, *args, **kwargs):
                if not first_filter_call["done"]:
                    first_filter_call["done"] = True

                    class _FakeNull:
                        def first(self_inner):
                            return None

                    return _FakeNull()
                return self._real.filter(*args, **kwargs)

            def __getattr__(self, item):
                return getattr(self._real, item)

        def patched_query(model):
            q = orig_query(model)
            if model.__name__ == "SecurityEvent":
                return EmptyFirstQuery(q)
            return q

        monkeypatch.setattr(db2, "query", patched_query)
        second = await analyze_and_ingest_event(
            db=db2,
            source_ip="198.51.100.77",
            event_type="failed_login",
            username="alice",
            data_origin="synthetic",
            idempotency_key=idem,
        )
        assert second["deduplicated"] is True
        assert second["event"].id == first["event"].id


def test_multicomponent_system_health_endpoint():
    with TestClient(app) as client:
        headers = _login(client, "viewer@threatscope.io", "SecViewer!2026")
        res = client.get("/api/system/health", headers=headers)
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["status"] in ("healthy", "degraded", "unavailable")
        comps = body["components"]
        for required in ("api", "database", "redis", "celery_worker", "websockets", "ai_provider", "ml_pipeline"):
            assert required in comps
            assert comps[required]["status"] in ("healthy", "degraded", "unavailable", "unknown")
        assert comps["database"]["status"] == "healthy"
        assert "job_queues" in body

