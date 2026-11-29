"""Measure real endpoint latency against a throwaway SQLite database seeded with synthetic load.

Usage (from backend/):  python scripts/benchmark_endpoints.py [EVENT_COUNT]

The benchmark uses a temporary database file and never touches threatscope.db.
Synthetic rows are labelled data_origin="benchmark" and exist only for timing.
"""
from __future__ import annotations

import os
import random
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

EVENT_COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
RUNS = 5

tmp_dir = tempfile.mkdtemp(prefix="threatscope_bench_")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(tmp_dir, 'bench.db')}"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import SecurityEvent  # noqa: E402

EVENT_TYPES = ["failed_login", "successful_login", "anomalous_access", "port_scan", "api_abuse", "malware_callback"]
SEVERITIES = ["low", "medium", "high", "critical"]
COUNTRIES = [("US", "United States", 39.0, -77.0), ("CN", "China", 35.0, 103.0), ("RU", "Russia", 61.0, 99.0),
             ("BR", "Brazil", -14.0, -51.0), ("IN", "India", 21.0, 78.0), ("DE", "Germany", 51.0, 10.0)]
STATUSES = ["parsed", "parsed", "parsed", "partial"]
SYSTEMS = ["edge-waf", "linux-auth", "nginx-access", "vpn-gw"]


def seed(count: int) -> None:
    rng = random.Random(7)
    now = datetime.now(timezone.utc)
    rows = []
    for i in range(count):
        cc, name, lat, lon = rng.choice(COUNTRIES)
        rows.append(
            SecurityEvent(
                timestamp=now - timedelta(minutes=rng.randint(0, 60 * 24)),
                source_ip=f"203.0.{rng.randint(0, 120)}.{rng.randint(1, 250)}",
                destination_ip=f"10.0.{rng.randint(0, 5)}.{rng.randint(1, 30)}",
                hostname=f"host-{rng.randint(1, 40)}",
                source_system=rng.choice(SYSTEMS),
                data_origin="benchmark",
                parse_status=rng.choice(STATUSES),
                country=name,
                country_code=cc,
                latitude=lat,
                longitude=lon,
                event_type=rng.choice(EVENT_TYPES),
                username=f"user{rng.randint(1, 60)}",
                endpoint=f"/api/v1/resource/{rng.randint(1, 80)}",
                severity=rng.choice(SEVERITIES),
                risk_score=rng.randint(5, 98),
            )
        )
    with SessionLocal() as db:
        db.bulk_save_objects(rows)
        db.commit()


def timed(client: TestClient, path: str, headers: dict[str, str]) -> tuple[float, int, int]:
    samples = []
    status = 0
    size = 0
    for _ in range(RUNS):
        t0 = time.perf_counter()
        res = client.get(path, headers=headers)
        samples.append((time.perf_counter() - t0) * 1000)
        status = res.status_code
        size = len(res.content)
    return statistics.median(samples), status, size


def main() -> None:
    with TestClient(app) as client:
        seed(EVENT_COUNT)
        login = client.post("/api/auth/login", json={"email": "viewer@threatscope.io", "password": "SecViewer!2026"})
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        paths = [
            "/api/dashboard/overview",
            "/api/events?limit=100",
            "/api/events/paginated?page=1&page_size=50",
            "/api/intel/geo",
            "/api/hunting/graph",
            "/api/mitre/matrix",
            "/api/assets",
            "/api/collectors",
            "/api/system/health",
        ]
        print(f"events seeded: {EVENT_COUNT} (+ demo data), runs per endpoint: {RUNS} (median ms)")
        print(f"{'endpoint':48} {'status':>6} {'median_ms':>10} {'bytes':>9}")
        for path in paths:
            ms, status, size = timed(client, path, headers)
            print(f"{path:48} {status:>6} {ms:>10.1f} {size:>9}")


if __name__ == "__main__":
    main()

