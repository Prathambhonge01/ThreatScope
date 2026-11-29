import pytest

from app.auth import _RATE_BUCKETS


@pytest.fixture(autouse=True)
def reset_rate_limit_buckets():
    """Keep per-IP rate-limit buckets isolated between automated tests."""
    _RATE_BUCKETS.clear()
    yield

