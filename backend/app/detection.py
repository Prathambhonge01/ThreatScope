"""Compatibility facade re-exporting modular enrichment, detection, and ingestion services."""

from .services.detection import BASE_EVENT_SCORES, score_to_severity as _score_to_severity
from .services.enrichment import (
    DATA_DIR,
    FEEDS_FILE,
    GEO_CACHE_FILE,
    classify_from_real_feeds as _classify_from_real_feeds,
    enrich_ip_intelligence,
    is_public_routable_ip,
    load_geo_cache,
    load_real_threat_feeds,
    resolve_real_geo as _resolve_real_geo,
    sync_live_threat_feeds,
)
from .services.ingestion import analyze_and_ingest_event

__all__ = [
    "BASE_EVENT_SCORES",
    "DATA_DIR",
    "FEEDS_FILE",
    "GEO_CACHE_FILE",
    "_classify_from_real_feeds",
    "_resolve_real_geo",
    "_score_to_severity",
    "analyze_and_ingest_event",
    "enrich_ip_intelligence",
    "is_public_routable_ip",
    "load_geo_cache",
    "load_real_threat_feeds",
    "sync_live_threat_feeds",
]
