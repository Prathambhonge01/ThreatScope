import ipaddress
from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, EmailStr, Field, field_validator


def _validate_ip_string(value: str, allow_empty: bool = False) -> str:
    cleaned = value.strip()
    if allow_empty and not cleaned:
        return ""
    try:
        parsed = ipaddress.ip_address(cleaned)
        return str(parsed)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address: '{value}'") from exc


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=6, max_length=128)
    role: Literal["admin", "analyst", "viewer"] = "analyst"
    department: str = "Security Operations"


class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    role: Optional[Literal["admin", "analyst", "viewer"]] = None
    department: Optional[str] = None
    is_active: Optional[bool] = None


class UserOut(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    department: str
    is_active: bool
    last_login: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    expected_role: Optional[Literal["admin", "analyst", "viewer"]] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    session_id: Optional[str] = None
    is_demo: bool = False
    user: UserOut


class UserSessionOut(BaseModel):
    jti: str
    role: str
    ip_address: str
    user_agent: str
    is_demo: bool
    is_current: bool = False
    expires_at: datetime
    revoked_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class EventIngestRequest(BaseModel):
    source_ip: str = Field(min_length=3, max_length=64)
    destination_ip: str = Field(default="10.0.1.10", max_length=64)
    hostname: str = Field(default="", max_length=128)
    source_system: str = Field(default="api-gateway", max_length=64)
    data_origin: Literal["live", "imported", "historical", "synthetic"] = "live"
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    event_type: Literal[
        "failed_login",
        "port_scan",
        "api_abuse",
        "malware_callback",
        "privilege_escalation",
        "anomalous_access",
        "successful_login",
    ] = "failed_login"
    username: str = "unknown"
    endpoint: str = "/api/auth/login"
    description: str = ""
    raw_payload: Optional[dict[str, Any]] = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_event_ips(cls, v: str) -> str:
        return _validate_ip_string(v, allow_empty=False)


class LogImportRequest(BaseModel):
    format: Literal["auto", "json", "csv", "syslog", "windows"] = "auto"
    source_system: str = Field(default="imported-logs", max_length=64)
    data_origin: Literal["live", "imported", "historical", "synthetic"] = "imported"
    content: str = Field(min_length=2, max_length=2_000_000)


class SecurityEventOut(BaseModel):
    id: int
    event_uid: str
    idempotency_key: Optional[str] = None
    timestamp: datetime
    source_ip: str
    destination_ip: str = "10.0.1.10"
    hostname: str = ""
    source_system: str = "edge-waf"
    data_origin: str = "imported"
    parse_status: str = "parsed"
    parse_error: str = ""
    country: str
    country_code: str
    city: str
    latitude: float
    longitude: float
    event_type: str
    username: str
    endpoint: str
    severity: str
    risk_score: int
    status: str
    detection_status: str = "detected"
    response_status: str = "none"
    rule_triggered: str
    description: str
    detection_evidence: Optional[dict[str, Any]] = None
    raw_payload: Optional[dict[str, Any]] = None

    model_config = {"from_attributes": True}


class DetectionRuleOut(BaseModel):
    id: int
    code: str
    name: str
    rule_type: str
    description: str
    condition_summary: str
    threshold: int
    window_minutes: int
    severity: str
    is_enabled: bool
    version: int = 1
    hit_count: int = 0
    false_positive_count: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}


class DetectionRuleUpdate(BaseModel):
    threshold: Optional[int] = Field(default=None, ge=1, le=500)
    window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    severity: Optional[Literal["critical", "high", "medium", "low"]] = None
    is_enabled: Optional[bool] = None


class IPLookupRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    enrich_external: bool = True

    @field_validator("ip_address")
    @classmethod
    def validate_lookup_ip(cls, v: str) -> str:
        return _validate_ip_string(v, allow_empty=False)


class IPIntelligenceOut(BaseModel):
    id: int
    ip_address: str
    reputation_score: int
    threat_category: str
    is_malicious: bool
    isp: str
    asn: str
    country: str
    country_code: str
    city: str
    latitude: float
    longitude: float
    abuse_reports: int
    source: str
    tags: Optional[list[str]] = None
    last_seen: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertOut(BaseModel):
    id: int
    title: str
    description: str
    severity: str
    status: str
    source_ip: str
    event_id: Optional[int] = None
    risk_score: int
    rule_name: str
    dedup_key: Optional[str] = None
    occurrence_count: int = 1
    last_seen_at: Optional[datetime] = None
    false_positive: bool = False
    assigned_to: Optional[str] = None
    acknowledged_by: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertUpdate(BaseModel):
    status: Optional[Literal["open", "acknowledged", "resolved"]] = None
    assigned_to: Optional[str] = None
    false_positive: Optional[bool] = None


class ContainmentActionRequest(BaseModel):
    action: Literal["investigating", "contained", "verified_blocked"] = "verified_blocked"
    notes: str = Field(default="", max_length=500)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = ""
    severity: Literal["critical", "high", "medium", "low"] = "high"
    source_ip: str = ""
    assignee_name: str = "Unassigned"
    affected_assets: list[str] = Field(default_factory=list)

    @field_validator("source_ip")
    @classmethod
    def validate_incident_ip(cls, v: str) -> str:
        return _validate_ip_string(v, allow_empty=True)


class IncidentUpdate(BaseModel):
    status: Optional[Literal["open", "investigating", "contained", "resolved"]] = None
    severity: Optional[Literal["critical", "high", "medium", "low"]] = None
    assignee_name: Optional[str] = None
    assignee_id: Optional[int] = None
    resolution_notes: Optional[str] = None


class IncidentNoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


class IncidentOut(BaseModel):
    id: int
    incident_code: str
    title: str
    description: str
    severity: str
    status: str
    assignee_id: Optional[int] = None
    assignee_name: str
    source_ip: str
    affected_assets: Optional[list[str]] = None
    resolution_notes: str
    timeline: Optional[list[dict[str, Any]]] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AgentInvestigateRequest(BaseModel):
    target_type: Literal["alert", "incident", "event", "ip"]
    target_id: int = 0
    target_ip: Optional[str] = None
    analyst_question: str = ""


class AgentRunOut(BaseModel):
    id: int
    target_type: str
    target_id: int
    actor_email: str
    status: str
    summary: str
    evidence_refs: Optional[list[dict[str, Any]]] = None
    tool_calls: Optional[list[dict[str, Any]]] = None
    recommendations: Optional[list[str]] = None
    draft_incident: Optional[dict[str, Any]] = None
    model_used: str
    latency_ms: int
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: int
    actor_email: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    details: str
    ip_address: str
    created_at: datetime

    model_config = {"from_attributes": True}


class RetentionPolicyOut(BaseModel):
    id: int
    resource_type: str
    retain_days: int
    is_enabled: bool
    last_applied_at: Optional[datetime] = None
    updated_at: datetime

    model_config = {"from_attributes": True}


class RetentionPolicyUpdate(BaseModel):
    retain_days: Optional[int] = Field(default=None, ge=1, le=3650)
    is_enabled: Optional[bool] = None


class MLTrainRequest(BaseModel):
    test_ratio: float = Field(default=0.25, ge=0.15, le=0.45)
    random_state: int = Field(default=42, ge=0, le=99999)
    contamination: float = Field(default=0.18, ge=0.02, le=0.45)
    min_samples: int = Field(default=12, ge=8, le=1000)


class MLModelVersionOut(BaseModel):
    id: int
    version_tag: str
    model_name: str
    model_family: str
    task_type: str
    status: str
    is_active: bool
    scores_calibrated: bool
    artifact_sha256: str = ""
    dataset_version: str = ""
    feature_schema_version: str = "3.0.0"
    feature_schema: Optional[list[str]] = None
    training_metadata: Optional[dict[str, Any]] = None
    metrics: Optional[dict[str, Any]] = None
    feature_importances: Optional[list[dict[str, Any]]] = None
    created_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DatasetVersionOut(BaseModel):
    id: int
    version_tag: str
    provenance: str
    schema_version: str
    row_count: int
    duplicate_count: int
    missing_value_count: int
    positive_count: int
    negative_count: int
    verified_label_count: int
    weak_label_count: int
    readiness_status: str
    quality_report: Optional[dict[str, Any]] = None
    created_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class MLTrainingJobOut(BaseModel):
    id: int
    job_uid: str
    status: str
    progress_pct: int
    stage_message: str
    dataset_version: str
    trained_model_ids: Optional[list[int]] = None
    error_message: Optional[str] = None
    cancel_requested: bool
    created_by: str
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class MLPredictRequest(BaseModel):
    event_id: Optional[int] = None
    source_ip: str = "185.220.101.4"
    event_type: str = "http_anomaly"
    action: str = "alert"
    status_code: Optional[int] = 403
    bytes_transferred: int = Field(default=1024, ge=0)
    failed_attempts_window: int = Field(default=1, ge=0)
    event_count_window: int = Field(default=2, ge=0)
    unique_endpoints_window: int = Field(default=1, ge=0)
    endpoint: str = "/login"
    user_agent: str = "Mozilla/5.0"
    protocol: str = "HTTPS"
    target_port: Optional[int] = 443
    timestamp: Optional[datetime] = None
    ip_reputation_score: float = Field(default=0.0, ge=0.0, le=100.0)
    is_malicious_feed: int = Field(default=0, ge=0, le=1)
    model_version_id: Optional[int] = None


class MLPredictionOut(BaseModel):
    id: int
    model_version_id: int
    event_id: Optional[int] = None
    model_name: str
    predicted_label: str
    threat_probability: Optional[float] = None
    anomaly_score: Optional[float] = None
    scores_calibrated: bool
    confidence_band: str
    inference_latency_ms: float
    feature_values: Optional[dict[str, Any]] = None
    top_attributions: Optional[list[dict[str, Any]]] = None
    analyst_feedback: Optional[str] = None
    feedback_by: Optional[str] = None
    feedback_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class MLFeedbackRequest(BaseModel):
    feedback: Literal["true_positive", "false_positive", "true_negative", "false_negative"]


class AgentFeedbackRequest(BaseModel):
    rating: Literal["helpful", "partially_accurate", "inaccurate"]
    notes: str = Field(default="", max_length=500)
