export type Severity = "critical" | "high" | "medium" | "low";
export type UserRole = "admin" | "analyst" | "viewer";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  department: string;
  is_active: boolean;
  last_login?: string | null;
  created_at: string;
}

export interface SecurityEvent {
  id: number;
  event_uid?: string;
  idempotency_key?: string | null;
  timestamp: string;
  source_ip: string;
  destination_ip?: string;
  hostname?: string;
  source_system?: string;
  data_origin?: "live" | "imported" | "historical" | "synthetic" | string;
  parse_status?: "parsed" | "partial" | "failed" | string;
  parse_error?: string;
  country: string;
  country_code: string;
  city: string;
  latitude: number;
  longitude: number;
  event_type: string;
  username: string;
  endpoint: string;
  severity: Severity;
  risk_score: number;
  status: string;
  detection_status?: string;
  response_status?: string;
  rule_triggered: string;
  description: string;
  detection_evidence?: {
    score_breakdown?: Record<string, number>;
    observed_signals?: Record<string, unknown>;
    matched_rules?: Array<{ code: string; version: number; severity: string }>;
  } | null;
  raw_payload?: Record<string, unknown> | null;
}

export interface PaginatedEventsResponse {
  items: SecurityEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface DetectionRule {
  id: number;
  code: string;
  name: string;
  rule_type: string;
  description: string;
  condition_summary: string;
  threshold: number;
  window_minutes: number;
  severity: Severity;
  is_enabled: boolean;
  version?: number;
  hit_count?: number;
  false_positive_count?: number;
  created_at: string;
}

export interface IPIntelligence {
  id: number;
  ip_address: string;
  reputation_score: number;
  threat_category: string;
  is_malicious: boolean;
  isp: string;
  asn: string;
  country: string;
  country_code: string;
  city: string;
  latitude: number;
  longitude: number;
  abuse_reports: number;
  source: string;
  tags?: string[] | null;
  last_seen: string;
  updated_at: string;
}

export interface AlertItem {
  id: number;
  title: string;
  description: string;
  severity: Severity;
  status: "open" | "acknowledged" | "resolved";
  source_ip: string;
  event_id?: number | null;
  risk_score: number;
  rule_name: string;
  dedup_key?: string | null;
  occurrence_count?: number;
  last_seen_at?: string | null;
  false_positive?: boolean;
  assigned_to?: string | null;
  acknowledged_by?: string | null;
  created_at: string;
}

export interface IncidentTimelineEntry {
  ts: string;
  actor: string;
  message: string;
}

export interface Incident {
  id: number;
  incident_code: string;
  title: string;
  description: string;
  severity: Severity;
  status: "open" | "investigating" | "contained" | "resolved";
  assignee_id?: number | null;
  assignee_name: string;
  source_ip: string;
  affected_assets?: string[] | null;
  resolution_notes: string;
  timeline?: IncidentTimelineEntry[] | null;
  created_at: string;
  updated_at: string;
}

export interface SOCRunbook {
  id: string;
  title: string;
  category: string;
  mitre_techniques: string[];
  relevance_score?: number;
  steps: string[];
  verification_checks?: string[];
}

export interface AgentRun {
  id: number;
  target_type: "alert" | "incident" | "event" | "ip";
  target_id: number;
  actor_email: string;
  status: "needs_review" | "approved" | "dismissed";
  summary: string;
  evidence_refs?: Array<{ type: string; id: number; label: string }> | null;
  tool_calls?: Array<{ tool: string; args: Record<string, unknown>; result_summary: string; ts?: string }> | null;
  recommendations?: string[] | null;
  draft_incident?: {
    title?: string;
    severity?: Severity;
    source_ip?: string;
    affected_assets?: string[];
    evidence_summary?: string;
    risk_assessment?: {
      score: number;
      level: Severity;
      factors: string[];
    };
    mitre_mappings?: Array<{
      technique_id: string;
      tactic: string;
      name: string;
      evidence_basis: string;
    }>;
    matched_runbooks?: SOCRunbook[];
    ml_assessment?: {
      status: string;
      model_name?: string | null;
      predicted_label?: string | null;
      threat_probability?: number | null;
      anomaly_score?: number | null;
      scores_calibrated?: boolean;
    };
    security_guardrails?: {
      injection_detected: boolean;
      flagged_fields: string[];
      defense_layers?: string[];
      tool_policy: string;
      budget_used?: { tools: number; max_tools: number };
    };
    evidence_verification?: {
      observed_facts: Array<{ statement: string; evidence_ref: string }>;
      hypotheses: string[];
      uncertainty_notes: string[];
      unsupported_claims_filtered?: number;
    };
    provider_telemetry?: {
      provider: string;
      privacy_mode: string;
      token_usage?: Record<string, number | null> | null;
      timeout_seconds?: number;
      error?: string | null;
    };
    analyst_feedback?: {
      rating: "helpful" | "partially_accurate" | "inaccurate";
      notes?: string;
      reviewer: string;
      reviewed_at: string;
    };
  } | null;
  model_used: string;
  latency_ms: number;
  approved_by?: string | null;
  approved_at?: string | null;
  created_at: string;
}

export interface AuditLog {
  id: number;
  actor_email: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface DashboardOverview {
  environment: string;
  ingestion_health: {
    status: string;
    last_event_at: string | null;
    enabled_rules: number;
    total_rules: number;
  };
  kpis: {
    total_events: number;
    critical_events: number;
    critical_high_threats: number;
    suspicious_ips: number;
    failed_logins: number;
    open_alerts: number;
    active_incidents: number;
    blocked_events: number;
    posture_score: number;
    suspicious_activity?: number;
    monitored_assets?: number;
    active_collectors?: number;
    ai_investigations?: number;
    ai_pending_review?: number;
  };
  timeline: Array<{
    time: string;
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  severity_breakdown: Array<{ severity: string; count: number }>;
  attack_vectors: Array<{ type: string; raw_type: string; count: number }>;
  incident_status_breakdown?: Array<{ status: string; count: number }>;
  detection_summary: Array<{
    code: string;
    name: string;
    severity: string;
    is_enabled: boolean;
    hits: number;
  }>;
  geo_threats: Array<{
    country: string;
    country_code: string;
    count: number;
    critical: number;
    lat: number;
    lon: number;
    max_risk: number;
  }>;
  recent_incidents: Incident[];
  recent_events: SecurityEvent[];
  recent_agent_runs?: AgentRun[];
  top_malicious_ips: IPIntelligence[];
}

export interface MLFeatureImportance {
  feature: string;
  importance: number;
  coefficient?: number;
  direction: string;
}

export interface MLModelVersion {
  id: number;
  version_tag: string;
  model_name: string;
  model_family: string;
  task_type: "supervised_binary" | "unsupervised_anomaly" | string;
  status: string;
  is_active: boolean;
  scores_calibrated: boolean;
  artifact_sha256?: string;
  dataset_version?: string;
  feature_schema_version?: string;
  feature_schema?: string[] | null;
  training_metadata?: {
    dataset?: {
      total_events: number;
      positive_count: number;
      negative_count: number;
      label_sources: Record<string, number>;
      excluded_leakage_columns: string[];
      feature_count: number;
    };
    split?: {
      strategy: string;
      three_way_feasible?: boolean;
      test_ratio: number;
      train_count: number;
      val_count?: number;
      test_count: number;
      train_positive: number;
      val_positive?: number;
      test_positive: number;
      train_max_timestamp: string;
      test_min_timestamp: string;
      chronological_no_future_leakage: boolean;
    };
    baseline_stats?: Record<string, { mean: number; std: number }>;
  } | null;
  metrics?: {
    precision?: number;
    recall?: number;
    f1?: number;
    accuracy?: number;
    pr_auc?: number | null;
    roc_auc?: number | null;
    false_positive_rate?: number;
    false_negative_rate?: number;
    dataset_size?: number;
    evaluation_date?: string;
    model_version?: string;
    confusion_matrix?: { tn: number; fp: number; fn: number; tp: number };
    test_support?: { total: number; positive: number; negative: number };
    inference_latency_ms?: number;
    batch_latency_ms?: number;
    scores_calibrated: boolean;
    anomaly_rate?: number;
    flagged_count?: number;
    reference_pr_auc?: number | null;
    precision_at_threshold?: number;
    recall_at_threshold?: number;
    score_summary?: { min: number; p50: number; p90: number; max: number };
    score_distribution?: Array<{ bucket: string; count: number }>;
    calibration_note?: string;
  } | null;
  feature_importances?: MLFeatureImportance[] | null;
  created_by: string;
  created_at: string;
}

export interface MLPredictionAttribution {
  feature: string;
  value: number;
  contribution: number;
  abs_contribution: number;
  direction: string;
  method: string;
}

export interface MLPrediction {
  id: number;
  model_version_id: number;
  event_id?: number | null;
  model_name: string;
  predicted_label: string;
  threat_probability?: number | null;
  anomaly_score?: number | null;
  scores_calibrated: boolean;
  confidence_band: string;
  inference_latency_ms: number;
  feature_values?: Record<string, number> | null;
  top_attributions?: MLPredictionAttribution[] | null;
  analyst_feedback?: string | null;
  feedback_by?: string | null;
  feedback_at?: string | null;
  created_at: string;
}

export interface DatasetVersion {
  id: number;
  version_tag: string;
  provenance: string;
  schema_version: string;
  row_count: number;
  duplicate_count: number;
  missing_value_count: number;
  positive_count: number;
  negative_count: number;
  verified_label_count: number;
  weak_label_count: number;
  readiness_status: string;
  quality_report?: {
    readiness_reasons?: string[];
    raw_row_count?: number;
  } | null;
  created_by: string;
  created_at: string;
}

export interface MLTrainingJob {
  id: number;
  job_uid: string;
  status: string;
  progress_pct: number;
  stage_message: string;
  dataset_version: string;
  trained_model_ids?: number[] | null;
  error_message?: string | null;
  cancel_requested: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface MLStatusResponse {
  status: "ready" | "untrained";
  feature_schema: string[];
  excluded_leakage_columns: string[];
  models: MLModelVersion[];
  active_model: MLModelVersion | null;
  anomaly_model: MLModelVersion | null;
  latest_dataset?: DatasetVersion | null;
  jobs?: MLTrainingJob[];
  monitoring: {
    has_active_model: boolean;
    active_model_name: string | null;
    active_model_version: string | null;
    has_anomaly_model: boolean;
    total_predictions: number;
    recent_window_count: number;
    avg_inference_latency_ms: number | null;
    feedback_summary: {
      true_positive: number;
      false_positive: number;
      true_negative: number;
      false_negative: number;
      reviewed_total: number;
      live_precision: number | null;
      live_recall: number | null;
      live_accuracy: number | null;
    };
    drift_status: string;
    drift_features: Array<{
      feature: string;
      baseline_mean: number;
      recent_mean: number;
      z_shift: number;
      status: string;
    }>;
  };
  recent_predictions: MLPrediction[];
}
