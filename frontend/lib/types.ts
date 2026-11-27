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
  timestamp: string;
  source_ip: string;
  destination_ip?: string;
  source_system?: string;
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
  rule_triggered: string;
  description: string;
  raw_payload?: Record<string, unknown> | null;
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

export interface AgentRun {
  id: number;
  target_type: "alert" | "incident" | "event" | "ip";
  target_id: number;
  actor_email: string;
  status: "needs_review" | "approved" | "dismissed";
  summary: string;
  evidence_refs?: Array<{ type: string; id: number; label: string }> | null;
  tool_calls?: Array<{ tool: string; args: Record<string, unknown>; result_summary: string }> | null;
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
  top_malicious_ips: IPIntelligence[];
}
