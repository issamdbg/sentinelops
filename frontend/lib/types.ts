/**
 * TypeScript mirrors of the SentinelOps FastAPI/Pydantic schemas
 * (`backend/app/schemas.py` and `backend/app/models.py` enums).
 */

export type Role = "admin" | "analyst" | "viewer";
export type Criticality = "low" | "medium" | "high" | "critical";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingState =
  | "open"
  | "triaged"
  | "in_progress"
  | "mitigated"
  | "accepted_risk";
export type OwaspCategory =
  | "A01"
  | "A02"
  | "A03"
  | "A04"
  | "A05"
  | "A06"
  | "A07"
  | "A08"
  | "A09"
  | "A10";
export type AlertRuleId = "R1" | "R2" | "R3" | "R4";

/* -------------------------------------------------------------------- generic */

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

/* ----------------------------------------------------------------------- auth */

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  totp_enabled: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface MfaRequiredResponse {
  mfa_required: true;
  mfa_token: string;
}

export type LoginResponse = TokenResponse | MfaRequiredResponse;

export function isMfaRequired(response: LoginResponse): response is MfaRequiredResponse {
  return (
    typeof (response as MfaRequiredResponse).mfa_token === "string" &&
    (response as MfaRequiredResponse).mfa_required === true
  );
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface MfaVerifyRequest {
  mfa_token: string;
  code: string;
}

export interface RefreshRequest {
  refresh_token: string;
}

export interface LogoutRequest {
  refresh_token?: string | null;
  all_sessions?: boolean;
}

export interface LogoutResponse {
  status: string;
  sessions_revoked: number;
}

export interface MfaEnrollResponse {
  secret: string;
  provisioning_uri: string;
}

export interface MfaConfirmResponse {
  backup_codes: string[];
}
export interface MfaDisableResponse {
  status: string;
  totp_enabled: boolean;
}

export interface SessionRead {
  id: string;
  ip: string | null;
  user_agent: string | null;
  created_at: string;
  expires_at: string;
  current: boolean;
}

/* --------------------------------------------------------------------- assets */

export interface AssetRead {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  criticality: Criticality;
  owner_id: string | null;
  tags: string[];
  api_key_prefix: string | null;
  api_key_created_at: string | null;
  api_key_last_used_at: string | null;
  open_findings: number;
  critical_findings: number;
  is_deleted: boolean;
  created_at: string;
  updated_at: string;
}

export interface AssetCreate {
  hostname: string;
  ip: string;
  os?: string;
  criticality?: Criticality;
  owner_id?: string | null;
  tags?: string[];
}

export interface AssetUpdate {
  hostname?: string;
  ip?: string;
  os?: string;
  criticality?: Criticality;
  owner_id?: string | null;
  tags?: string[];
}

export interface AssetApiKeyResponse {
  asset_id: string;
  api_key: string;
  prefix: string;
  created_at: string;
  message: string;
}

export interface AssetOption {
  id: string;
  hostname: string;
}

export interface AssetOptionsResponse {
  assets: AssetOption[];
}

/* ------------------------------------------------------------------- findings */

export interface FindingRead {
  id: string;
  asset_id: string;
  asset_hostname: string | null;
  title: string;
  description: string;
  cve_id: string | null;
  cwe_ids: string[];
  cvss_score: number | null;
  cvss_vector: string | null;
  severity: Severity;
  owasp_category: string;
  owasp_label: string | null;
  state: FindingState;
  fingerprint: string;
  path: string | null;
  scanner: string;
  first_seen: string;
  last_seen: string;
  sla_due_at: string | null;
  is_overdue: boolean;
  mitigated_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingCreate {
  asset_id: string;
  title: string;
  description?: string;
  cve_id?: string | null;
  cwe_ids?: string[];
  cvss_score?: number | null;
  cvss_vector?: string | null;
  severity?: Severity | null;
  owasp_category?: OwaspCategory | null;
  path?: string | null;
  scanner?: string;
}

export interface FindingStateUpdate {
  state: FindingState;
}

export type FindingSort = "risk" | "newest" | "oldest" | "sla" | "cvss";

/* -------------------------------------------------------------------- imports */

export interface ImportSummary {
  scanner: string;
  scan_date: string;
  total_processed: number;
  created: number;
  updated: number;
  findings: FindingRead[];
}

export type ImportScanner = "trivy" | "zap" | "generic";

/* --------------------------------------------------------------------- alerts */

export interface AlertRead {
  id: string;
  asset_id: string;
  asset_hostname: string | null;
  rule_id: string;
  severity: Severity;
  title: string;
  details: Record<string, unknown>;
  count: number;
  is_acknowledged: boolean;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
}

export interface AlertAckResponse {
  id: string;
  is_acknowledged: boolean;
  acknowledged_at: string | null;
}

export interface AlertWsMessage {
  type: "alert";
  alert: AlertRead;
}

export interface AlertWsHello {
  type: "hello";
  message: string;
}

export interface AlertWsPong {
  type: "pong";
}

export type AlertWsServerMessage = AlertWsMessage | AlertWsHello | AlertWsPong;

/* ---------------------------------------------------------------------- audit */

export interface AuditRead {
  id: number;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  entity_type: string;
  entity_id: string | null;
  diff: Record<string, unknown>;
  ip: string | null;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked: number;
  total: number;
  first_broken_id: number | null;
  reason: string | null;
}

/* ---------------------------------------------------------------------- stats */

export interface FindingsOverTimePoint {
  date: string;
  count: number;
}

export interface TopRiskAsset {
  asset_id: string;
  hostname: string;
  risk_score: number;
  critical: number;
  high: number;
  open: number;
}

export interface RecentAlert {
  id: string;
  rule_id: string;
  severity: Severity;
  title: string;
  asset_hostname: string;
  is_acknowledged: boolean;
  created_at: string;
}

export interface OwaspDistributionItem {
  category: string;
  label: string;
  count: number;
}

export interface StatsSummary {
  total_assets: number;
  total_findings: number;
  open_findings: number;
  open_by_severity: Record<string, number>;
  severity_distribution: Record<string, number>;
  sla_breaches: number;
  mttr_hours: number | null;
  alerts_24h: number;
  unacknowledged_alerts: number;
  findings_over_time: FindingsOverTimePoint[];
  top_risk_assets: TopRiskAsset[];
  recent_alerts: RecentAlert[];
  owasp_distribution: OwaspDistributionItem[];
}

/* ------------------------------------------------------------------ log events */

export interface LogEventRead {
  id: string;
  asset_id: string;
  timestamp: string;
  level: string;
  message: string;
  user: string | null;
  source_ip: string | null;
  country: string | null;
  event_type: string;
  created_at: string;
}
