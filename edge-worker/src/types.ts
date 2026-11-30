export type SignalType =
  | 'logs'
  | 'spans'
  | 'metrics'
  | 'signals'
  | 'findings'
  | 'stories'
  | 'audit';

export type KeyScope = 'ingest' | 'query' | 'admin' | 'readonly_demo' | 'agent';
export type RoleType = 'owner' | 'admin' | 'operator' | 'analyst' | 'viewer';
export type AgentPermissions = 'read' | 'triage' | 'ops_admin';
export type FindingStatus =
  | 'open'
  | 'triaging'
  | 'resolved'
  | 'accepted_risk'
  | 'false_positive';
export type StoryStatus = 'open' | 'investigating' | 'contained' | 'false_positive';
export type SignalStatus = 'open' | 'triaging' | 'benign' | 'escalated';
export type CaseStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';
export type IntegrationProvider = 'github' | 'gitlab' | 'aws' | 'cloudflare';
export type MappingKind =
  | 'repo'
  | 'waf_host'
  | 'waf_webacl'
  | 'dast_host'
  | 'cloud_arn_prefix'
  | 'db_host';

export interface Env {
  WORKSPACE: DurableObjectNamespace;
  ASSETS?: Fetcher;
  R2_BUCKET?: R2Bucket;
  SIEMBOX_OWNER_EMAIL?: string;
  SIEMBOX_OWNER_PASSWORD?: string;
  SIEMBOX_INGEST_KEY?: string;
  SIEMBOX_ENCRYPTION_KEY?: string;
  SIEMBOX_DEMO_MODE?: string;
  SIEMBOX_WORKSPACE_NAME?: string;
  SIEMBOX_ALLOWED_ORIGINS?: string;
  SIEMBOX_ALLOW_PRIVATE_URLS?: string;
}

export interface SqlAdapter {
  exec<T extends Record<string, unknown> = Record<string, unknown>>(
    query: string,
    ...params: unknown[]
  ): T[];
  databaseSize?: () => number;
}

export interface Principal {
  tenant_id: string;
  scope: KeyScope;
  key_id?: string;
  user_id?: string;
  email?: string;
  role?: RoleType | string;
  is_demo: boolean;
  bootstrap_owner?: boolean;
  agent_name?: string;
  agent_permissions?: AgentPermissions | string;
  rate_limit_rpm?: number;
}

export interface UserRecord {
  id: string;
  tenant_id: string;
  email: string;
  role: RoleType;
  created_at: number;
  disabled_at?: number;
  last_login_at?: number;
}

export interface APIKeyRecord {
  id: string;
  tenant_id: string;
  name: string;
  prefix: string;
  scope: KeyScope;
  agent_name?: string;
  agent_permissions?: AgentPermissions | string;
  expires_at?: number;
  rate_limit_rpm?: number;
  created_by_user_id?: string;
  created_at: number;
  revoked_at?: number;
  last_used_at?: number;
}

export interface AuditLogEntry {
  id: string;
  tenant_id: string;
  seq: number;
  timestamp: number;
  actor_type: string;
  actor_id: string;
  actor_name: string;
  role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  status: string;
  ip?: string;
  before_json?: string;
  after_json?: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  checked_entries: number;
  broken_at_seq: number;
  reason?: string;
}

export interface LogRecord {
  tenant_id?: string;
  seq?: number;
  timestamp: number;
  ingest_ts?: number;
  trace_id?: string;
  span_id?: string;
  severity: string;
  severity_num?: number;
  service: string;
  host?: string;
  body: string;
  attrs?: Record<string, string>;
}

export interface SpanEvent {
  timestamp: number;
  name: string;
  attrs?: Record<string, string>;
}

export interface SpanRecord {
  tenant_id?: string;
  seq?: number;
  timestamp: number;
  end_timestamp: number;
  duration_ns: number;
  trace_id: string;
  span_id: string;
  parent_span_id?: string;
  service: string;
  operation: string;
  kind: string;
  status_code: string;
  status_msg?: string;
  host?: string;
  attrs?: Record<string, string>;
  events?: SpanEvent[];
}

export interface MetricPoint {
  tenant_id?: string;
  timestamp: number;
  name: string;
  kind: string;
  service: string;
  host?: string;
  value: number;
  exemplar_trace_id?: string;
  exemplar_span_id?: string;
  attrs?: Record<string, string>;
}

export interface SecuritySignal {
  id: string;
  tenant_id: string;
  timestamp: number;
  rule_id: string;
  rule_title: string;
  severity: string;
  dedup_key: string;
  status: SignalStatus | string;
  mitre_tactics?: string[];
  mitre_techniques?: string[];
  entity_type?: string;
  entity_id?: string;
  summary: string;
  matched_log_seqs?: number[];
  matched_trace_ids?: string[];
  attrs?: Record<string, string>;
}

export interface EntityRisk {
  tenant_id: string;
  entity_type: string;
  entity_id: string;
  score: number;
  signal_count: number;
  last_seen_ts: number;
  recent_rules?: string[];
  updated_at?: number;
}

export interface SiemRule {
  id: string;
  title: string;
  level: string;
  enabled: boolean;
  builtin?: boolean;
  type: string;
  mitre_tactics?: string[];
  mitre_techniques?: string[];
  yaml_body: string;
}

export interface CaseRecord {
  id: string;
  tenant_id: string;
  title: string;
  description?: string;
  severity: string;
  status: CaseStatus | string;
  assignee?: string;
  signal_ids?: string[];
  log_seqs?: number[];
  trace_ids?: string[];
  ioc_tags?: string[];
  created_at: number;
  updated_at: number;
}

export interface CaseComment {
  id: string;
  case_id: string;
  tenant_id: string;
  author: string;
  body: string;
  kind?: string;
  created_at: number;
}

export interface ScanIngestMetadata {
  format?: string;
  scanner?: string;
  repo?: string;
  branch?: string;
  commit_sha?: string;
  pipeline_id?: string;
  service?: string;
  environment?: string;
  target?: string;
  image_digest?: string;
  reconcile?: boolean;
  gate_failed?: boolean;
}

export interface ScanRun {
  id: string;
  tenant_id: string;
  timestamp: number;
  scanner: string;
  format: string;
  repo?: string;
  branch?: string;
  commit_sha?: string;
  pipeline_id?: string;
  service?: string;
  environment?: string;
  target?: string;
  image_digest?: string;
  artifact_type?: string;
  total_findings: number;
  new_findings: number;
  resolved_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  secret_count: number;
  gate_failed: boolean;
  attrs?: Record<string, string>;
}

export interface ScanFinding {
  id: string;
  tenant_id: string;
  fingerprint: string;
  last_scan_id?: string;
  scanner: string;
  category: string;
  rule_id: string;
  title: string;
  description?: string;
  severity: string;
  status: FindingStatus | string;
  incoming_status?: string;
  cve?: string;
  cwe?: string;
  owasp?: string;
  cvss_score?: number;
  package?: string;
  installed_version?: string;
  fixed_version?: string;
  purl?: string;
  file_path?: string;
  start_line?: number;
  end_line?: number;
  code_snippet?: string;
  snippet_start_line?: number;
  endpoint_url?: string;
  resource_id?: string;
  remediation?: string;
  repo?: string;
  branch?: string;
  commit_sha?: string;
  service?: string;
  environment?: string;
  target?: string;
  image_digest?: string;
  occurrences: number;
  first_seen_ts: number;
  last_seen_ts: number;
  resolved_at?: number;
  runtime_exposed?: boolean;
  runtime_signal_count?: number;
  attrs?: Record<string, string>;
}

export interface ScanSummaryResponse {
  tenant_id: string;
  open_findings: number;
  critical_open: number;
  high_open: number;
  medium_open: number;
  low_open: number;
  secrets_open: number;
  fixable_open: number;
  resolved_total: number;
  repos_monitored: number;
  runtime_exposed_count: number;
  by_scanner: Record<string, number>;
  by_category: Record<string, number>;
  recent_runs: ScanRun[];
}

export interface ObservedDestination {
  host: string;
  first_seen_ts: number;
  last_seen_ts: number;
  hit_count?: number;
  state?: string;
  scope_key?: string;
}

export interface ObservedTLSIssuer {
  upstream_host: string;
  issuer: string;
  first_seen_ts: number;
  last_seen_ts: number;
  hit_count?: number;
  state?: string;
  scope_key?: string;
}

export interface RuntimeAsset {
  tenant_id: string;
  asset_type: string;
  asset_id: string;
  service?: string;
  environment?: string;
  host?: string;
  region?: string;
  cloud_account?: string;
  container_id?: string;
  ecs_task_arn?: string;
  image_name?: string;
  image_digest?: string;
  commit_sha?: string;
  version?: string;
  internet_facing: boolean;
  observed_hosts?: string[];
  observed_egress?: ObservedDestination[];
  observed_tls_issuers?: ObservedTLSIssuer[];
  first_seen_ts: number;
  last_seen_ts: number;
  attrs?: Record<string, string>;
}

export interface AssetMapping {
  id: string;
  tenant_id: string;
  match_kind: MappingKind | string;
  pattern: string;
  target_asset_type: string;
  target_asset_id: string;
  created_at: number;
}

export interface DriftVerdict {
  service: string;
  status: string;
  running_digest?: string;
  expected_digest?: string;
  reason?: string;
  active_containers: number;
  drifted_containers: number;
  unscanned_containers: number;
  last_scan_id?: string;
  last_scan_ts?: number;
}

export interface TenantBaseline {
  tenant_id: string;
  scope_key: string;
  kind: string;
  value: string;
  state: string;
  first_seen_ts: number;
  last_seen_ts: number;
  last_alert_ts: number;
  hit_count: number;
}

export interface StoryEvent {
  timestamp: number;
  kind: string;
  label: string;
  detail?: string;
  service?: string;
  entity?: string;
  trace_id?: string;
  span_id?: string;
  finding_id?: string;
  file_path?: string;
  start_line?: number;
}

export interface AttackStory {
  id: string;
  tenant_id: string;
  cluster_key: string;
  title: string;
  severity: string;
  status: StoryStatus | string;
  suppressed_until?: number;
  primary_actor?: string;
  affected_services: string[];
  affected_assets: string[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  signal_ids: string[];
  trace_ids: string[];
  finding_ids: string[];
  timeline: StoryEvent[];
  signal_count: number;
  first_seen_ts: number;
  last_seen_ts: number;
  case_id?: string;
}

export interface ToxicFactor {
  kind: string;
  label: string;
  points: number;
  detail?: string;
}

export interface ToxicCombination {
  service: string;
  environment?: string;
  score: number;
  severity: string;
  internet_facing: boolean;
  drift_status: string;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  active_stories: number;
  anomaly_count: number;
  datastores?: string[];
  factors: ToxicFactor[];
  top_finding_id?: string;
  top_story_id?: string;
}

export interface CommandSitrepSummary {
  active_stories: number;
  critical_stories: number;
  high_stories: number;
  toxic_count: number;
  top_toxic_service?: string;
  top_toxic_score?: number;
  drifted_services: number;
  unscanned_services: number;
  verified_services: number;
  anomalies_24h: number;
  posture: Record<string, number>;
}

export interface CommandGraphNode {
  id: string;
  asset_type: string;
  asset_id: string;
  label: string;
  layer: number;
  environment?: string;
  status: string;
  drift_status?: string;
  internet_facing: boolean;
  calls: number;
  errors: number;
  error_rate: number;
  p95_ms: number;
  p99_ms: number;
  posture_counts?: Record<string, number>;
  active_stories: number;
  anomaly_count: number;
  toxic_score: number;
  waf_blocks?: number;
  image_digest?: string;
  running_containers?: number;
}

export interface CommandGraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  label?: string;
  calls?: number;
  errors?: number;
  p95_ms?: number;
  p99_ms?: number;
  blocked_count?: number;
  anomalous?: boolean;
  badge?: string;
}

export interface CommandGraphResponse {
  range: string;
  nodes: CommandGraphNode[];
  edges: CommandGraphEdge[];
}

export interface CommandSitrepResponse {
  range: string;
  generated_at: number;
  summary?: CommandSitrepSummary;
  stories?: AttackStory[];
  toxic_combinations?: ToxicCombination[];
  graph?: CommandGraphResponse;
}

export interface CommandTraceSummary {
  trace_id: string;
  span_id: string;
  operation: string;
  status_code: string;
  duration_ms: number;
  timestamp: number;
}

export interface CommandAssetDossier {
  asset_type: string;
  asset_id: string;
  resolved_target?: string;
  asset?: RuntimeAsset;
  drift?: DriftVerdict;
  toxic?: ToxicCombination;
  red: {
    calls: number;
    errors: number;
    error_rate: number;
    p95_ms: number;
    p99_ms: number;
  };
  waf: {
    blocked_count: number;
    allowed_count: number;
    range: string;
  };
  containers: RuntimeAsset[];
  observed_egress: ObservedDestination[];
  observed_tls_issuers: ObservedTLSIssuer[];
  findings: ScanFinding[];
  findings_by_category: Record<string, ScanFinding[]>;
  stories: AttackStory[];
  recent_signals: SecuritySignal[];
  recent_traces: CommandTraceSummary[];
  mappings: AssetMapping[];
  linked_repos?: string[];
}

export interface DiscoveredResource {
  id: string;
  kind: string;
  name: string;
  region?: string;
  default_branch?: string;
  language?: string;
  arn?: string;
  endpoint?: string;
  url?: string;
  meta?: Record<string, string>;
}

export interface SelectedResource {
  id: string;
  kind: string;
  name: string;
  target_asset_type?: string;
  target_asset_id?: string;
  attach_k2?: boolean;
  k2_start_at?: string;
}

export interface Integration {
  id: string;
  tenant_id: string;
  provider: IntegrationProvider | string;
  name: string;
  config: Record<string, unknown>;
  secrets?: Record<string, string>;
  has_secret: boolean;
  has_r2_keys?: boolean;
  status: string;
  last_sync_ts?: number;
  last_error?: string;
  discovered: DiscoveredResource[];
  selected: SelectedResource[];
  created_at: number;
  updated_at: number;
}

export interface R2PreFill {
  endpoint: string;
  region: string;
  bucket?: string;
  has_r2_keys: boolean;
}

export interface DiscoveryResult {
  provider: IntegrationProvider | string;
  synthetic_preview?: boolean;
  resources: DiscoveredResource[];
  ci_snippet?: string;
  suggested_r2?: R2PreFill;
  synced_at: number;
}

export interface TenantSettings {
  tenant_id: string;
  workspace_name?: string;
  retention_logs_days: number;
  retention_spans_days: number;
  retention_metrics_days: number;
  quota_bytes: number;
  platform_quota_bytes: number;
  onboarding_completed: boolean;
  k2_consume_enabled: boolean;
  k2_stream_id?: string;
  k2_endpoint?: string;
  k2_subscription?: string;
  k2_start_at?: string;
  has_k2_token: boolean;
  k2_produce_enabled: boolean;
  k2_mirror_signals?: string[];
  updated_at: number;
}

export interface InstanceSettings {
  storage_backend: 'local' | 's3' | 'r2' | string;
  r2_bound: boolean;
  s3_endpoint?: string;
  s3_region?: string;
  s3_bucket?: string;
  s3_prefix?: string;
  has_s3_credentials: boolean;
  s3_path_style?: boolean;
  object_cache_bytes: number;
  updated_at: number;
}

export interface SettingsResponse {
  tenant_settings: TenantSettings;
  instance_settings: InstanceSettings;
  can_manage_storage: boolean;
  active_backend: string;
  storage_backend: string;
  r2_bound: boolean;
}

export interface CleanupPlan {
  tenant_id: string;
  expired_segments: number;
  expired_segment_ids?: string[];
  reclaimable_bytes: number;
  l0_compactable_segments: number;
  expired_containers: number;
  expired_waf_stats: number;
  expired_closed_stories: number;
  expired_sessions: number;
  audit_logs_preserved: boolean;
  plan_hash: string;
  confirm_token?: string;
  confirm_expires_at?: number;
}

export interface CleanupResult {
  dry_run: boolean;
  plan: CleanupPlan;
  deleted_segments: number;
  compacted_segments: number;
  freed_bytes: number;
  pruned_containers: number;
  pruned_waf_stats: number;
  pruned_closed_stories: number;
  pruned_sessions: number;
  audit_logs_preserved: boolean;
}

export interface AlertWebhook {
  id: string;
  tenant_id: string;
  name: string;
  provider: string;
  url: string;
  secret?: string;
  has_secret: boolean;
  min_severity: string;
  events: string[];
  enabled: boolean;
  last_status_code?: number;
  last_error?: string;
  last_sent_ts?: number;
  created_at: number;
}

export interface QueryRequest {
  query: string;
  start_ns?: number;
  end_ns?: number;
  limit?: number;
}

export interface QueryResult {
  signal: SignalType;
  columns: string[];
  rows: Array<Record<string, unknown>>;
  stats: {
    segments_evaluated: number;
    segments_pruned: number;
    rows_scanned: number;
    hot_rows_scanned: number;
    duration_ms: number;
  };
}

// --- Canonical Constants & RBAC Helpers ---

export const DEMO_PUBLIC_API_KEY =
  'sbx_dem_000000000000000000000000000000000000000000000000';

export const PLATFORM_QUOTA_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB DO SQLite Free ceiling

export function nowNs(): number {
  return Math.trunc(Date.now()) * 1_000_000;
}

export function normalizeRole(raw?: string | null): RoleType | '' {
  const s = (raw ?? '').trim().toLowerCase();
  if (s === 'owner' || s === 'admin' || s === 'operator' || s === 'analyst' || s === 'viewer') {
    return s;
  }
  return '';
}

export function validRole(raw?: string | null): raw is RoleType {
  return normalizeRole(raw) !== '';
}

export function isPrivilegedRole(raw?: string | null): boolean {
  const r = normalizeRole(raw);
  return r === 'owner' || r === 'admin';
}

export function normalizeAgentPermissions(raw?: string | null): AgentPermissions {
  const s = (raw ?? '').trim().toLowerCase();
  if (s === 'ops_admin' || s === 'triage' || s === 'read') return s;
  return 'read';
}

export function validIntegrationProvider(raw?: string | null): raw is IntegrationProvider {
  const s = (raw ?? '').trim().toLowerCase();
  return s === 'github' || s === 'gitlab' || s === 'aws' || s === 'cloudflare';
}

export function canIngest(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo' || p.scope === 'agent') return false;
  return p.scope === 'ingest' || p.scope === 'admin';
}

export function canQuery(p: Principal | null): boolean {
  if (!p || p.scope === 'agent' || p.scope === 'ingest') return false;
  return p.scope === 'query' || p.scope === 'admin' || p.scope === 'readonly_demo';
}

export function canTriage(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo' || p.scope === 'agent' || p.scope === 'ingest') {
    return false;
  }
  if (p.user_id) {
    const r = normalizeRole(p.role);
    return r === 'owner' || r === 'admin' || r === 'analyst';
  }
  return p.scope === 'admin';
}

export function canOperate(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo' || p.scope === 'agent' || p.scope === 'ingest') {
    return false;
  }
  if (p.user_id) {
    const r = normalizeRole(p.role);
    return r === 'owner' || r === 'admin' || r === 'operator';
  }
  return p.scope === 'admin';
}

export function canAdmin(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo' || p.scope === 'agent' || p.scope === 'ingest') {
    return false;
  }
  if (p.user_id) {
    const r = normalizeRole(p.role);
    return r === 'owner' || r === 'admin';
  }
  return p.scope === 'admin';
}

export function canManageOwners(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo' || p.scope === 'agent' || p.scope === 'ingest') {
    return false;
  }
  if (p.user_id) {
    return normalizeRole(p.role) === 'owner';
  }
  return p.scope === 'admin' && Boolean(p.bootstrap_owner);
}

export function canQueryAudit(p: Principal | null): boolean {
  if (!p || p.scope === 'agent' || p.scope === 'ingest') return false;
  if (p.is_demo || p.scope === 'readonly_demo') return true;
  if (p.user_id) {
    const r = normalizeRole(p.role);
    return r === 'owner' || r === 'admin' || r === 'analyst';
  }
  return p.scope === 'admin';
}

export function canUseMCP(p: Principal | null): boolean {
  if (!p || p.is_demo || p.scope === 'readonly_demo') return false;
  if (p.scope === 'agent') return true;
  return canAdmin(p);
}

export function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...extraHeaders,
  };
  return new Response(JSON.stringify(payload), { status, headers });
}

export function jsonError(
  status: number,
  message: string,
  extraHeaders?: Record<string, string>
): Response {
  return jsonResponse({ error: message }, status, extraHeaders);
}

export function firstNonEmpty(...vals: Array<string | undefined | null>): string {
  for (const v of vals) {
    const t = (v ?? '').trim();
    if (t) return t;
  }
  return '';
}

export function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function asNum(v: unknown, fallback = 0): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'bigint') return Number(v);
  if (typeof v === 'string' && v.trim()) {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return fallback;
}

export function asStr(v: unknown, fallback = ''): string {
  if (typeof v === 'string') return v;
  if (v === null || v === undefined) return fallback;
  return String(v);
}
