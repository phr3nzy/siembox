export type SignalType = 'logs' | 'spans' | 'metrics' | 'signals' | 'findings' | 'stories' | 'audit';

export type KeyScope = 'ingest' | 'query' | 'admin' | 'readonly_demo' | 'agent';

export type RoleType = 'owner' | 'admin' | 'operator' | 'analyst' | 'viewer';

export type AgentPermissions = 'read' | 'triage' | 'ops_admin';

export type SettingsSectionId =
  | 'alerts'
  | 'repos'
  | 'cloud'
  | 'storage'
  | 'users'
  | 'agents'
  | 'keys';

export type ConsoleViewId =
  | 'posture'
  | 'overview'
  | 'explorer'
  | 'traces'
  | 'metrics'
  | 'siem'
  | 'scans'
  | 'onboarding';

export type SiemTabId = 'signals' | 'mitre' | 'entities' | 'rules' | 'cases' | 'webhooks';

export interface Principal {
  tenant_id: string;
  scope: KeyScope | string;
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

export interface AuthStatusResponse {
  demo_enabled: boolean;
  demo_api_key?: string;
  single_org: boolean;
  principal: Principal | null;
}

export type LoginRequest =
  | { email: string; password: string; tenant_slug?: string }
  | { api_key: string };

export interface LoginResponse {
  token: string;
  principal: Principal;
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

export interface ServiceRED {
  service: string;
  requests: number;
  errors: number;
  error_rate: number;
  p50_ms?: number;
  p95_ms: number;
  p99_ms?: number;
}

export interface OverviewStreamStats {
  signal: 'logs' | 'spans' | 'metrics' | SignalType;
  ingest_eps?: number;
  total_rows: number;
  cold_rows: number;
  l0_rows: number;
  l0_raw_bytes?: number;
  hot_rows: number;
  raw_bytes: number;
  storage_bytes: number;
  saved_bytes: number;
  compression_ratio: number;
  compression_pct: number;
  segment_count: number;
  l0_segments: number;
  l1_segments: number;
  retention_days: number;
  min_ts?: number;
  max_ts?: number;
}

export interface OverviewResponse {
  tenant_id: string;
  ingest_eps: number;
  ingest_bytes_per_sec: number;
  ingest_logs_eps?: number;
  ingest_spans_eps?: number;
  ingest_metrics_eps?: number;
  storage_bytes: number;
  storage_raw_bytes?: number;
  storage_saved_bytes?: number;
  compression_ratio?: number;
  compression_pct?: number;
  quota_bytes: number;
  hot_ring_bytes: number;
  hot_ring_cap_bytes?: number;
  hot_events?: number;
  live_subscribers?: number;
  wal_bytes?: number;
  l0_buffered_rows?: number;
  l0_buffered_bytes?: number;
  segment_count: number;
  l0_segments?: number;
  l1_segments?: number;
  cold_rows?: number;
  signals_by_severity: Record<string, number>;
  signals_by_status?: Record<string, number>;
  enabled_rules?: number;
  total_rules?: number;
  correlation_keys?: number;
  tracked_entities?: number;
  open_cases: number;
  cases_by_status?: Record<string, number>;
  active_services?: number;
  active_hosts?: number;
  metric_series?: number;
  metric_names?: number;
  retention_logs_days?: number;
  retention_metrics_days?: number;
  streams?: OverviewStreamStats[];
  top_entities: EntityRisk[];
  services: ServiceRED[];
  service_edges?: number;
}

export interface QueryRequest {
  query: string;
  start_ns: number;
  end_ns: number;
  limit: number;
}

export interface QueryStats {
  segments_evaluated: number;
  segments_pruned: number;
  rows_scanned: number;
  hot_rows_scanned: number;
  duration_ms: number;
}

export interface QueryResult {
  signal: SignalType;
  columns: string[];
  rows: Array<Record<string, unknown>>;
  stats: QueryStats;
}

export interface TailFrame {
  signal: SignalType;
  record: Record<string, unknown>;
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

export interface TraceSummary {
  trace_id: string;
  root_service: string;
  root_operation: string;
  start_ts: number;
  duration_ms: number;
  span_count: number;
  error_count: number;
  services: string[];
}

export interface TraceDetailResponse {
  trace_id: string;
  start_ts: number;
  duration_ns: number;
  critical_path_span_ids: string[];
  spans: SpanRecord[];
  logs: LogRecord[];
}

export interface TopologyNode {
  service: string;
  calls: number;
  errors: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
}

export interface TopologyEdge {
  source: string;
  target: string;
  calls: number;
  errors: number;
  p50_ms?: number;
  p95_ms: number;
  p99_ms?: number;
}

export interface TopologyResponse {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface MetricSamplePoint {
  timestamp: number;
  value: number;
  p50?: number;
  p95?: number;
  p99?: number;
  exemplar_trace_id?: string;
  exemplar_span_id?: string;
}

export interface MetricSeries {
  service: string;
  points: MetricSamplePoint[];
}

export interface MetricSeriesResponse {
  name: string;
  series: MetricSeries[];
}

export type SignalStatus = 'open' | 'triaging' | 'benign' | 'escalated';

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

export interface MITRETechniqueCell {
  id: string;
  name: string;
  rule_count: number;
  active_signals: number;
}

export interface MITRETacticColumn {
  id: string;
  name: string;
  techniques: MITRETechniqueCell[];
}

export interface MITREResponse {
  tactics: MITRETacticColumn[];
}

export interface SiemRule {
  id: string;
  title: string;
  level: string;
  enabled: boolean;
  builtin?: boolean;
  type: 'sequence' | 'threshold' | 'first_seen' | 'anomaly' | 'stateless' | string;
  mitre_tactics?: string[];
  mitre_techniques?: string[];
  yaml_body: string;
}

export interface ReplayRequest {
  yaml_body: string;
  logs: LogRecord[];
  spans: SpanRecord[];
}

export interface ReplayResponse {
  valid: boolean;
  matched_count: number;
  signals: SecuritySignal[];
  diagnostics: string[];
}

export type CaseStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';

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

export interface CaseDetailResponse {
  case: CaseRecord;
  comments: CaseComment[];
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

export interface CreateKeyResponse {
  plain_key: string;
  record: APIKeyRecord;
}

export type FindingStatus =
  | 'open'
  | 'triaging'
  | 'resolved'
  | 'accepted_risk'
  | 'false_positive';

export type ScansTabId = 'findings' | 'runs' | 'ci';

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

// --- Virtual Commander: Code-to-Runtime Command Center (v1.6.0) ---

export type CommandRange = '1h' | '24h' | '7d';
export type CommandFocus = 'toxic' | 'stories' | 'anomalies' | 'drift';
export type DriftStatus = 'verified' | 'drifted' | 'unscanned' | 'unknown';
export type StoryStatus = 'open' | 'investigating' | 'contained' | 'false_positive';
export type MappingKind =
  | 'repo'
  | 'waf_host'
  | 'waf_webacl'
  | 'dast_host'
  | 'cloud_arn_prefix'
  | 'db_host';
export type WebhookProvider = 'generic' | 'slack' | 'discord' | 'pagerduty';

export interface ObservedDestination {
  host: string;
  first_seen_ts: number;
  last_seen_ts: number;
  hit_count?: number;
  state?: 'baseline' | 'anomalous' | 'trusted' | string;
  scope_key?: string;
}

export interface ObservedTLSIssuer {
  upstream_host: string;
  issuer: string;
  first_seen_ts: number;
  last_seen_ts: number;
  hit_count?: number;
  state?: 'baseline' | 'anomalous' | 'trusted' | string;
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
  status: DriftStatus | string;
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
  kind: 'egress_dest' | 'tls_issuer' | 'image_digest' | string;
  value: string;
  state: 'baseline' | 'anomalous' | 'trusted' | string;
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
  drift_status: DriftStatus | string;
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
  status: 'ok' | 'warn' | 'critical' | string;
  drift_status?: DriftStatus | string;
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
  range: CommandRange | string;
  nodes: CommandGraphNode[];
  edges: CommandGraphEdge[];
}

export interface CommandSitrepResponse {
  range: CommandRange | string;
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
    calls?: number;
    errors?: number;
    error_rate?: number;
    p95_ms?: number;
    p99_ms?: number;
  };
  waf: {
    blocked_count?: number;
    allowed_count?: number;
    range?: string;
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
}

export interface AlertWebhook {
  id: string;
  tenant_id: string;
  name: string;
  provider: WebhookProvider | string;
  url: string;
  has_secret: boolean;
  min_severity: string;
  events: string[];
  enabled: boolean;
  last_status_code?: number;
  last_error?: string;
  last_sent_ts?: number;
  created_at: number;
}

// --- v2.0.0 Enterprise Integrations, Settings, RBAC & Audit Log ---

export type IntegrationProvider = 'github' | 'gitlab' | 'aws' | 'cloudflare';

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
}

export interface PatchSettingsRequest {
  workspace_name?: string;
  retention_logs_days?: number;
  retention_spans_days?: number;
  retention_metrics_days?: number;
  quota_bytes?: number;
  onboarding_completed?: boolean;
  k2_consume_enabled?: boolean;
  k2_stream_id?: string;
  k2_endpoint?: string;
  k2_subscription?: string;
  k2_start_at?: string;
  k2_token?: string;
  k2_produce_enabled?: boolean;
  k2_mirror_signals?: string[];
  storage_backend?: 'local' | 's3' | 'r2';
  s3_endpoint?: string;
  s3_region?: string;
  s3_bucket?: string;
  s3_prefix?: string;
  s3_access_key?: string;
  s3_secret_key?: string;
  s3_session_token?: string;
  s3_path_style?: boolean;
  object_cache_bytes?: number;
}

export interface PatchSettingsResponse {
  tenant_settings: TenantSettings;
  instance_settings: InstanceSettings;
  quota_clamped: boolean;
  active_backend: string;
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

export interface UserRecord {
  id: string;
  tenant_id: string;
  email: string;
  role: RoleType | string;
  created_at: number;
  disabled_at?: number;
  last_login_at?: number;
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
