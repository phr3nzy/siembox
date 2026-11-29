export type SignalType = 'logs' | 'spans' | 'metrics' | 'signals' | 'findings';

export type KeyScope = 'ingest' | 'query' | 'admin' | 'readonly_demo';

export type ConsoleViewId =
  | 'overview'
  | 'explorer'
  | 'traces'
  | 'metrics'
  | 'siem'
  | 'scans'
  | 'onboarding';

export type SiemTabId = 'signals' | 'mitre' | 'entities' | 'rules' | 'cases';

export interface Principal {
  tenant_id: string;
  scope: KeyScope | string;
  email?: string;
  role?: string;
  is_demo: boolean;
}

export interface AuthStatusResponse {
  demo_enabled: boolean;
  demo_api_key?: string;
  single_org: boolean;
  principal: Principal | null;
}

export type LoginRequest =
  | { email: string; password: string }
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
