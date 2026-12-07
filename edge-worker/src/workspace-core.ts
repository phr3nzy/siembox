import { ensureDemoWorkspaceSeeded, refreshDemoTimestamps } from './demo-seed';
import {
  dummyVerifyPBKDF2,
  hashPasswordPBKDF2,
  randomId,
  randomToken,
  SecretVault,
  sha256Hex,
  verifyPasswordPBKDF2,
} from './crypto';
import {
  applyIntegrationSelections,
  BlockedURLError,
  discoverIntegrationResources,
  getIntegration,
  listIntegrations,
  sanitizeIntegrationForAPI,
  saveIntegration,
  syntheticDemoDiscovery,
  validateIntegrationConfig,
} from './integrations';
import { MCPHandler } from './mcp';
import {
  deleteCommandMapping,
  getCommandAssetDossier,
  getCommandGraph,
  getCommandSitrep,
  getCommandStory,
  invalidateFleetCache,
  listCommandMappings,
  listCommandStories,
  promoteCommandStory,
  syncAutoDerivedStories,
  trustCommandBaseline,
  updateCommandStoryStatus,
  upsertCommandMapping,
} from './posture';
import {
  countScanFindings,
  dedupeRepoFileScanFindings,
  extractScanMetadataFromRequest,
  getScanSummary,
  ingestScanReport,
  listScanFindings,
  listScanRuns,
  updateScanFindingStatus,
} from './scans';
import { compileWhereFilter, executeSiQL, parseSiQL, parseSourceType } from './siql';
import { BlobStorage, MAX_INGEST_BYTES, readRequestBodyBytes } from './storage';
import {
  addCaseComment,
  assertTenantQuota,
  createAPIKey,
  createCase,
  createUserAccount,
  createWebhook,
  deleteUserAccount,
  deleteWebhook,
  dispatchMatchingWebhooks,
  getCaseDetail,
  getMetricSeries,
  getMITREMatrix,
  getOverview,
  getSettingsResponse,
  getTopology,
  getTraceWaterfall,
  ingestNDJSONText,
  ingestOTLPLogsJSON,
  ingestOTLPMetricsJSON,
  ingestOTLPTracesJSON,
  ingestSyslogText,
  listAPIKeys,
  listAuditLogs,
  listCases,
  listEntities,
  listMetricNames,
  listSiemRules,
  listSignals,
  listTraces,
  listUsers,
  listWebhooks,
  patchSettings,
  QuotaExceededError,
  recordPrincipalAudit,
  replaySiemRule,
  revokeAPIKey,
  runTenantCleanup,
  saveSiemRule,
  testWebhook,
  updateCaseStatus,
  updateSignalStatus,
  updateUserAccount,
  verifyAuditChain,
  type SiemEvalContext,
} from './telemetry';
import {
  asNum,
  asStr,
  canAdmin,
  canIngest,
  canOperate,
  canQuery,
  canQueryAudit,
  canTriage,
  DEMO_PUBLIC_API_KEY,
  jsonError,
  jsonResponse,
  normalizeRole,
  nowNs,
  PLATFORM_QUOTA_BYTES,
  validIntegrationProvider,
  type Env,
  type KeyScope,
  type LogRecord,
  type Principal,
  type SelectedResource,
  type SqlAdapter,
} from './types';

const DEFAULT_TENANT_ID = 'default';
const DEMO_TENANT_ID = 'demo';
const SESSION_TTL_NS = 7 * 24 * 3600 * 1e9;
const MAX_JSON_BODY = 4 * 1024 * 1024;

export function initWorkspaceSchema(sql: SqlAdapter): void {
  const statements = [
    `CREATE TABLE IF NOT EXISTS tenants (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      quota_bytes INTEGER NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      email TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      disabled_at INTEGER NOT NULL DEFAULT 0,
      last_login_at INTEGER NOT NULL DEFAULT 0,
      UNIQUE(tenant_id, email)
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      name TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      prefix TEXT NOT NULL,
      scope TEXT NOT NULL,
      agent_name TEXT NOT NULL DEFAULT '',
      agent_permissions TEXT NOT NULL DEFAULT '',
      expires_at INTEGER NOT NULL DEFAULT 0,
      rate_limit_rpm INTEGER NOT NULL DEFAULT 0,
      created_by_user_id TEXT NOT NULL DEFAULT '',
      bootstrap_owner INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      revoked_at INTEGER NOT NULL DEFAULT 0,
      last_used_at INTEGER NOT NULL DEFAULT 0
    )`,
    `CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      timestamp INTEGER NOT NULL,
      actor_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      role TEXT NOT NULL,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      status TEXT NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      before_json TEXT NOT NULL DEFAULT '',
      after_json TEXT NOT NULL DEFAULT '',
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      UNIQUE(tenant_id, seq)
    )`,
    `CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
      BEFORE UPDATE ON audit_logs
      BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
      END`,
    `CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
      BEFORE DELETE ON audit_logs
      BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
      END`,
    `CREATE TABLE IF NOT EXISTS blob_store (
      key TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      backend TEXT NOT NULL,
      content_encoding TEXT NOT NULL DEFAULT 'gzip',
      raw_bytes INTEGER NOT NULL DEFAULT 0,
      stored_bytes INTEGER NOT NULL DEFAULT 0,
      data BLOB,
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS scan_runs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      scanner TEXT NOT NULL,
      format TEXT NOT NULL,
      repo TEXT NOT NULL DEFAULT '',
      branch TEXT NOT NULL DEFAULT '',
      commit_sha TEXT NOT NULL DEFAULT '',
      pipeline_id TEXT NOT NULL DEFAULT '',
      service TEXT NOT NULL DEFAULT '',
      environment TEXT NOT NULL DEFAULT '',
      target TEXT NOT NULL DEFAULT '',
      image_digest TEXT NOT NULL DEFAULT '',
      artifact_type TEXT NOT NULL DEFAULT 'repo',
      total_findings INTEGER NOT NULL DEFAULT 0,
      new_findings INTEGER NOT NULL DEFAULT 0,
      resolved_findings INTEGER NOT NULL DEFAULT 0,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      secret_count INTEGER NOT NULL DEFAULT 0,
      gate_failed INTEGER NOT NULL DEFAULT 0,
      attrs TEXT NOT NULL DEFAULT '{}'
    )`,
    `CREATE TABLE IF NOT EXISTS scan_findings (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      last_scan_id TEXT NOT NULL DEFAULT '',
      scanner TEXT NOT NULL,
      category TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      cve TEXT NOT NULL DEFAULT '',
      cwe TEXT NOT NULL DEFAULT '',
      owasp TEXT NOT NULL DEFAULT '',
      cvss_score REAL NOT NULL DEFAULT 0,
      package TEXT NOT NULL DEFAULT '',
      installed_version TEXT NOT NULL DEFAULT '',
      fixed_version TEXT NOT NULL DEFAULT '',
      purl TEXT NOT NULL DEFAULT '',
      file_path TEXT NOT NULL DEFAULT '',
      start_line INTEGER NOT NULL DEFAULT 0,
      end_line INTEGER NOT NULL DEFAULT 0,
      code_snippet TEXT NOT NULL DEFAULT '',
      snippet_start_line INTEGER NOT NULL DEFAULT 0,
      endpoint_url TEXT NOT NULL DEFAULT '',
      resource_id TEXT NOT NULL DEFAULT '',
      remediation TEXT NOT NULL DEFAULT '',
      repo TEXT NOT NULL DEFAULT '',
      branch TEXT NOT NULL DEFAULT '',
      commit_sha TEXT NOT NULL DEFAULT '',
      service TEXT NOT NULL DEFAULT '',
      environment TEXT NOT NULL DEFAULT '',
      target TEXT NOT NULL DEFAULT '',
      image_digest TEXT NOT NULL DEFAULT '',
      occurrences INTEGER NOT NULL DEFAULT 1,
      first_seen_ts INTEGER NOT NULL,
      last_seen_ts INTEGER NOT NULL,
      resolved_at INTEGER NOT NULL DEFAULT 0,
      attrs TEXT NOT NULL DEFAULT '{}',
      UNIQUE(tenant_id, fingerprint)
    )`,
    `CREATE INDEX IF NOT EXISTS idx_scan_findings_tenant_status ON scan_findings(tenant_id, status)`,
    `CREATE TABLE IF NOT EXISTS logs (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      ingest_ts INTEGER NOT NULL,
      trace_id TEXT NOT NULL DEFAULT '',
      span_id TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL,
      severity_num INTEGER NOT NULL DEFAULT 9,
      service TEXT NOT NULL,
      host TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL,
      attrs TEXT NOT NULL DEFAULT '{}'
    )`,
    `CREATE INDEX IF NOT EXISTS idx_logs_tenant_ts ON logs(tenant_id, timestamp DESC)`,
    `CREATE TABLE IF NOT EXISTS spans (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      end_timestamp INTEGER NOT NULL,
      duration_ns INTEGER NOT NULL,
      trace_id TEXT NOT NULL,
      span_id TEXT NOT NULL,
      parent_span_id TEXT NOT NULL DEFAULT '',
      service TEXT NOT NULL,
      operation TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'INTERNAL',
      status_code TEXT NOT NULL DEFAULT 'UNSET',
      status_msg TEXT NOT NULL DEFAULT '',
      host TEXT NOT NULL DEFAULT '',
      attrs TEXT NOT NULL DEFAULT '{}',
      events TEXT NOT NULL DEFAULT '[]'
    )`,
    `CREATE INDEX IF NOT EXISTS idx_spans_tenant_trace ON spans(tenant_id, trace_id)`,
    `CREATE TABLE IF NOT EXISTS metrics (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      name TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'gauge',
      service TEXT NOT NULL,
      host TEXT NOT NULL DEFAULT '',
      value REAL NOT NULL,
      exemplar_trace_id TEXT NOT NULL DEFAULT '',
      exemplar_span_id TEXT NOT NULL DEFAULT '',
      attrs TEXT NOT NULL DEFAULT '{}'
    )`,
    `CREATE INDEX IF NOT EXISTS idx_metrics_tenant_name ON metrics(tenant_id, name, timestamp)`,
    `CREATE TABLE IF NOT EXISTS security_signals (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      rule_title TEXT NOT NULL,
      severity TEXT NOT NULL,
      dedup_key TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      mitre_tactics TEXT NOT NULL DEFAULT '[]',
      mitre_techniques TEXT NOT NULL DEFAULT '[]',
      entity_type TEXT NOT NULL DEFAULT '',
      entity_id TEXT NOT NULL DEFAULT '',
      summary TEXT NOT NULL,
      matched_log_seqs TEXT NOT NULL DEFAULT '[]',
      matched_trace_ids TEXT NOT NULL DEFAULT '[]',
      attrs TEXT NOT NULL DEFAULT '{}'
    )`,
    `CREATE TABLE IF NOT EXISTS entity_risks (
      tenant_id TEXT NOT NULL,
      entity_type TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      score REAL NOT NULL DEFAULT 0,
      signal_count INTEGER NOT NULL DEFAULT 0,
      last_seen_ts INTEGER NOT NULL,
      recent_rules TEXT NOT NULL DEFAULT '[]',
      updated_at INTEGER NOT NULL,
      PRIMARY KEY(tenant_id, entity_type, entity_id)
    )`,
    `CREATE TABLE IF NOT EXISTS siem_rules (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      title TEXT NOT NULL,
      level TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      rule_type TEXT NOT NULL DEFAULT 'stateless',
      mitre_tactics TEXT NOT NULL DEFAULT '[]',
      mitre_techniques TEXT NOT NULL DEFAULT '[]',
      yaml_body TEXT NOT NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY(tenant_id, id)
    )`,
    `CREATE TABLE IF NOT EXISTS cases (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      assignee TEXT NOT NULL DEFAULT '',
      signal_ids TEXT NOT NULL DEFAULT '[]',
      log_seqs TEXT NOT NULL DEFAULT '[]',
      trace_ids TEXT NOT NULL DEFAULT '[]',
      ioc_tags TEXT NOT NULL DEFAULT '[]',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS case_comments (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      author TEXT NOT NULL,
      body TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'note',
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS runtime_assets (
      tenant_id TEXT NOT NULL,
      asset_type TEXT NOT NULL,
      asset_id TEXT NOT NULL,
      service TEXT NOT NULL DEFAULT '',
      environment TEXT NOT NULL DEFAULT '',
      host TEXT NOT NULL DEFAULT '',
      region TEXT NOT NULL DEFAULT '',
      cloud_account TEXT NOT NULL DEFAULT '',
      container_id TEXT NOT NULL DEFAULT '',
      ecs_task_arn TEXT NOT NULL DEFAULT '',
      image_name TEXT NOT NULL DEFAULT '',
      image_digest TEXT NOT NULL DEFAULT '',
      commit_sha TEXT NOT NULL DEFAULT '',
      version TEXT NOT NULL DEFAULT '',
      internet_facing INTEGER NOT NULL DEFAULT 0,
      observed_hosts TEXT NOT NULL DEFAULT '[]',
      observed_egress TEXT NOT NULL DEFAULT '[]',
      observed_tls_issuers TEXT NOT NULL DEFAULT '[]',
      first_seen_ts INTEGER NOT NULL,
      last_seen_ts INTEGER NOT NULL,
      attrs TEXT NOT NULL DEFAULT '{}',
      PRIMARY KEY(tenant_id, asset_type, asset_id)
    )`,
    `CREATE TABLE IF NOT EXISTS asset_mappings (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      match_kind TEXT NOT NULL,
      pattern TEXT NOT NULL,
      target_asset_type TEXT NOT NULL,
      target_asset_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE(tenant_id, match_kind, pattern)
    )`,
    `CREATE TABLE IF NOT EXISTS tenant_baselines (
      tenant_id TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      kind TEXT NOT NULL,
      value TEXT NOT NULL,
      state TEXT NOT NULL,
      first_seen_ts INTEGER NOT NULL,
      last_seen_ts INTEGER NOT NULL,
      last_alert_ts INTEGER NOT NULL DEFAULT 0,
      hit_count INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY(tenant_id, scope_key, kind, value)
    )`,
    `CREATE TABLE IF NOT EXISTS attack_stories (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      cluster_key TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      suppressed_until INTEGER NOT NULL DEFAULT 0,
      primary_actor TEXT NOT NULL DEFAULT '',
      affected_services TEXT NOT NULL DEFAULT '[]',
      affected_assets TEXT NOT NULL DEFAULT '[]',
      mitre_tactics TEXT NOT NULL DEFAULT '[]',
      mitre_techniques TEXT NOT NULL DEFAULT '[]',
      signal_ids TEXT NOT NULL DEFAULT '[]',
      trace_ids TEXT NOT NULL DEFAULT '[]',
      finding_ids TEXT NOT NULL DEFAULT '[]',
      timeline TEXT NOT NULL DEFAULT '[]',
      signal_count INTEGER NOT NULL DEFAULT 1,
      first_seen_ts INTEGER NOT NULL,
      last_seen_ts INTEGER NOT NULL,
      case_id TEXT NOT NULL DEFAULT '',
      UNIQUE(tenant_id, cluster_key)
    )`,
    `CREATE TABLE IF NOT EXISTS waf_hourly_stats (
      tenant_id TEXT NOT NULL,
      hour_ts INTEGER NOT NULL,
      waf_id TEXT NOT NULL,
      service TEXT NOT NULL,
      blocked_count INTEGER NOT NULL DEFAULT 0,
      allowed_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(tenant_id, hour_ts, waf_id, service)
    )`,
    `CREATE TABLE IF NOT EXISTS integrations (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      provider TEXT NOT NULL,
      name TEXT NOT NULL,
      config_json TEXT NOT NULL DEFAULT '{}',
      secrets_enc TEXT NOT NULL DEFAULT '',
      has_secret INTEGER NOT NULL DEFAULT 0,
      has_r2_keys INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      last_sync_ts INTEGER NOT NULL DEFAULT 0,
      last_error TEXT NOT NULL DEFAULT '',
      discovered_json TEXT NOT NULL DEFAULT '[]',
      selected_json TEXT NOT NULL DEFAULT '[]',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS tenant_settings (
      tenant_id TEXT PRIMARY KEY,
      retention_logs_days INTEGER NOT NULL DEFAULT 30,
      retention_spans_days INTEGER NOT NULL DEFAULT 30,
      retention_metrics_days INTEGER NOT NULL DEFAULT 90,
      onboarding_completed INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL DEFAULT 0
    )`,
    `CREATE TABLE IF NOT EXISTS instance_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      storage_backend TEXT NOT NULL DEFAULT 'local',
      s3_endpoint TEXT NOT NULL DEFAULT '',
      s3_region TEXT NOT NULL DEFAULT 'auto',
      s3_bucket TEXT NOT NULL DEFAULT '',
      s3_prefix TEXT NOT NULL DEFAULT '',
      s3_creds_enc TEXT NOT NULL DEFAULT '',
      has_s3_credentials INTEGER NOT NULL DEFAULT 0,
      s3_path_style INTEGER NOT NULL DEFAULT 1,
      object_cache_bytes INTEGER NOT NULL DEFAULT 67108864,
      updated_at INTEGER NOT NULL DEFAULT 0
    )`,
    `CREATE TABLE IF NOT EXISTS cleanup_tokens (
      token_hash TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      plan_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at INTEGER NOT NULL DEFAULT 0
    )`,
    `CREATE TABLE IF NOT EXISTS alert_webhooks (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      url TEXT NOT NULL,
      secret_enc TEXT NOT NULL DEFAULT '',
      has_secret INTEGER NOT NULL DEFAULT 0,
      min_severity TEXT NOT NULL DEFAULT 'high',
      events_json TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_status_code INTEGER NOT NULL DEFAULT 0,
      last_error TEXT NOT NULL DEFAULT '',
      last_sent_ts INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS demo_seed_meta (
      tenant_id TEXT PRIMARY KEY,
      seed_version TEXT NOT NULL,
      seeded_at INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_spans_tenant_ts ON spans(tenant_id, timestamp DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_spans_tenant_svc_ts ON spans(tenant_id, service, timestamp DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_logs_tenant_ingest ON logs(tenant_id, ingest_ts)`,
    `CREATE INDEX IF NOT EXISTS idx_logs_tenant_trace ON logs(tenant_id, trace_id)`,
    `CREATE INDEX IF NOT EXISTS idx_signals_tenant_ts ON security_signals(tenant_id, timestamp DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_signals_tenant_dedup ON security_signals(tenant_id, dedup_key, status)`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user ON sessions(tenant_id, user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
    `CREATE INDEX IF NOT EXISTS idx_blob_store_tenant_created ON blob_store(tenant_id, created_at)`,
  ];

  for (const stmt of statements) {
    sql.exec(stmt);
  }
  dedupeRepoFileScanFindings(sql);
}

export interface TailAttachment {
  tenantId: string;
  signal: string;
  filter: string;
}

export interface TailWebSocketHost {
  acceptWebSocket(ws: WebSocket, attachment: TailAttachment): void;
  getWebSockets(): WebSocket[];
}

class HttpRequestError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = 'HttpRequestError';
  }
}

function isLoopbackOrLocalHost(host?: string): boolean {
  const h = (host ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '::1' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local')
  );
}

function safeDecodeParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new HttpRequestError(400, 'invalid URL encoding in path parameter');
  }
}

interface TailSubscriber {
  socket: WebSocket;
  tenantId: string;
  signal: string;
  filterFn: (row: Record<string, unknown>) => boolean;
}

const LOGIN_RATE_WINDOW_MS = 60_000;
const LOGIN_IP_LIMIT = 20;
const LOGIN_ACCOUNT_LIMIT = 10;
const MAX_LOGIN_RATE_BUCKETS = 4096;
const API_KEY_LAST_USED_THROTTLE_NS = 60 * 1e9;

export class WorkspaceCore {
  readonly sql: SqlAdapter;
  readonly env: Partial<Env>;
  readonly blobs: BlobStorage;
  readonly vault: SecretVault;
  private readonly fetchImpl: typeof fetch;
  private readonly wsHost?: TailWebSocketHost;
  private readonly waitUntil?: (p: Promise<unknown>) => void;
  private readonly mcp: MCPHandler;
  private readonly tailSubs = new Set<TailSubscriber>();
  private readonly filterCache = new Map<string, (row: Record<string, unknown>) => boolean>();
  private readonly loginBuckets = new Map<string, { count: number; resetAtMs: number }>();
  private bootstrapPromise: Promise<void> | null = null;
  private lastDemoFreshCheckMs = 0;

  constructor(opts: {
    sql: SqlAdapter;
    env: Partial<Env>;
    doId: string;
    fetchImpl?: typeof fetch;
    wsHost?: TailWebSocketHost;
    waitUntil?: (p: Promise<unknown>) => void;
  }) {
    this.sql = opts.sql;
    this.env = opts.env;
    this.blobs = new BlobStorage(opts.sql, opts.env.R2_BUCKET);
    const configuredKey = (opts.env.SIEMBOX_ENCRYPTION_KEY ?? '').trim();
    this.vault = new SecretVault(
      configuredKey || `siembox-do-fallback:${opts.doId}`,
      { isFallback: !configuredKey }
    );
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.wsHost = opts.wsHost;
    this.waitUntil = opts.waitUntil;
    this.mcp = new MCPHandler({
      sql: this.sql,
      blobs: this.blobs,
      vault: this.vault,
      allowedOrigins: this.allowedOrigins(),
      allowPrivateUrls: this.allowPrivateUrls,
    });
  }

  private get siemEvalCtx(): SiemEvalContext {
    return {
      vault: this.vault,
      fetchImpl: this.fetchImpl,
      allowPrivate: this.allowPrivateUrls,
      scheduleBackground: this.waitUntil,
    };
  }

  private get demoEnabled(): boolean {
    return (this.env.SIEMBOX_DEMO_MODE ?? 'false').trim().toLowerCase() === 'true';
  }

  private get allowPrivateUrls(): boolean {
    return (this.env.SIEMBOX_ALLOW_PRIVATE_URLS ?? 'false').trim().toLowerCase() === 'true';
  }

  private allowedOrigins(): string[] {
    const raw = (this.env.SIEMBOX_ALLOWED_ORIGINS ?? '').trim();
    if (raw) return raw.split(',').map((s) => s.trim()).filter(Boolean);
    return ['https://app.siembox.com'];
  }

  async ensureBootstrapped(requestHostname?: string): Promise<void> {
    if (!this.bootstrapPromise) {
      this.bootstrapPromise = this.runBootstrap(requestHostname).catch((err) => {
        this.bootstrapPromise = null;
        throw err;
      });
    }
    return this.bootstrapPromise;
  }

  private async runBootstrap(requestHostname?: string): Promise<void> {
    const now = nowNs();
    const workspaceName = (this.env.SIEMBOX_WORKSPACE_NAME ?? '').trim() || 'Siembox Cloud';

    // 1. Ensure default single-org tenant with onboarding_completed = 0 on first boot.
    this.sql.exec(
      `INSERT OR IGNORE INTO tenants (id, slug, name, quota_bytes, is_demo, created_at)
       VALUES (?, 'default', ?, ?, 0, ?)`,
      DEFAULT_TENANT_ID,
      workspaceName,
      PLATFORM_QUOTA_BYTES,
      now
    );
    this.sql.exec(
      `INSERT OR IGNORE INTO tenant_settings (
        tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
        onboarding_completed, updated_at
      ) VALUES (?, 30, 30, 90, 0, ?)`,
      DEFAULT_TENANT_ID,
      now
    );
    this.sql.exec(
      `INSERT OR IGNORE INTO instance_settings (id, storage_backend, s3_region, updated_at)
       VALUES (1, ?, 'auto', ?)`,
      this.blobs.activeBackend,
      now
    );

    // 2. Seed owner account from SIEMBOX_OWNER_EMAIL + SIEMBOX_OWNER_PASSWORD.
    // Only fall back to dev default credentials when running on loopback/local hostnames!
    const envEmail = (this.env.SIEMBOX_OWNER_EMAIL ?? '').trim().toLowerCase();
    const envPass = (this.env.SIEMBOX_OWNER_PASSWORD ?? '').trim();
    const allowLocalDevFallback = !envEmail && !envPass && isLoopbackOrLocalHost(requestHostname);
    const ownerEmail = envEmail || (allowLocalDevFallback ? 'admin@siembox.local' : '');
    const ownerPass = envPass || (allowLocalDevFallback ? 'siembox-dev-admin' : '');

    if (ownerEmail && ownerPass) {
      const existingOwner = this.sql.exec<{ id: string }>(
        `SELECT id FROM users WHERE tenant_id = ? AND LOWER(email) = LOWER(?)`,
        DEFAULT_TENANT_ID,
        ownerEmail
      )[0];

      if (!existingOwner) {
        const pwHash = await hashPasswordPBKDF2(ownerPass);
        this.sql.exec(
          `INSERT INTO users (id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at)
           VALUES (?, ?, ?, ?, 'owner', ?, 0, 0)`,
          randomId(),
          DEFAULT_TENANT_ID,
          ownerEmail,
          pwHash,
          now
        );
      }
    }

    // 3. Seed optional pre-provisioned ingest key from SIEMBOX_INGEST_KEY.
    const envIngestKey = (this.env.SIEMBOX_INGEST_KEY ?? '').trim();
    if (envIngestKey) {
      const keyHash = await sha256Hex(envIngestKey);
      const prefix = envIngestKey.slice(0, 16);
      const existingKey = this.sql.exec<{ id: string }>(
        `SELECT id FROM api_keys WHERE key_hash = ?`,
        keyHash
      )[0];
      if (!existingKey) {
        this.sql.exec(
          `INSERT INTO api_keys (
            id, tenant_id, name, key_hash, prefix, scope, created_at, revoked_at, last_used_at
          ) VALUES (?, ?, 'ci-ingest-bootstrap', ?, ?, 'ingest', ?, 0, 0)
          ON CONFLICT(id) DO UPDATE SET
            key_hash = excluded.key_hash,
            prefix = excluded.prefix,
            revoked_at = 0`,
          'env-ingest-key',
          DEFAULT_TENANT_ID,
          keyHash,
          prefix,
          now
        );
      }
    }

    // 4. Optional demo workspace (strictly opt-in via SIEMBOX_DEMO_MODE === "true").
    if (this.demoEnabled) {
      await ensureDemoWorkspaceSeeded(this.sql, this.blobs, now);
      this.lastDemoFreshCheckMs = Date.now();
    }
  }

  private getCompiledFilter(filterRaw: string): (row: Record<string, unknown>) => boolean {
    const key = filterRaw.trim();
    const cached = this.filterCache.get(key);
    if (cached) return cached;
    const fn = compileWhereFilter(key);
    if (this.filterCache.size > 256) this.filterCache.clear();
    this.filterCache.set(key, fn);
    return fn;
  }

  private activeTailSubscriberCount(tenantId: string): number {
    let count = 0;
    if (this.wsHost) {
      for (const ws of this.wsHost.getWebSockets()) {
        const att = ws.deserializeAttachment() as TailAttachment | null;
        if (att && att.tenantId === tenantId) count++;
      }
    }
    for (const sub of this.tailSubs) {
      if (sub.tenantId === tenantId) count++;
    }
    return count;
  }

  private isAllowedTailOrigin(origin: string, reqUrl: URL): boolean {
    try {
      const u = new URL(origin);
      if (u.host.toLowerCase() === reqUrl.host.toLowerCase()) return true;
      if (isLoopbackOrLocalHost(reqUrl.hostname) && isLoopbackOrLocalHost(u.hostname)) {
        return true;
      }
      const norm = origin.replace(/\/+$/, '').toLowerCase();
      return this.allowedOrigins().some((a) => {
        const na = a.trim().replace(/\/+$/, '').toLowerCase();
        return na === '*' || na === norm;
      });
    } catch {
      return false;
    }
  }

  private broadcastTail = (tenantId: string) => (signal: string, record: Record<string, unknown>) => {
    const hostSockets = this.wsHost ? this.wsHost.getWebSockets() : [];
    if (hostSockets.length === 0 && this.tailSubs.size === 0) return;
    const payload = JSON.stringify({ signal, record });

    for (const ws of hostSockets) {
      const att = ws.deserializeAttachment() as TailAttachment | null;
      if (!att || att.tenantId !== tenantId || att.signal !== signal) continue;
      try {
        const fn = this.getCompiledFilter(att.filter);
        if (!fn(record)) continue;
        ws.send(payload);
      } catch {
        try {
          ws.close(1011, 'tail delivery failed');
        } catch {
          // ignore
        }
      }
    }

    for (const sub of this.tailSubs) {
      if (sub.tenantId !== tenantId || sub.signal !== signal) continue;
      try {
        if (!sub.filterFn(record)) continue;
        sub.socket.send(payload);
      } catch {
        this.tailSubs.delete(sub);
      }
    }
  };

  // --- Token & Principal Resolution ---

  private extractBearer(request: Request): string {
    const auth = (request.headers.get('Authorization') ?? '').trim();
    if (!auth) return '';
    if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
    return auth;
  }

  private extractToken(request: Request): string {
    const b = this.extractBearer(request);
    if (b) return b;
    const u = new URL(request.url);
    if (u.pathname === '/api/v1/tail') {
      return (u.searchParams.get('token') ?? '').trim();
    }
    return '';
  }

  private checkLoginRateLimit(key: string, maxRequests: number): number {
    const now = Date.now();
    let bucket = this.loginBuckets.get(key);
    if (!bucket || now >= bucket.resetAtMs) {
      if (!bucket && this.loginBuckets.size >= MAX_LOGIN_RATE_BUCKETS) {
        for (const [k, v] of this.loginBuckets) {
          if (now >= v.resetAtMs) this.loginBuckets.delete(k);
        }
        if (this.loginBuckets.size >= MAX_LOGIN_RATE_BUCKETS) {
          const oldest = this.loginBuckets.keys().next().value;
          if (oldest !== undefined) this.loginBuckets.delete(oldest);
        }
      }
      bucket = { count: 0, resetAtMs: now + LOGIN_RATE_WINDOW_MS };
      this.loginBuckets.set(key, bucket);
    }
    if (bucket.count >= maxRequests) {
      return Math.max(1, Math.ceil((bucket.resetAtMs - now) / 1000));
    }
    bucket.count += 1;
    return 0;
  }

  async verifyToken(rawToken: string): Promise<Principal | null> {
    const tok = rawToken.trim();
    if (!tok) return null;
    const now = nowNs();

    if (tok.startsWith('sbx_ses_')) {
      const h = await sha256Hex(tok);
      const row = this.sql.exec<{
        tenant_id: string;
        user_id: string;
        expires_at: number;
        email: string;
        role: string;
        disabled_at: number;
        is_demo: number;
      }>(
        `SELECT s.tenant_id, s.user_id, s.expires_at, u.email, u.role, u.disabled_at, t.is_demo
         FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.tenant_id = s.tenant_id
         JOIN tenants t ON t.id = s.tenant_id
         WHERE s.token_hash = ?`,
        h
      )[0];
      if (!row || asNum(row.disabled_at) > 0 || asNum(row.expires_at) < now) return null;
      const role = normalizeRole(row.role) || 'viewer';
      const isDemo = asNum(row.is_demo) === 1;
      const scope: KeyScope = isDemo
        ? 'readonly_demo'
        : role === 'owner' || role === 'admin'
          ? 'admin'
          : 'query';
      return {
        tenant_id: row.tenant_id,
        scope,
        user_id: row.user_id,
        email: row.email,
        role,
        is_demo: isDemo,
      };
    }

    const keyHash = await sha256Hex(tok);
    const krow = this.sql.exec<{
      id: string;
      tenant_id: string;
      scope: string;
      agent_name: string;
      agent_permissions: string;
      expires_at: number;
      rate_limit_rpm: number;
      bootstrap_owner: number;
      revoked_at: number;
      last_used_at: number;
      is_demo: number;
    }>(
      `SELECT k.id, k.tenant_id, k.scope, k.agent_name, k.agent_permissions,
              k.expires_at, k.rate_limit_rpm, k.bootstrap_owner, k.revoked_at, k.last_used_at, t.is_demo
       FROM api_keys k
       JOIN tenants t ON t.id = k.tenant_id
       WHERE k.key_hash = ?`,
      keyHash
    )[0];

    if (!krow) return null;
    if (asNum(krow.revoked_at) > 0) return null;
    if (asNum(krow.expires_at) > 0 && asNum(krow.expires_at) < now) return null;

    if (now - asNum(krow.last_used_at) > API_KEY_LAST_USED_THROTTLE_NS) {
      this.sql.exec(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`, now, krow.id);
    }

    const scope = krow.scope as KeyScope;
    const isDemo = asNum(krow.is_demo) === 1 || scope === 'readonly_demo';
    return {
      tenant_id: krow.tenant_id,
      scope,
      key_id: krow.id,
      is_demo: isDemo,
      bootstrap_owner: asNum(krow.bootstrap_owner) === 1 || undefined,
      agent_name: krow.agent_name || undefined,
      agent_permissions: krow.agent_permissions || undefined,
      rate_limit_rpm: asNum(krow.rate_limit_rpm) || undefined,
    };
  }

  private async resolvePrincipal(
    request: Request,
    allowDemoFallback: boolean
  ): Promise<Principal | null> {
    const tok = this.extractToken(request);
    if (tok) return this.verifyToken(tok);
    if ((allowDemoFallback || request.headers.get('X-Siembox-Demo') === '1') && this.demoEnabled) {
      return {
        tenant_id: DEMO_TENANT_ID,
        scope: 'readonly_demo',
        is_demo: true,
      };
    }
    return null;
  }

  private async decodeJSON<T = Record<string, unknown>>(request: Request): Promise<T> {
    let bytes: Uint8Array;
    try {
      bytes = await readRequestBodyBytes(request, MAX_JSON_BODY);
    } catch (e) {
      const msg = (e as Error).message;
      throw new HttpRequestError(msg.includes('exceeds') ? 413 : 400, msg);
    }
    const text = new TextDecoder().decode(bytes).trim();
    if (!text) return {} as T;
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      throw new HttpRequestError(400, `invalid JSON body: ${(e as Error).message}`);
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpRequestError(400, 'request body must be a JSON object');
    }
    return parsed as T;
  }

  // --- Master Request Router ---

  async handleRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    await this.ensureBootstrapped(url.hostname);

    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (path === '/healthz' && method === 'GET') {
      return jsonResponse({ status: 'ok', runtime: 'cloudflare-workers' });
    }
    if (path === '/readyz' && method === 'GET') {
      return jsonResponse({ status: 'ready', storage_backend: this.blobs.activeBackend });
    }

    // Native Streamable HTTP JSON-RPC 2.0 MCP endpoint
    if (path === '/mcp') {
      return this.mcp.handle(request, (tok) => this.verifyToken(tok));
    }

    // OTLP & Telemetry Ingest routes (/v1/* and /api/v1/ingest/*)
    if (
      method === 'POST' &&
      (path === '/v1/logs' ||
        path === '/v1/traces' ||
        path === '/v1/metrics' ||
        path === '/api/v1/ingest/ndjson' ||
        path === '/api/v1/ingest/syslog' ||
        path === '/api/v1/ingest/scan')
    ) {
      return this.handleIngest(request, path);
    }

    // Public Auth routes
    if (path === '/api/v1/auth/status' && method === 'GET') {
      return this.handleAuthStatus(request);
    }
    if (path === '/api/v1/auth/login' && method === 'POST') {
      return this.handleLogin(request);
    }
    if (path === '/api/v1/auth/logout' && method === 'POST') {
      return this.handleLogout(request);
    }

    if (!path.startsWith('/api/v1/')) {
      return jsonError(404, 'endpoint not found');
    }

    // Authenticated /api/v1/* middleware with strict sbx_agt_ confinement
    const principal = await this.resolvePrincipal(request, true);
    if (!principal) {
      return jsonError(401, 'unauthorized');
    }
    if (principal.scope === 'agent') {
      return jsonError(403, 'agent keys are restricted to /mcp');
    }
    if (
      this.demoEnabled &&
      principal.tenant_id === DEMO_TENANT_ID &&
      Date.now() - this.lastDemoFreshCheckMs >= 5 * 60_000
    ) {
      this.lastDemoFreshCheckMs = Date.now();
      refreshDemoTimestamps(this.sql);
    }

    try {
      return await this.routeAuthedAPI(request, url, path, method, principal);
    } catch (e) {
      if (e instanceof HttpRequestError) {
        return jsonError(e.status, e.message);
      }
      throw e;
    }
  }

  // --- Auth Endpoints ---

  private async handleAuthStatus(request: Request): Promise<Response> {
    let principal: Principal | null = null;
    if (this.extractToken(request) || request.headers.get('X-Siembox-Demo') === '1') {
      const p = await this.resolvePrincipal(request, true);
      if (p?.scope === 'agent') {
        return jsonError(403, 'agent keys are restricted to /mcp');
      }
      principal = p;
    }
    return jsonResponse({
      demo_enabled: this.demoEnabled,
      demo_api_key: this.demoEnabled ? DEMO_PUBLIC_API_KEY : '',
      single_org: true,
      principal,
    });
  }

  private async handleLogin(request: Request): Promise<Response> {
    const clientIp =
      request.headers.get('CF-Connecting-IP')?.trim() ||
      request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
      'unknown';
    const ipRetry = this.checkLoginRateLimit(`ip:${clientIp}`, LOGIN_IP_LIMIT);
    if (ipRetry > 0) {
      return jsonError(429, 'too many login attempts; try again later', {
        'Retry-After': String(ipRetry),
      });
    }

    const hdrTok = this.extractBearer(request);
    if (hdrTok.startsWith('sbx_agt_')) {
      const p = await this.verifyToken(hdrTok);
      if (p?.scope === 'agent') {
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'auth.login',
          'session',
          p.key_id ?? '',
          'denied',
          null,
          { reason: 'agent_key_disallowed_on_login' }
        );
        return jsonError(403, 'agent keys are restricted to /mcp');
      }
    }

    let body: { email?: string; password?: string; api_key?: string; tenant_slug?: string };
    try {
      body = await this.decodeJSON(request);
    } catch (e) {
      const status = e instanceof HttpRequestError ? e.status : 400;
      return jsonError(status, (e as Error).message);
    }

    if (body.api_key?.trim()) {
      const p = await this.verifyToken(body.api_key.trim());
      if (!p) return jsonError(401, 'invalid api key');
      if (p.scope === 'agent') {
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'auth.login',
          'session',
          p.key_id ?? '',
          'denied',
          null,
          { reason: 'agent_key_disallowed_on_login' }
        );
        return jsonError(403, 'agent keys are restricted to /mcp');
      }
      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        'auth.login',
        'session',
        p.key_id ?? '',
        'ok',
        null,
        { method: 'api_key' }
      );
      return jsonResponse({ token: body.api_key.trim(), principal: p });
    }

    const email = (body.email ?? '').trim().toLowerCase();
    const password = body.password ?? '';
    const slug = (body.tenant_slug ?? '').trim().toLowerCase() || 'default';
    if (!email || !password) {
      return jsonError(401, 'invalid credentials');
    }

    const acctRetry = this.checkLoginRateLimit(`acct:${slug}:${email}`, LOGIN_ACCOUNT_LIMIT);
    if (acctRetry > 0) {
      return jsonError(429, 'too many login attempts for account; try again later', {
        'Retry-After': String(acctRetry),
      });
    }

    const row = this.sql.exec<{
      id: string;
      tenant_id: string;
      email: string;
      password_hash: string;
      role: string;
      disabled_at: number;
      is_demo: number;
      slug: string;
    }>(
      `SELECT u.id, u.tenant_id, u.email, u.password_hash, u.role, u.disabled_at, t.is_demo, t.slug
       FROM users u
       JOIN tenants t ON t.id = u.tenant_id
       WHERE t.slug = ? AND LOWER(u.email) = LOWER(?)`,
      slug,
      email
    )[0];

    if (!row || asNum(row.disabled_at) > 0) {
      await dummyVerifyPBKDF2(password);
      return jsonError(401, 'invalid credentials');
    }
    const valid = await verifyPasswordPBKDF2(password, row.password_hash);
    if (!valid) {
      return jsonError(401, 'invalid credentials');
    }

    const now = nowNs();
    const plainSess = randomToken('sbx_ses_', 24);
    const sessHash = await sha256Hex(plainSess);
    this.sql.exec(
      `INSERT INTO sessions (token_hash, tenant_id, user_id, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      sessHash,
      row.tenant_id,
      row.id,
      now + SESSION_TTL_NS,
      now
    );
    this.sql.exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, row.id);

    const role = normalizeRole(row.role) || 'viewer';
    const isDemo = asNum(row.is_demo) === 1;
    const scope: KeyScope = isDemo
      ? 'readonly_demo'
      : role === 'owner' || role === 'admin'
        ? 'admin'
        : 'query';
    const principal: Principal = {
      tenant_id: row.tenant_id,
      scope,
      user_id: row.id,
      email: row.email,
      role,
      is_demo: isDemo,
    };

    await recordPrincipalAudit(
      this.sql,
      principal,
      request,
      'auth.login',
      'session',
      row.id,
      'ok',
      null,
      { email: row.email, role, tenant_slug: row.slug }
    );
    return jsonResponse({ token: plainSess, principal });
  }

  private async handleLogout(request: Request): Promise<Response> {
    const tok = this.extractToken(request);
    if (tok) {
      if (tok.startsWith('sbx_agt_')) {
        const p = await this.verifyToken(tok);
        if (p?.scope === 'agent') {
          return jsonError(403, 'agent keys are restricted to /mcp');
        }
      }
      if (tok.startsWith('sbx_ses_')) {
        const p = await this.verifyToken(tok);
        if (p) {
          await recordPrincipalAudit(this.sql, p, request, 'auth.logout', 'session', p.user_id ?? '', 'ok');
        }
        const h = await sha256Hex(tok);
        this.sql.exec(`DELETE FROM sessions WHERE token_hash = ?`, h);
      }
    }
    return jsonResponse({ ok: true });
  }

  // --- Ingest Endpoints ---

  private async handleIngest(request: Request, path: string): Promise<Response> {
    const tok = this.extractToken(request);
    if (!tok) return jsonError(401, 'missing Authorization Bearer token');
    const p = await this.verifyToken(tok);
    if (!p) return jsonError(401, 'unauthorized');
    if (p.scope === 'agent') return jsonError(403, 'agent keys are restricted to /mcp');
    if (!canIngest(p)) return jsonError(403, 'token scope cannot ingest');

    let bodyBytes: Uint8Array;
    try {
      bodyBytes = await readRequestBodyBytes(request, MAX_INGEST_BYTES);
    } catch (e) {
      const msg = (e as Error).message;
      const status = msg.includes('exceeds') ? 413 : 400;
      return jsonError(status, msg);
    }

    try {
      assertTenantQuota(this.sql, p.tenant_id, bodyBytes.byteLength, this.blobs);
    } catch (e) {
      if (e instanceof QuotaExceededError) {
        return jsonError(507, e.message);
      }
      throw e;
    }

    const broadcast = this.broadcastTail(p.tenant_id);
    const siemCtx = this.siemEvalCtx;

    if (path === '/api/v1/ingest/scan') {
      const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
      let payloadText = '';
      const formFields: Record<string, string> = {};
      if (ct.includes('multipart/form-data')) {
        try {
          const fakeReq = new Request(request.url, {
            method: 'POST',
            headers: { 'Content-Type': request.headers.get('Content-Type') ?? '' },
            body: bodyBytes.slice().buffer,
          });
          const fd = await fakeReq.formData();
          for (const [k, v] of fd.entries()) {
            if (typeof v !== 'string') {
              if (!payloadText) payloadText = await v.text();
            } else if (k === 'report' || k === 'file') {
              if (!payloadText) payloadText = v;
            } else {
              formFields[k.toLowerCase()] = v.trim();
            }
          }
        } catch (e) {
          return jsonError(400, `invalid multipart scan upload: ${(e as Error).message}`);
        }
      } else {
        payloadText = new TextDecoder().decode(bodyBytes);
      }

      const meta = extractScanMetadataFromRequest(request, formFields);
      try {
        const res = await ingestScanReport(this.sql, this.blobs, p.tenant_id, meta, payloadText);
        syncAutoDerivedStories(this.sql, p.tenant_id);
        invalidateFleetCache(this.sql, p.tenant_id);
        if (res.gate_failed) {
          const pDispatch = dispatchMatchingWebhooks(
            this.sql,
            this.vault,
            p.tenant_id,
            'scan_gate',
            'critical',
            {
              event: 'scan_gate',
              title: `Scan Gate Failed: ${res.run.scanner} (${res.run.repo || res.run.target || 'repo'})`,
              severity: 'critical',
              tenant: p.tenant_id,
              run: res.run,
              sent_at: new Date().toISOString(),
            },
            this.fetchImpl,
            this.allowPrivateUrls
          ).catch(() => {});
          if (this.waitUntil) this.waitUntil(pDispatch);
        }
        return jsonResponse(res, 200);
      } catch (e) {
        if (e instanceof QuotaExceededError) {
          return jsonError(507, e.message);
        }
        return jsonError(400, (e as Error).message);
      }
    }

    const text = new TextDecoder().decode(bodyBytes);

    if (path === '/api/v1/ingest/ndjson') {
      try {
        const ingested = ingestNDJSONText(this.sql, p.tenant_id, text, broadcast, siemCtx);
        syncAutoDerivedStories(this.sql, p.tenant_id);
        invalidateFleetCache(this.sql, p.tenant_id);
        return jsonResponse({ ingested });
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }

    if (path === '/api/v1/ingest/syslog') {
      const ingested = ingestSyslogText(this.sql, p.tenant_id, text, broadcast, siemCtx);
      syncAutoDerivedStories(this.sql, p.tenant_id);
      invalidateFleetCache(this.sql, p.tenant_id);
      return jsonResponse({ ingested });
    }

    // OTLP JSON ingest (/v1/logs, /v1/traces, /v1/metrics)
    const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
    if (ct.includes('application/x-protobuf')) {
      return jsonError(
        415,
        'edge worker accepts OTLP JSON (application/json); configure OTEL_EXPORTER_OTLP_PROTOCOL=http/json'
      );
    }
    let payload: Record<string, unknown>;
    try {
      const parsed: unknown = text.trim() ? JSON.parse(text) : {};
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return jsonError(400, 'invalid OTLP JSON payload: expected JSON object');
      }
      payload = parsed as Record<string, unknown>;
    } catch (e) {
      return jsonError(400, `invalid OTLP JSON payload: ${(e as Error).message}`);
    }

    if (path === '/v1/logs') {
      ingestOTLPLogsJSON(this.sql, p.tenant_id, payload, broadcast, siemCtx);
      syncAutoDerivedStories(this.sql, p.tenant_id);
      invalidateFleetCache(this.sql, p.tenant_id);
      return jsonResponse({});
    }
    if (path === '/v1/traces') {
      ingestOTLPTracesJSON(this.sql, p.tenant_id, payload, broadcast);
      syncAutoDerivedStories(this.sql, p.tenant_id);
      invalidateFleetCache(this.sql, p.tenant_id);
      return jsonResponse({});
    }
    if (path === '/v1/metrics') {
      ingestOTLPMetricsJSON(this.sql, p.tenant_id, payload, broadcast);
      return jsonResponse({});
    }

    return jsonError(404, 'endpoint not found');
  }

  // --- Authenticated API Routes ---

  private async routeAuthedAPI(
    request: Request,
    url: URL,
    path: string,
    method: string,
    p: Principal
  ): Promise<Response> {
    const q = url.searchParams;

    // WebSocket Live Tail
    if (path === '/api/v1/tail' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const origin = (request.headers.get('Origin') ?? '').trim();
      if (origin && !this.isAllowedTailOrigin(origin, url)) {
        return jsonError(403, 'origin not allowed for /api/v1/tail');
      }
      const rawSig = (q.get('signal') ?? 'logs').trim();
      let sig: string;
      try {
        sig = parseSourceType(rawSig);
      } catch {
        return jsonError(400, `invalid tail signal "${rawSig}"`);
      }
      if (sig === 'audit') {
        return jsonError(403, 'audit stream cannot be tailed over WebSocket');
      }
      if (!['logs', 'spans', 'metrics', 'signals'].includes(sig)) {
        return jsonError(400, `invalid tail signal "${rawSig}"`);
      }
      const filterRaw = q.get('filter') ?? '';
      let filterFn: (row: Record<string, unknown>) => boolean;
      try {
        filterFn = this.getCompiledFilter(filterRaw);
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }

      if ((request.headers.get('Upgrade') ?? '').toLowerCase() !== 'websocket') {
        return jsonError(426, 'WebSocket Upgrade required');
      }
      if (typeof WebSocketPair === 'undefined') {
        return jsonError(501, 'WebSocketPair unavailable in this runtime');
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      if (this.wsHost) {
        this.wsHost.acceptWebSocket(server, {
          tenantId: p.tenant_id,
          signal: sig,
          filter: filterRaw,
        });
      } else {
        server.accept();
        const sub: TailSubscriber = {
          socket: server,
          tenantId: p.tenant_id,
          signal: sig,
          filterFn,
        };
        this.tailSubs.add(sub);
        server.addEventListener('close', () => this.tailSubs.delete(sub));
        server.addEventListener('error', () => this.tailSubs.delete(sub));
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    // Read / Query Routes
    if (path === '/api/v1/auth/me' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({ principal: p });
    }

    if (path === '/api/v1/overview' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const limit = asNum(q.get('limit'), 10);
      return jsonResponse(
        getOverview(
          this.sql,
          this.blobs,
          p.tenant_id,
          limit,
          this.activeTailSubscriberCount(p.tenant_id)
        )
      );
    }

    if (path === '/api/v1/query' && method === 'POST') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      let body: { query?: string; start_ns?: number; end_ns?: number; limit?: number };
      try {
        body = await this.decodeJSON(request);
      } catch (e) {
        const status = e instanceof HttpRequestError ? e.status : 400;
        return jsonError(status, `invalid query JSON: ${(e as Error).message}`);
      }
      try {
        const ast = parseSiQL(body.query ?? '');
        if (ast.source === 'audit' && !canQueryAudit(p)) {
          return jsonError(403, 'audit queries require owner, admin, or analyst role');
        }
        const res = executeSiQL(this.sql, p.tenant_id, {
          query: body.query ?? '',
          start_ns: body.start_ns,
          end_ns: body.end_ns,
          limit: body.limit,
        });
        return jsonResponse(res);
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }

    if (path === '/api/v1/traces' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({
        traces: listTraces(this.sql, p.tenant_id, {
          service: q.get('service') ?? undefined,
          minDurationMs: asNum(q.get('min_duration_ms'), 0),
          status: q.get('status') ?? undefined,
          startNs: asNum(q.get('start_ns'), 0),
          endNs: asNum(q.get('end_ns'), 0),
          limit: asNum(q.get('limit'), 50),
        }),
      });
    }

    if (path.startsWith('/api/v1/traces/') && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const traceId = safeDecodeParam(path.slice('/api/v1/traces/'.length));
      const wf = getTraceWaterfall(this.sql, p.tenant_id, traceId);
      if (!wf) return jsonError(404, 'trace not found');
      return jsonResponse(wf);
    }

    if (path === '/api/v1/topology' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse(
        getTopology(this.sql, p.tenant_id, asNum(q.get('start_ns'), 0), asNum(q.get('end_ns'), 0))
      );
    }

    if (path === '/api/v1/metrics/names' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({ names: listMetricNames(this.sql, p.tenant_id) });
    }

    if (path === '/api/v1/metrics/series' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const name = (q.get('name') ?? '').trim();
      if (!name) return jsonError(400, 'metric name is required');
      const endNs = asNum(q.get('end_ns'), nowNs());
      const startNs = asNum(q.get('start_ns'), endNs - 3600 * 1e9);
      return jsonResponse(getMetricSeries(this.sql, p.tenant_id, name, startNs, endNs));
    }

    // --- Scans Routes ---
    if (path === '/api/v1/scans/summary' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse(getScanSummary(this.sql, p.tenant_id, q.get('branch') ?? 'default'));
    }
    if (path === '/api/v1/scans/runs' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({
        runs: listScanRuns(this.sql, p.tenant_id, {
          repo: q.get('repo') ?? undefined,
          scanner: q.get('scanner') ?? undefined,
          limit: asNum(q.get('limit'), 50),
        }),
      });
    }
    if (path === '/api/v1/scans/findings' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const filterOpts = {
        status: q.get('status') ?? undefined,
        severity: q.get('severity') ?? undefined,
        scanner: q.get('scanner') ?? undefined,
        category: q.get('category') ?? undefined,
        repo: q.get('repo') ?? undefined,
        branch: q.get('branch') ?? undefined,
        service: q.get('service') ?? undefined,
        search: q.get('search') ?? undefined,
      };
      return jsonResponse({
        findings: listScanFindings(this.sql, p.tenant_id, {
          ...filterOpts,
          offset: asNum(q.get('offset'), 0),
          limit: asNum(q.get('limit'), 200),
        }),
        total: countScanFindings(this.sql, p.tenant_id, filterOpts),
      });
    }
    if (path.startsWith('/api/v1/scans/findings/') && method === 'PATCH') {
      if (!canTriage(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
        );
      }
      const id = safeDecodeParam(path.slice('/api/v1/scans/findings/'.length));
      const body = await this.decodeJSON<{ status?: string }>(request);
      try {
        const ok = updateScanFindingStatus(this.sql, p.tenant_id, id, body.status ?? '');
        if (!ok) return jsonError(404, 'finding not found');
        invalidateFleetCache(this.sql, p.tenant_id);
        await recordPrincipalAudit(this.sql, p, request, 'finding.triage', 'scan_finding', id, 'ok', null, {
          status: body.status,
        });
        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }

    // --- Command Center / Posture Routes ---
    if (path === '/api/v1/command/sitrep' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse(
        getCommandSitrep(this.sql, p.tenant_id, q.get('range'), q.get('section'))
      );
    }
    if (path === '/api/v1/command/graph' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse(getCommandGraph(this.sql, p.tenant_id, q.get('range')));
    }
    if (path.startsWith('/api/v1/command/assets/') && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const rest = path.slice('/api/v1/command/assets/'.length);
      const slash = rest.indexOf('/');
      if (slash <= 0 || slash + 1 >= rest.length) {
        return jsonError(400, 'assetType and assetId are required');
      }
      const assetType = safeDecodeParam(rest.slice(0, slash));
      const assetId = safeDecodeParam(rest.slice(slash + 1));
      return jsonResponse(
        getCommandAssetDossier(this.sql, p.tenant_id, assetType, assetId, q.get('range'))
      );
    }
    if (path === '/api/v1/command/stories' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({
        stories: listCommandStories(this.sql, p.tenant_id, {
          status: q.get('status') ?? undefined,
          severity: q.get('severity') ?? undefined,
          service: q.get('service') ?? undefined,
          actor: q.get('actor') ?? undefined,
          limit: asNum(q.get('limit'), 100),
        }),
      });
    }
    if (path.startsWith('/api/v1/command/stories/') && path.endsWith('/promote') && method === 'POST') {
      if (!canTriage(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
        );
      }
      const id = safeDecodeParam(
        path.slice('/api/v1/command/stories/'.length, -'/promote'.length)
      );
      const body = await this.decodeJSON<{ assignee?: string }>(request);
      const promoted = promoteCommandStory(
        this.sql,
        p.tenant_id,
        id,
        body.assignee || p.email
      );
      if (!promoted) return jsonError(404, 'attack story not found');
      await recordPrincipalAudit(this.sql, p, request, 'story.promote', 'attack_story', id, 'ok', null, {
        case_id: promoted.caseRecord.id,
      });
      return jsonResponse({ case: promoted.caseRecord, story: promoted.story });
    }
    if (path.startsWith('/api/v1/command/stories/')) {
      const id = safeDecodeParam(path.slice('/api/v1/command/stories/'.length));
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        const st = getCommandStory(this.sql, p.tenant_id, id);
        if (!st) return jsonError(404, 'attack story not found');
        return jsonResponse({ story: st });
      }
      if (method === 'PATCH') {
        if (!canTriage(p)) {
          return jsonError(
            403,
            p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
          );
        }
        const body = await this.decodeJSON<{ status?: string }>(request);
        try {
          const updated = updateCommandStoryStatus(this.sql, p.tenant_id, id, body.status ?? '');
          if (!updated) return jsonError(404, 'attack story not found');
          await recordPrincipalAudit(this.sql, p, request, 'story.triage', 'attack_story', id, 'ok', null, {
            status: updated.status,
          });
          return jsonResponse({ story: updated });
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path === '/api/v1/command/baselines/trust' && method === 'POST') {
      if (!canTriage(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
        );
      }
      const body = await this.decodeJSON<{ scope_key?: string; kind?: string; value?: string }>(
        request
      );
      try {
        const baseline = trustCommandBaseline(this.sql, p.tenant_id, {
          scope_key: body.scope_key ?? '',
          kind: body.kind ?? '',
          value: body.value ?? '',
        });
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'baseline.trust',
          'tenant_baseline',
          `${baseline.scope_key}/${baseline.kind}`,
          'ok',
          null,
          baseline
        );
        return jsonResponse({ baseline });
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }
    if (path === '/api/v1/command/mappings') {
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        return jsonResponse({ mappings: listCommandMappings(this.sql, p.tenant_id) });
      }
      if (method === 'POST') {
        if (!canOperate(p)) {
          return jsonError(
            403,
            p.is_demo ? 'demo workspace is read-only' : 'operator, admin, or owner role required'
          );
        }
        const body = await this.decodeJSON<{
          match_kind?: string;
          pattern?: string;
          target_asset_type?: string;
          target_asset_id?: string;
        }>(request);
        try {
          const mapping = upsertCommandMapping(this.sql, p.tenant_id, {
            match_kind: body.match_kind ?? '',
            pattern: body.pattern ?? '',
            target_asset_type: body.target_asset_type ?? 'service',
            target_asset_id: body.target_asset_id ?? '',
          });
          await recordPrincipalAudit(this.sql, p, request, 'mapping.upsert', 'asset_mapping', mapping.id, 'ok', null, mapping);
          return jsonResponse({ mapping }, 201);
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path.startsWith('/api/v1/command/mappings/') && method === 'DELETE') {
      if (!canOperate(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'operator, admin, or owner role required'
        );
      }
      const id = safeDecodeParam(path.slice('/api/v1/command/mappings/'.length));
      const ok = deleteCommandMapping(this.sql, p.tenant_id, id);
      if (!ok) return jsonError(404, 'asset mapping not found');
      await recordPrincipalAudit(this.sql, p, request, 'mapping.delete', 'asset_mapping', id, 'ok');
      return jsonResponse({ ok: true });
    }

    // --- SIEM Routes ---
    if (path === '/api/v1/siem/signals' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({
        signals: listSignals(this.sql, p.tenant_id, {
          status: q.get('status') ?? undefined,
          severity: q.get('severity') ?? undefined,
          limit: asNum(q.get('limit'), 100),
        }),
      });
    }
    if (path.startsWith('/api/v1/siem/signals/') && method === 'PATCH') {
      if (!canTriage(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
        );
      }
      const id = safeDecodeParam(path.slice('/api/v1/siem/signals/'.length));
      const body = await this.decodeJSON<{ status?: string }>(request);
      try {
        const ok = updateSignalStatus(this.sql, p.tenant_id, id, body.status ?? '');
        if (!ok) return jsonError(404, 'signal not found');
        invalidateFleetCache(this.sql, p.tenant_id);
        await recordPrincipalAudit(this.sql, p, request, 'signal.triage', 'signal', id, 'ok', null, {
          status: body.status,
        });
        return jsonResponse({ ok: true });
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }
    if (path === '/api/v1/siem/mitre' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse(getMITREMatrix(this.sql, p.tenant_id));
    }
    if (path === '/api/v1/siem/entities' && method === 'GET') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      return jsonResponse({ entities: listEntities(this.sql, p.tenant_id, asNum(q.get('limit'), 50)) });
    }
    if (path === '/api/v1/siem/rules') {
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        return jsonResponse({ rules: listSiemRules(this.sql, p.tenant_id) });
      }
      if (method === 'POST') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const body = await this.decodeJSON<{ yaml_body?: string; enabled?: boolean }>(request);
        try {
          const rule = saveSiemRule(this.sql, p.tenant_id, body.yaml_body ?? '', body.enabled ?? true);
          await recordPrincipalAudit(this.sql, p, request, 'rule.save', 'siem_rule', rule.id, 'ok', null, {
            title: rule.title,
            enabled: rule.enabled,
          });
          return jsonResponse({ rule });
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path === '/api/v1/siem/replay' && method === 'POST') {
      if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
      const body = await this.decodeJSON<{ yaml_body?: string; logs?: LogRecord[] }>(request);
      return jsonResponse(replaySiemRule(body.yaml_body ?? '', body.logs ?? []));
    }
    if (path === '/api/v1/siem/cases') {
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        return jsonResponse({ cases: listCases(this.sql, p.tenant_id) });
      }
      if (method === 'POST') {
        if (!canTriage(p)) {
          return jsonError(
            403,
            p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
          );
        }
        const body = await this.decodeJSON<{
          title?: string;
          description?: string;
          severity?: string;
          assignee?: string;
          signal_ids?: string[];
          trace_ids?: string[];
          ioc_tags?: string[];
        }>(request);
        try {
          const rec = createCase(this.sql, p.tenant_id, {
            title: body.title ?? '',
            description: body.description,
            severity: body.severity,
            assignee: body.assignee,
            signal_ids: body.signal_ids,
            trace_ids: body.trace_ids,
            ioc_tags: body.ioc_tags,
          });
          await recordPrincipalAudit(this.sql, p, request, 'case.create', 'case', rec.id, 'ok', null, {
            title: rec.title,
            severity: rec.severity,
          });
          return jsonResponse({ case: rec }, 201);
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path.startsWith('/api/v1/siem/cases/') && path.endsWith('/comments') && method === 'POST') {
      if (!canTriage(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
        );
      }
      const id = safeDecodeParam(path.slice('/api/v1/siem/cases/'.length, -'/comments'.length));
      const body = await this.decodeJSON<{ author?: string; body?: string }>(request);
      try {
        const cmt = addCaseComment(
          this.sql,
          p.tenant_id,
          id,
          body.author || p.email || p.scope,
          body.body ?? ''
        );
        if (!cmt) return jsonError(404, 'case not found');
        return jsonResponse({ comment: cmt }, 201);
      } catch (e) {
        return jsonError(400, (e as Error).message);
      }
    }
    if (path.startsWith('/api/v1/siem/cases/')) {
      const id = safeDecodeParam(path.slice('/api/v1/siem/cases/'.length));
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        const detail = getCaseDetail(this.sql, p.tenant_id, id);
        if (!detail) return jsonError(404, 'case not found');
        return jsonResponse(detail);
      }
      if (method === 'PATCH') {
        if (!canTriage(p)) {
          return jsonError(
            403,
            p.is_demo ? 'demo workspace is read-only' : 'analyst, admin, or owner role required'
          );
        }
        const body = await this.decodeJSON<{ status?: string }>(request);
        try {
          const ok = updateCaseStatus(this.sql, p.tenant_id, id, body.status ?? '');
          if (!ok) return jsonError(404, 'case not found');
          await recordPrincipalAudit(this.sql, p, request, 'case.update', 'case', id, 'ok', null, {
            status: body.status,
          });
          return jsonResponse({ ok: true });
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }

    // --- Native Integrations Hub ---
    if (path === '/api/v1/integrations') {
      if (method === 'GET') {
        if (!canOperate(p) && !p.is_demo) {
          return jsonError(403, 'operator, admin, or owner role required');
        }
        const list = await listIntegrations(this.sql, this.vault, p.tenant_id, false);
        return jsonResponse({ integrations: list.map(sanitizeIntegrationForAPI) });
      }
      if (method === 'POST') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const body = await this.decodeJSON<{
          provider?: string;
          name?: string;
          config?: Record<string, unknown>;
          secrets?: Record<string, string>;
          selected?: SelectedResource[];
        }>(request);
        const prov = (body.provider ?? '').trim().toLowerCase();
        if (!validIntegrationProvider(prov)) {
          return jsonError(400, 'invalid provider (expected github, gitlab, aws, or cloudflare)');
        }
        try {
          validateIntegrationConfig(body.config, this.allowPrivateUrls);
          const cleanSecrets: Record<string, string> = {};
          if (body.secrets && typeof body.secrets === 'object') {
            for (const [k, v] of Object.entries(body.secrets)) {
              if (typeof v === 'string' && v.trim().length > 0) {
                cleanSecrets[k] = v.trim();
              }
            }
          }
          const hasNonEmptySecret = Object.keys(cleanSecrets).length > 0;
          const created = await saveIntegration(this.sql, this.vault, {
            id: '',
            tenant_id: p.tenant_id,
            provider: prov,
            name: body.name ?? `${prov}-integration`,
            config: body.config ?? {},
            secrets: hasNonEmptySecret ? cleanSecrets : undefined,
            has_secret: hasNonEmptySecret,
            status: hasNonEmptySecret ? 'connected' : 'pending',
            discovered: [],
            selected: body.selected ?? [],
            created_at: 0,
            updated_at: 0,
          });
          const { syncedMappings } = await applyIntegrationSelections(
            this.sql,
            this.vault,
            created,
            this.allowPrivateUrls
          );
          const sanitized = sanitizeIntegrationForAPI(created);
          await recordPrincipalAudit(
            this.sql,
            p,
            request,
            'integration.create',
            'integration',
            created.id,
            'ok',
            null,
            {
              provider: sanitized.provider,
              name: sanitized.name,
              has_secret: sanitized.has_secret,
              synced_mappings: syncedMappings,
            }
          );
          return jsonResponse(
            { integration: sanitized, synced_mappings: syncedMappings },
            201
          );
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path.startsWith('/api/v1/integrations/') && path.endsWith('/discover') && method === 'POST') {
      if (!canOperate(p) && !p.is_demo) {
        return jsonError(403, 'operator, admin, or owner role required');
      }
      const id = safeDecodeParam(
        path.slice('/api/v1/integrations/'.length, -'/discover'.length)
      );
      let integ;
      try {
        integ = await getIntegration(this.sql, this.vault, p.tenant_id, id);
      } catch (e) {
        return jsonError(500, (e as Error).message);
      }
      if (!integ) return jsonError(404, 'integration not found');
      if (p.is_demo) {
        return jsonResponse({
          integration: sanitizeIntegrationForAPI(integ),
          discovery: syntheticDemoDiscovery(integ.provider, integ),
        });
      }
      try {
        const discovery = await discoverIntegrationResources(integ, {
          fetchImpl: this.fetchImpl,
          allowPrivate: this.allowPrivateUrls,
        });
        const updated = await saveIntegration(this.sql, this.vault, {
          ...integ,
          status: 'connected',
          last_error: '',
          last_sync_ts: discovery.synced_at,
          discovered: discovery.resources,
        });
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'integration.discover',
          'integration',
          integ.id,
          'ok',
          null,
          { provider: integ.provider, discovered_count: discovery.resources.length }
        );
        return jsonResponse({
          integration: sanitizeIntegrationForAPI(updated),
          discovery,
        });
      } catch (e) {
        const msg = (e as Error).message;
        await saveIntegration(this.sql, this.vault, {
          ...integ,
          status: 'error',
          last_error: msg,
          last_sync_ts: nowNs(),
        });
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'integration.discover',
          'integration',
          integ.id,
          'error',
          null,
          { provider: integ.provider, error: msg }
        );
        const status = e instanceof BlockedURLError ? 400 : 502;
        return jsonError(status, msg);
      }
    }
    if (path.startsWith('/api/v1/integrations/')) {
      const id = safeDecodeParam(path.slice('/api/v1/integrations/'.length));
      if (method === 'PATCH') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        let existing;
        try {
          existing = await getIntegration(this.sql, this.vault, p.tenant_id, id);
        } catch (e) {
          return jsonError(500, (e as Error).message);
        }
        if (!existing) return jsonError(404, 'integration not found');
        const body = await this.decodeJSON<{
          name?: string;
          config?: Record<string, unknown>;
          secrets?: Record<string, string>;
          selected?: SelectedResource[];
        }>(request);
        try {
          if (body.config) validateIntegrationConfig(body.config, this.allowPrivateUrls);
          const mergedSecrets: Record<string, string> = { ...(existing.secrets ?? {}) };
          let addedSecret = false;
          if (body.secrets && typeof body.secrets === 'object') {
            for (const [k, v] of Object.entries(body.secrets)) {
              if (typeof v === 'string' && v.trim().length > 0) {
                mergedSecrets[k] = v.trim();
                addedSecret = true;
              }
            }
          }
          const nextStatus =
            addedSecret && existing.status === 'pending' ? 'connected' : existing.status;
          const updated = await saveIntegration(this.sql, this.vault, {
            ...existing,
            name: body.name?.trim() || existing.name,
            config: body.config ? { ...existing.config, ...body.config } : existing.config,
            secrets: Object.keys(mergedSecrets).length > 0 ? mergedSecrets : existing.secrets,
            status: nextStatus,
            selected: body.selected ?? existing.selected,
          });
          const { syncedMappings } = await applyIntegrationSelections(
            this.sql,
            this.vault,
            updated,
            this.allowPrivateUrls
          );
          if (syncedMappings > 0) invalidateFleetCache(this.sql, p.tenant_id);
          const sanitized = sanitizeIntegrationForAPI(updated);
          await recordPrincipalAudit(
            this.sql,
            p,
            request,
            'integration.update',
            'integration',
            updated.id,
            'ok',
            { selected: existing.selected.length },
            { selected: sanitized.selected.length, synced_mappings: syncedMappings }
          );
          return jsonResponse({
            integration: sanitized,
            synced_mappings: syncedMappings,
          });
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
      if (method === 'DELETE') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const ex = this.sql.exec(
          `SELECT id FROM integrations WHERE tenant_id = ? AND id = ?`,
          p.tenant_id,
          id
        );
        if (ex.length === 0) return jsonError(404, 'integration not found');
        this.sql.exec(`DELETE FROM integrations WHERE tenant_id = ? AND id = ?`, p.tenant_id, id);
        await recordPrincipalAudit(this.sql, p, request, 'integration.delete', 'integration', id, 'ok');
        return jsonResponse({ ok: true });
      }
    }

    // --- Settings & Cleanup ---
    if (path === '/api/v1/settings') {
      if (method === 'GET') {
        if (!canQuery(p)) return jsonError(403, 'token scope cannot query');
        return jsonResponse(getSettingsResponse(this.sql, this.blobs, p));
      }
      if (method === 'PATCH') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const body = await this.decodeJSON<Record<string, unknown>>(request);
        const res = await patchSettings(
          this.sql,
          this.blobs,
          this.vault,
          p,
          body,
          this.allowPrivateUrls
        );
        if (res.error) {
          if (res.status === 403) {
            await recordPrincipalAudit(
              this.sql,
              p,
              request,
              'settings.storage_switch',
              'instance_settings',
              '1',
              'denied'
            );
          }
          return jsonError(res.status, res.error);
        }
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'settings.update',
          'tenant_settings',
          p.tenant_id,
          'ok',
          null,
          body
        );
        return jsonResponse(res.response);
      }
    }
    if (path === '/api/v1/settings/cleanup' && method === 'POST') {
      if (!canOperate(p)) {
        return jsonError(
          403,
          p.is_demo ? 'demo workspace is read-only' : 'operator, admin, or owner role required'
        );
      }
      const body = await this.decodeJSON<{ dry_run?: boolean; confirm_token?: string }>(request);
      const dryRun = body.dry_run !== undefined ? body.dry_run : true;
      const actorId = p.user_id
        ? `user:${p.user_id}`
        : p.key_id
          ? `key:${p.key_id}`
          : `scope:${p.scope}`;
      try {
        const res = await runTenantCleanup(
          this.sql,
          this.blobs,
          p.tenant_id,
          actorId,
          dryRun,
          body.confirm_token
        );
        if (!dryRun) invalidateFleetCache(this.sql, p.tenant_id);
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          dryRun ? 'cleanup.dry_run' : 'cleanup.execute',
          'storage',
          p.tenant_id,
          'ok',
          null,
          { deleted_segments: res.deleted_segments, freed_bytes: res.freed_bytes }
        );
        return jsonResponse(res);
      } catch (e) {
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'cleanup.execute',
          'storage',
          p.tenant_id,
          'denied',
          null,
          { reason: (e as Error).message }
        );
        return jsonError(400, (e as Error).message);
      }
    }

    // --- Admin: Users ---
    if (path === '/api/v1/admin/users') {
      if (method === 'GET') {
        if (!canAdmin(p) && !p.is_demo) return jsonError(403, 'admin scope required');
        return jsonResponse({ users: listUsers(this.sql, p.tenant_id) });
      }
      if (method === 'POST') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const body = await this.decodeJSON<{ email?: string; password?: string; role?: string }>(
          request
        );
        const res = await createUserAccount(this.sql, p, {
          email: body.email ?? '',
          password: body.password ?? '',
          role: body.role,
        });
        if (res.error) {
          if (res.status === 403) {
            await recordPrincipalAudit(
              this.sql,
              p,
              request,
              'user.create',
              'user',
              body.email ?? '',
              'denied',
              null,
              { requested_role: body.role }
            );
          }
          return jsonError(res.status, res.error);
        }
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'user.create',
          'user',
          res.user!.id,
          'ok',
          null,
          { email: res.user!.email, role: res.user!.role }
        );
        return jsonResponse({ user: res.user }, 201);
      }
    }
    if (path.startsWith('/api/v1/admin/users/')) {
      const id = safeDecodeParam(path.slice('/api/v1/admin/users/'.length));
      if (method === 'PATCH') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const body = await this.decodeJSON<{
          role?: string;
          disabled?: boolean;
          password?: string;
        }>(request);
        const res = await updateUserAccount(this.sql, p, id, body);
        if (res.error) {
          if (res.status === 403) {
            await recordPrincipalAudit(this.sql, p, request, 'user.update', 'user', id, 'denied');
          }
          return jsonError(res.status, res.error);
        }
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'user.update',
          'user',
          id,
          'ok',
          res.before,
          { role: res.user!.role, disabled_at: res.user!.disabled_at ?? 0 }
        );
        return jsonResponse({ user: res.user });
      }
      if (method === 'DELETE') {
        if (!canAdmin(p)) {
          return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
        }
        const res = deleteUserAccount(this.sql, p, id);
        if (res.error) {
          if (res.status === 403) {
            await recordPrincipalAudit(this.sql, p, request, 'user.delete', 'user', id, 'denied');
          }
          return jsonError(res.status, res.error);
        }
        await recordPrincipalAudit(this.sql, p, request, 'user.delete', 'user', id, 'ok', {
          email: res.target?.email,
          role: res.target?.role,
        });
        return jsonResponse({ ok: true });
      }
    }

    // --- Admin: Keys ---
    if (path === '/api/v1/admin/keys') {
      if (!canAdmin(p)) {
        return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
      }
      if (method === 'GET') {
        return jsonResponse({ keys: listAPIKeys(this.sql, p.tenant_id) });
      }
      if (method === 'POST') {
        const body = await this.decodeJSON<{
          name?: string;
          scope?: string;
          agent_name?: string;
          agent_permissions?: string;
          expires_at?: number;
          expires_in_days?: number;
          rate_limit_rpm?: number;
        }>(request);
        const res = await createAPIKey(this.sql, p, {
          name: body.name ?? '',
          scope: body.scope ?? '',
          agent_name: body.agent_name,
          agent_permissions: body.agent_permissions,
          expires_at: body.expires_at,
          expires_in_days: body.expires_in_days,
          rate_limit_rpm: body.rate_limit_rpm,
        });
        if (res.error) {
          if (res.status === 403) {
            await recordPrincipalAudit(
              this.sql,
              p,
              request,
              'api_key.create',
              'api_key',
              body.name ?? '',
              'denied',
              null,
              { scope: body.scope }
            );
          }
          return jsonError(res.status, res.error);
        }
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'api_key.create',
          'api_key',
          res.record!.id,
          'ok',
          null,
          {
            name: res.record!.name,
            scope: res.record!.scope,
            prefix: res.record!.prefix,
            agent_permissions: res.record!.agent_permissions,
          }
        );
        return jsonResponse({ plain_key: res.plain_key, record: res.record }, 201);
      }
    }
    if (path.startsWith('/api/v1/admin/keys/') && method === 'DELETE') {
      if (!canAdmin(p)) {
        return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
      }
      const id = safeDecodeParam(path.slice('/api/v1/admin/keys/'.length));
      const res = revokeAPIKey(this.sql, p, id);
      if (res.error) {
        if (res.status === 403) {
          await recordPrincipalAudit(this.sql, p, request, 'api_key.revoke', 'api_key', id, 'denied');
        }
        return jsonError(res.status, res.error);
      }
      await recordPrincipalAudit(this.sql, p, request, 'api_key.revoke', 'api_key', id, 'ok', {
        scope: res.target?.scope,
        name: res.target?.name,
      });
      return jsonResponse({ ok: true });
    }

    // --- Admin: Audit Log & Verify ---
    if (path === '/api/v1/admin/audit' && method === 'GET') {
      if (!canQueryAudit(p)) {
        return jsonError(403, 'audit access requires owner, admin, or analyst role');
      }
      return jsonResponse({
        entries: listAuditLogs(this.sql, p.tenant_id, {
          actor_type: q.get('actor_type') ?? undefined,
          actor_id: q.get('actor_id') ?? undefined,
          action: q.get('action') ?? undefined,
          resource_type: q.get('resource_type') ?? undefined,
          status: q.get('status') ?? undefined,
          limit: asNum(q.get('limit'), 100),
        }),
      });
    }
    if (path === '/api/v1/admin/audit/verify' && method === 'GET') {
      if (!canQueryAudit(p)) {
        return jsonError(403, 'audit access requires owner, admin, or analyst role');
      }
      return jsonResponse(await verifyAuditChain(this.sql, p.tenant_id));
    }

    // --- Admin: Webhooks ---
    if (path === '/api/v1/admin/webhooks') {
      if (!canAdmin(p)) {
        return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
      }
      if (method === 'GET') {
        return jsonResponse({ webhooks: await listWebhooks(this.sql, this.vault, p.tenant_id) });
      }
      if (method === 'POST') {
        const body = await this.decodeJSON<{
          name?: string;
          provider?: string;
          url?: string;
          secret?: string;
          min_severity?: string;
          events?: string[];
          enabled?: boolean;
        }>(request);
        try {
          const webhook = await createWebhook(
            this.sql,
            this.vault,
            p.tenant_id,
            {
              name: body.name ?? '',
              provider: body.provider,
              url: body.url ?? '',
              secret: body.secret,
              min_severity: body.min_severity,
              events: body.events,
              enabled: body.enabled,
            },
            this.allowPrivateUrls
          );
          await recordPrincipalAudit(
            this.sql,
            p,
            request,
            'webhook.create',
            'alert_webhook',
            webhook.id,
            'ok',
            null,
            { name: webhook.name, provider: webhook.provider, url: webhook.url }
          );
          return jsonResponse({ webhook }, 201);
        } catch (e) {
          return jsonError(400, (e as Error).message);
        }
      }
    }
    if (path.startsWith('/api/v1/admin/webhooks/') && path.endsWith('/test') && method === 'POST') {
      if (!canAdmin(p)) {
        return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
      }
      const id = safeDecodeParam(
        path.slice('/api/v1/admin/webhooks/'.length, -'/test'.length)
      );
      const res = await testWebhook(
        this.sql,
        this.vault,
        p.tenant_id,
        id,
        this.fetchImpl,
        this.allowPrivateUrls
      );
      if (!res.found) return jsonError(404, 'webhook not found');
      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        'webhook.test',
        'alert_webhook',
        id,
        res.ok ? 'ok' : 'error',
        null,
        { status_code: res.status_code, error: res.error }
      );
      return jsonResponse(
        { ok: res.ok, status_code: res.status_code, error: res.error },
        res.ok ? 200 : 502
      );
    }
    if (path.startsWith('/api/v1/admin/webhooks/') && method === 'DELETE') {
      if (!canAdmin(p)) {
        return jsonError(403, p.is_demo ? 'demo workspace is read-only' : 'admin scope required');
      }
      const id = safeDecodeParam(path.slice('/api/v1/admin/webhooks/'.length));
      const ok = deleteWebhook(this.sql, p.tenant_id, id);
      if (!ok) return jsonError(404, 'webhook not found');
      await recordPrincipalAudit(this.sql, p, request, 'webhook.delete', 'alert_webhook', id, 'ok');
      return jsonResponse({ ok: true });
    }

    return jsonError(404, 'endpoint not found');
  }
}

export { asStr };
