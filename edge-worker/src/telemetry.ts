import {
  computeAuditHash,
  computeWebhookSignature,
  GENESIS_AUDIT_HASH,
  hashPasswordPBKDF2,
  randomId,
  randomToken,
  scrubAuditJSON,
  scrubAuditString,
  sha256Hex,
  verifyAuditEntries,
  type SecretVault,
} from './crypto';
import { validateBaseURL } from './integrations';
import { isReDoSProne } from './siql';
import type { BlobStorage } from './storage';
import {
  asNum,
  asStr,
  canManageOwners,
  firstNonEmpty,
  isPrivilegedRole,
  normalizeAgentPermissions,
  normalizeRole,
  nowNs,
  PLATFORM_QUOTA_BYTES,
  safeJsonParse,
  validRole,
  type AlertWebhook,
  type APIKeyRecord,
  type AuditLogEntry,
  type AuditVerifyResult,
  type CaseComment,
  type CaseRecord,
  type CleanupPlan,
  type CleanupResult,
  type EntityRisk,
  type InstanceSettings,
  type KeyScope,
  type LogRecord,
  type MetricPoint,
  type Principal,
  type SecuritySignal,
  type SettingsResponse,
  type SiemRule,
  type SpanRecord,
  type SqlAdapter,
  type TenantSettings,
  type UserRecord,
} from './types';

// --- Built-in SIEM Detection Rules ---

export const BUILTIN_SIEM_RULES: SiemRule[] = [
  {
    id: 'sbx-waf-sqli-probe',
    title: 'Edge WAF SQLi / Injection Block',
    level: 'high',
    enabled: true,
    builtin: true,
    type: 'stateless',
    mitre_tactics: ['Initial Access'],
    mitre_techniques: ['T1190'],
    yaml_body: `id: sbx-waf-sqli-probe\ntitle: Edge WAF SQLi / Injection Block\nlevel: high\ndetection:\n  waf_action: block\n`,
  },
  {
    id: 'sbx-auth-bruteforce',
    title: 'Repeated Authentication Failure Burst',
    level: 'high',
    enabled: true,
    builtin: true,
    type: 'threshold',
    mitre_tactics: ['Credential Access'],
    mitre_techniques: ['T1110'],
    yaml_body: `id: sbx-auth-bruteforce\ntitle: Repeated Authentication Failure Burst\nlevel: high\ndetection:\n  body_contains: [unauthorized, invalid credentials, authentication failed]\n`,
  },
  {
    id: 'sbx-secret-exposure',
    title: 'Credential or Secret Pattern in Telemetry',
    level: 'critical',
    enabled: true,
    builtin: true,
    type: 'stateless',
    mitre_tactics: ['Credential Access'],
    mitre_techniques: ['T1552'],
    yaml_body: `id: sbx-secret-exposure\ntitle: Credential or Secret Pattern in Telemetry\nlevel: critical\ndetection:\n  secret_pattern: true\n`,
  },
  {
    id: 'sbx-runtime-critical-error',
    title: 'Critical Service Fault / Crash Telemetry',
    level: 'medium',
    enabled: true,
    builtin: true,
    type: 'stateless',
    mitre_tactics: ['Impact'],
    mitre_techniques: ['T1499'],
    yaml_body: `id: sbx-runtime-critical-error\ntitle: Critical Service Fault / Crash Telemetry\nlevel: medium\ndetection:\n  severity: [FATAL, CRITICAL]\n`,
  },
  {
    id: 'sbx-anomalous-egress',
    title: 'Anomalous Outbound Egress Destination',
    level: 'high',
    enabled: true,
    builtin: true,
    type: 'anomaly',
    mitre_tactics: ['Exfiltration', 'Command and Control'],
    mitre_techniques: ['T1041', 'T1071'],
    yaml_body: `id: sbx-anomalous-egress\ntitle: Anomalous Outbound Egress Destination\nlevel: high\ndetection:\n  behavioral_anomaly: egress_dest\n`,
  },
];

// --- Forever-Immutable SHA-256 Hash-Chained Audit Log ---

const auditMutexBySql = new WeakMap<SqlAdapter, Map<string, Promise<unknown>>>();

function withTenantAuditMutex<T>(
  sql: SqlAdapter,
  tenantId: string,
  fn: () => Promise<T>
): Promise<T> {
  let byTenant = auditMutexBySql.get(sql);
  if (!byTenant) {
    byTenant = new Map();
    auditMutexBySql.set(sql, byTenant);
  }
  const prev = byTenant.get(tenantId) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  const tail = next.then(
    () => {
      if (byTenant!.get(tenantId) === tail) byTenant!.delete(tenantId);
    },
    () => {
      if (byTenant!.get(tenantId) === tail) byTenant!.delete(tenantId);
    }
  );
  byTenant.set(tenantId, tail);
  return next;
}

export async function appendAuditLog(
  sql: SqlAdapter,
  input: {
    tenant_id: string;
    actor_type: string;
    actor_id: string;
    actor_name: string;
    role: string;
    action: string;
    resource_type: string;
    resource_id: string;
    status?: string;
    ip?: string;
    before?: unknown;
    after?: unknown;
  }
): Promise<AuditLogEntry> {
  const tenantId = input.tenant_id.trim();
  return withTenantAuditMutex(sql, tenantId, async () => {
    const timestamp = nowNs();
    const id = randomId();
    const actorType = (input.actor_type || 'system').trim().toLowerCase();
    const actorId = scrubAuditString(input.actor_id || '');
    const actorName = scrubAuditString(input.actor_name || '');
    const role = input.role || '';
    const action = input.action.trim();
    const resourceType = input.resource_type || '';
    const resourceId = scrubAuditString(input.resource_id || '');
    const status = (input.status || 'ok').trim().toLowerCase();
    const ip = input.ip || '';
    const beforeStr =
      input.before === undefined || input.before === null
        ? ''
        : scrubAuditJSON(typeof input.before === 'string' ? input.before : JSON.stringify(input.before));
    const afterStr =
      input.after === undefined || input.after === null
        ? ''
        : scrubAuditJSON(typeof input.after === 'string' ? input.after : JSON.stringify(input.after));

    const last = sql.exec<{ seq: number; entry_hash: string }>(
      `SELECT seq, entry_hash FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1`,
      tenantId
    )[0];

    const seq = last ? asNum(last.seq) + 1 : 1;
    const prevHash = last ? asStr(last.entry_hash) : GENESIS_AUDIT_HASH;
    const entryHash = await computeAuditHash({
      prev_hash: prevHash,
      seq,
      timestamp,
      actor_type: actorType,
      actor_id: actorId,
      action,
      resource_type: resourceType,
      resource_id: resourceId,
      status,
      before_json: beforeStr,
      after_json: afterStr,
    });

    sql.exec(
      `INSERT INTO audit_logs (
        id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
        action, resource_type, resource_id, status, ip, before_json, after_json,
        prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      tenantId,
      seq,
      timestamp,
      actorType,
      actorId,
      actorName,
      role,
      action,
      resourceType,
      resourceId,
      status,
      ip,
      beforeStr,
      afterStr,
      prevHash,
      entryHash
    );

    return {
      id,
      tenant_id: tenantId,
      seq,
      timestamp,
      actor_type: actorType,
      actor_id: actorId,
      actor_name: actorName,
      role,
      action,
      resource_type: resourceType,
      resource_id: resourceId,
      status,
      ip: ip || undefined,
      before_json: beforeStr || undefined,
      after_json: afterStr || undefined,
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  });
}

export async function recordPrincipalAudit(
  sql: SqlAdapter,
  p: Principal | null,
  request: Request | null,
  action: string,
  resourceType: string,
  resourceId: string,
  status = 'ok',
  before?: unknown,
  after?: unknown
): Promise<void> {
  if (!p || !p.tenant_id || p.is_demo) return;
  let actorType = 'system';
  let actorId = '';
  let actorName = '';
  let role = p.role || '';

  if (p.user_id) {
    actorType = 'user';
    actorId = p.user_id;
    actorName = p.email || p.user_id;
    role = p.role || p.scope;
  } else if (p.scope === 'agent') {
    actorType = 'agent';
    actorId = p.key_id || '';
    actorName = firstNonEmpty(p.agent_name, p.key_id);
    role = normalizeAgentPermissions(p.agent_permissions);
  } else if (p.key_id) {
    actorType = 'api_key';
    actorId = p.key_id;
    actorName = p.key_id;
    role = p.scope;
  }

  const ip =
    request?.headers.get('CF-Connecting-IP') ??
    request?.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ??
    '';

  await appendAuditLog(sql, {
    tenant_id: p.tenant_id,
    actor_type: actorType,
    actor_id: actorId,
    actor_name: actorName,
    role,
    action,
    resource_type: resourceType,
    resource_id: resourceId,
    status,
    ip,
    before,
    after,
  });
}

function rowToAuditLog(r: Record<string, unknown>): AuditLogEntry {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    seq: asNum(r.seq),
    timestamp: asNum(r.timestamp),
    actor_type: asStr(r.actor_type),
    actor_id: asStr(r.actor_id),
    actor_name: asStr(r.actor_name),
    role: asStr(r.role),
    action: asStr(r.action),
    resource_type: asStr(r.resource_type),
    resource_id: asStr(r.resource_id),
    status: asStr(r.status),
    ip: asStr(r.ip) || undefined,
    before_json: asStr(r.before_json) || undefined,
    after_json: asStr(r.after_json) || undefined,
    prev_hash: asStr(r.prev_hash),
    entry_hash: asStr(r.entry_hash),
  };
}

export function listAuditLogs(
  sql: SqlAdapter,
  tenantId: string,
  filter: {
    actor_type?: string;
    actor_id?: string;
    action?: string;
    resource_type?: string;
    status?: string;
    limit?: number;
  }
): AuditLogEntry[] {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (filter.actor_type && filter.actor_type !== 'all') {
    clauses.push('actor_type = ?');
    params.push(filter.actor_type.toLowerCase());
  }
  if (filter.actor_id) {
    clauses.push('actor_id = ?');
    params.push(filter.actor_id);
  }
  if (filter.action) {
    clauses.push('action = ?');
    params.push(filter.action);
  }
  if (filter.resource_type) {
    clauses.push('resource_type = ?');
    params.push(filter.resource_type);
  }
  if (filter.status) {
    clauses.push('status = ?');
    params.push(filter.status.toLowerCase());
  }
  const limit = Math.min(Math.max(filter.limit ?? 100, 1), 10_000);
  params.push(limit);

  return sql
    .exec(
      `SELECT * FROM audit_logs WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT ?`,
      ...params
    )
    .map(rowToAuditLog);
}

export async function verifyAuditChain(
  sql: SqlAdapter,
  tenantId: string
): Promise<AuditVerifyResult> {
  const rows = sql
    .exec(`SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY seq ASC`, tenantId)
    .map(rowToAuditLog);
  return verifyAuditEntries(rows);
}

// --- Telemetry Ingest: NDJSON, Syslog, OTLP JSON ---

function normalizeLogSeverity(raw?: string): { severity: string; severity_num: number } {
  switch ((raw ?? '').trim().toUpperCase()) {
    case 'TRACE':
      return { severity: 'TRACE', severity_num: 1 };
    case 'DEBUG':
      return { severity: 'DEBUG', severity_num: 5 };
    case 'WARN':
    case 'WARNING':
      return { severity: 'WARN', severity_num: 13 };
    case 'ERROR':
    case 'ERR':
      return { severity: 'ERROR', severity_num: 17 };
    case 'FATAL':
    case 'CRITICAL':
    case 'CRIT':
      return { severity: 'FATAL', severity_num: 21 };
    default:
      return { severity: 'INFO', severity_num: 9 };
  }
}

function parseTimestampNs(raw: unknown, fallbackNs: number): number {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    if (raw >= 1e18) return Math.trunc(raw);
    if (raw >= 1e15) return Math.trunc(raw) * 1000;
    if (raw >= 1e12) return Math.trunc(raw) * 1_000_000;
    return Math.trunc(raw) * 1_000_000_000;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const s = raw.trim();
    if (/^\d+$/.test(s)) return parseTimestampNs(Number(s), fallbackNs);
    const ms = Date.parse(s);
    if (Number.isFinite(ms) && ms > 0) return Math.trunc(ms) * 1_000_000;
  }
  return fallbackNs;
}

function flattenObj(
  prefix: string,
  obj: Record<string, unknown>,
  dst: Record<string, string>
): void {
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || v === undefined) continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      dst[key] = String(v);
    } else if (typeof v === 'object' && !Array.isArray(v)) {
      flattenObj(key, v as Record<string, unknown>, dst);
    } else {
      dst[key] = JSON.stringify(v);
    }
  }
}

export type TailBroadcastFn = (signal: string, record: Record<string, unknown>) => void;

export interface SiemEvalContext {
  vault?: SecretVault;
  fetchImpl?: typeof fetch;
  allowPrivate?: boolean;
  scheduleBackground?: (p: Promise<unknown>) => void;
}

const SIGNAL_DEDUP_WINDOW_NS = 15 * 60 * 1e9;

function siemSeverityRank(sev: string): number {
  switch (sev.trim().toLowerCase()) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    default:
      return 1;
  }
}

export class QuotaExceededError extends Error {
  constructor(used: number, quota: number) {
    super(`tenant storage quota exceeded (${used} / ${quota} bytes)`);
    this.name = 'QuotaExceededError';
  }
}

export function computeTenantStorageUsage(
  sql: SqlAdapter,
  tenantId: string,
  blobs?: BlobStorage
): {
  storageBytes: number;
  rawBytes: number;
  tenantTableBytes: number;
  telemetryHotBytes: number;
  blobByKind: ReturnType<BlobStorage['statsByKind']>;
  logCount: number;
  spanCount: number;
  metricCount: number;
  logsRawBytes: number;
  spansRawBytes: number;
  metricsRawBytes: number;
} {
  const blobByKind = blobs
    ? blobs.statsByKind(tenantId)
    : (() => {
        const rows = sql.exec<{ kind: string; cnt: number; raw_sum: number; stored_sum: number }>(
          `SELECT kind, COUNT(*) AS cnt, COALESCE(SUM(raw_bytes), 0) AS raw_sum, COALESCE(SUM(stored_bytes), 0) AS stored_sum
           FROM blob_store WHERE tenant_id = ? GROUP BY kind`,
          tenantId
        );
        const mk = () => ({
          backend: 'local' as const,
          r2_bound: false,
          blob_count: 0,
          raw_bytes: 0,
          stored_bytes: 0,
        });
        const all = mk();
        const telemetry = mk();
        const scans = mk();
        for (const r of rows) {
          const cnt = asNum(r.cnt);
          const raw = asNum(r.raw_sum);
          const stored = asNum(r.stored_sum);
          all.blob_count += cnt;
          all.raw_bytes += raw;
          all.stored_bytes += stored;
          const dst = asStr(r.kind).toLowerCase() === 'scans' ? scans : telemetry;
          dst.blob_count += cnt;
          dst.raw_bytes += raw;
          dst.stored_bytes += stored;
        }
        return { all, telemetry, scans };
      })();

  const logAgg = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(body) + LENGTH(attrs) + LENGTH(service) + LENGTH(host) + 48), 0) AS raw_b
     FROM logs WHERE tenant_id = ?`,
    tenantId
  )[0];
  const spanAgg = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(operation) + LENGTH(status_msg) + LENGTH(attrs) + LENGTH(events) + LENGTH(service) + LENGTH(host) + 64), 0) AS raw_b
     FROM spans WHERE tenant_id = ?`,
    tenantId
  )[0];
  const metricAgg = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(name) + LENGTH(service) + LENGTH(host) + LENGTH(attrs) + 48), 0) AS raw_b
     FROM metrics WHERE tenant_id = ?`,
    tenantId
  )[0];
  const findingAgg = sql.exec<{ raw_b: number }>(
    `SELECT COALESCE(SUM(LENGTH(title) + LENGTH(description) + LENGTH(code_snippet) + LENGTH(attrs) + 96), 0) AS raw_b
     FROM scan_findings WHERE tenant_id = ?`,
    tenantId
  )[0];
  const signalAgg = sql.exec<{ raw_b: number }>(
    `SELECT COALESCE(SUM(LENGTH(summary) + LENGTH(attrs) + 64), 0) AS raw_b
     FROM security_signals WHERE tenant_id = ?`,
    tenantId
  )[0];
  const auditAgg = sql.exec<{ raw_b: number }>(
    `SELECT COALESCE(SUM(LENGTH(action) + LENGTH(before_json) + LENGTH(after_json) + 64), 0) AS raw_b
     FROM audit_logs WHERE tenant_id = ?`,
    tenantId
  )[0];
  const storyAgg = sql.exec<{ raw_b: number }>(
    `SELECT COALESCE(SUM(LENGTH(title) + LENGTH(timeline) + 64), 0) AS raw_b
     FROM attack_stories WHERE tenant_id = ?`,
    tenantId
  )[0];

  const logCount = asNum(logAgg?.cnt);
  const spanCount = asNum(spanAgg?.cnt);
  const metricCount = asNum(metricAgg?.cnt);
  const logsRawBytes = logCount > 0 ? Math.max(logCount * 64, asNum(logAgg?.raw_b)) : 0;
  const spansRawBytes = spanCount > 0 ? Math.max(spanCount * 96, asNum(spanAgg?.raw_b)) : 0;
  const metricsRawBytes = metricCount > 0 ? Math.max(metricCount * 48, asNum(metricAgg?.raw_b)) : 0;
  const telemetryHotBytes = logsRawBytes + spansRawBytes + metricsRawBytes;
  const otherTableBytes =
    asNum(findingAgg?.raw_b) +
    asNum(signalAgg?.raw_b) +
    asNum(auditAgg?.raw_b) +
    asNum(storyAgg?.raw_b);
  const tenantTableBytes = telemetryHotBytes + otherTableBytes;

  const storageBytes = blobByKind.all.stored_bytes + tenantTableBytes;
  const rawBytes = Math.max(blobByKind.all.raw_bytes + tenantTableBytes, storageBytes);

  return {
    storageBytes,
    rawBytes,
    tenantTableBytes,
    telemetryHotBytes,
    blobByKind,
    logCount,
    spanCount,
    metricCount,
    logsRawBytes,
    spansRawBytes,
    metricsRawBytes,
  };
}

export function assertTenantQuota(
  sql: SqlAdapter,
  tenantId: string,
  incomingBytes: number,
  blobs?: BlobStorage
): void {
  const settings = loadTenantSettings(sql, tenantId);
  const { storageBytes } = computeTenantStorageUsage(sql, tenantId, blobs);
  const bytes = Math.max(0, Math.trunc(incomingBytes));
  if (storageBytes >= settings.quota_bytes || bytes > settings.quota_bytes - storageBytes) {
    throw new QuotaExceededError(storageBytes, settings.quota_bytes);
  }
}

function emitSignalAndRisk(
  sql: SqlAdapter,
  tenantId: string,
  sig: Omit<SecuritySignal, 'id' | 'tenant_id'>,
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): boolean {
  if (sig.dedup_key) {
    const dup = sql.exec<{ id: string; timestamp: number }>(
      `SELECT id, timestamp FROM security_signals
       WHERE tenant_id = ? AND dedup_key = ? AND status != 'benign'
       ORDER BY timestamp DESC LIMIT 1`,
      tenantId,
      sig.dedup_key
    )[0];
    if (dup && Math.abs(sig.timestamp - asNum(dup.timestamp)) <= SIGNAL_DEDUP_WINDOW_NS) {
      return false;
    }
  }

  const id = randomId();
  sql.exec(
    `INSERT INTO security_signals (
      id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
      mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
      matched_log_seqs, matched_trace_ids, attrs
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id,
    tenantId,
    sig.timestamp,
    sig.rule_id,
    sig.rule_title,
    sig.severity,
    sig.dedup_key,
    sig.status,
    JSON.stringify(sig.mitre_tactics ?? []),
    JSON.stringify(sig.mitre_techniques ?? []),
    sig.entity_type ?? '',
    sig.entity_id ?? '',
    sig.summary,
    JSON.stringify(sig.matched_log_seqs ?? []),
    JSON.stringify(sig.matched_trace_ids ?? []),
    JSON.stringify(sig.attrs ?? {})
  );

  if (sig.entity_type && sig.entity_id) {
    const pts = sig.severity === 'critical' ? 35 : sig.severity === 'high' ? 20 : 10;
    const existing = sql.exec<{ score: number; signal_count: number; recent_rules: string }>(
      `SELECT score, signal_count, recent_rules FROM entity_risks
       WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?`,
      tenantId,
      sig.entity_type,
      sig.entity_id
    )[0];
    const rules = existing
      ? [...new Set([...safeJsonParse<string[]>(existing.recent_rules, []), sig.rule_id])].slice(-8)
      : [sig.rule_id];
    const nextScore = Math.min(100, (existing ? asNum(existing.score) : 0) + pts);
    const nextCount = (existing ? asNum(existing.signal_count) : 0) + 1;
    sql.exec(
      `INSERT INTO entity_risks (tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(tenant_id, entity_type, entity_id) DO UPDATE SET
         score = excluded.score,
         signal_count = excluded.signal_count,
         last_seen_ts = excluded.last_seen_ts,
         recent_rules = excluded.recent_rules,
         updated_at = excluded.updated_at`,
      tenantId,
      sig.entity_type,
      sig.entity_id,
      nextScore,
      nextCount,
      sig.timestamp,
      JSON.stringify(rules),
      sig.timestamp
    );
  }

  const emittedSignal = { id, tenant_id: tenantId, ...sig };
  broadcast?.('signals', emittedSignal);

  if (siemCtx?.vault) {
    const p = dispatchMatchingWebhooks(
      sql,
      siemCtx.vault,
      tenantId,
      'signal',
      sig.severity,
      {
        event: 'signal',
        title: sig.rule_title,
        severity: sig.severity,
        tenant: tenantId,
        signal: emittedSignal,
        sent_at: new Date().toISOString(),
      },
      siemCtx.fetchImpl ?? fetch,
      siemCtx.allowPrivate ?? false
    ).catch((err) => {
      console.warn(
        JSON.stringify({
          level: 'warn',
          component: 'webhook-dispatch',
          tenant_id: tenantId,
          error: (err as Error).message,
        })
      );
    });
    if (siemCtx.scheduleBackground) siemCtx.scheduleBackground(p);
  }
  return true;
}

const RE_SECRET_TELEMETRY = /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})\b/;

function parseYamlInlineValue(raw: string): string[] {
  const s = raw.trim();
  if (s.startsWith('[') && s.endsWith(']')) {
    return s
      .slice(1, -1)
      .split(',')
      .map((x) => x.trim().replace(/^["']|["']$/g, ''))
      .filter(Boolean);
  }
  const clean = s.replace(/^["']|["']$/g, '');
  return clean ? [clean] : [];
}

function getLogFieldForRule(rec: LogRecord, field: string): string {
  const f = field.trim();
  const attrs = rec.attrs ?? {};
  switch (f.toLowerCase()) {
    case 'body':
    case 'message':
      return rec.body;
    case 'service':
      return rec.service;
    case 'severity':
    case 'level':
      return rec.severity;
    case 'host':
      return rec.host ?? '';
    case 'trace_id':
      return rec.trace_id ?? '';
    case 'waf_action':
      return attrs['waf.action'] ?? attrs['cf.waf_action'] ?? '';
    default:
      if (f.startsWith('attrs.')) return attrs[f.slice(6)] ?? '';
      return attrs[f] ?? '';
  }
}

function matchFieldCondition(rec: LogRecord, keyExpr: string, values: string[]): boolean {
  const parts = keyExpr.split('|');
  const field = parts[0].trim();
  const mod = (parts[1] ?? '').trim().toLowerCase();
  const fl = field.toLowerCase();

  if (fl === 'secret_pattern') {
    return values.some((v) => v.toLowerCase() === 'true') && RE_SECRET_TELEMETRY.test(rec.body);
  }
  if (fl === 'behavioral_anomaly') {
    return false;
  }
  if (fl === 'body_contains' || fl === 'contains') {
    const bodyLow = rec.body.toLowerCase();
    return values.some((v) => bodyLow.includes(v.toLowerCase()));
  }

  const actual = getLogFieldForRule(rec, field);
  const actLow = actual.toLowerCase();
  if (mod === 'contains') {
    return values.some((v) => actLow.includes(v.toLowerCase()));
  }
  if (mod === 'startswith') {
    return values.some((v) => actLow.startsWith(v.toLowerCase()));
  }
  if (mod === 'endswith') {
    return values.some((v) => actLow.endsWith(v.toLowerCase()));
  }
  if (mod === 're' || mod === 'regex') {
    return values.some((v) => {
      if (!v || v.length > 256 || isReDoSProne(v)) return false;
      try {
        return new RegExp(v, 'i').test(actual);
      } catch {
        return false;
      }
    });
  }
  return values.some((v) => actLow === v.toLowerCase());
}

export function matchesSiemYamlDetection(yamlBody: string, rec: LogRecord): boolean {
  const lines = yamlBody.replace(/\r\n/g, '\n').split('\n');
  let inDetection = false;
  let detectionIndent = -1;
  let conditionExpr = '';
  const selections = new Map<string, Array<{ key: string; values: string[] }>>();
  let currentSel = 'selection';
  let activeKey: { sel: string; idx: number } | null = null;
  let activeSelIndent = -1;

  for (const rawLine of lines) {
    const stripped = rawLine.replace(/#.*$/, '');
    if (!stripped.trim()) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = stripped.trim();

    if (!inDetection) {
      if (/^detection:\s*$/i.test(trimmed)) {
        inDetection = true;
        detectionIndent = indent;
      }
      continue;
    }

    if (indent <= detectionIndent) {
      break;
    }

    if (trimmed.startsWith('- ') && activeKey) {
      const item = trimmed.slice(2).trim().replace(/^["']|["']$/g, '');
      const list = selections.get(activeKey.sel);
      if (list && list[activeKey.idx] && item) {
        list[activeKey.idx].values.push(item);
      }
      continue;
    }

    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = trimmed.slice(0, colonIdx).trim();
    const rest = trimmed.slice(colonIdx + 1).trim();

    if (key.toLowerCase() === 'condition') {
      conditionExpr = rest;
      activeKey = null;
      continue;
    }

    if (!rest) {
      currentSel = key;
      activeSelIndent = indent;
      if (!selections.has(currentSel)) selections.set(currentSel, []);
      activeKey = null;
      continue;
    }

    if (activeSelIndent >= 0 && indent <= activeSelIndent) {
      currentSel = 'selection';
      activeSelIndent = -1;
    }
    if (!selections.has(currentSel)) selections.set(currentSel, []);
    const arr = selections.get(currentSel)!;
    const vals = parseYamlInlineValue(rest);
    arr.push({ key, values: vals });
    activeKey = { sel: currentSel, idx: arr.length - 1 };
  }

  if (selections.size === 0) return false;

  const evalSelection = (selName: string): boolean => {
    const conds = selections.get(selName);
    if (!conds || conds.length === 0) return false;
    return conds.every((c) => c.values.length > 0 && matchFieldCondition(rec, c.key, c.values));
  };

  if (conditionExpr) {
    const orParts = conditionExpr.split(/\s+or\s+/i);
    return orParts.some((orPart) =>
      orPart
        .split(/\s+and\s+/i)
        .map((s) => s.trim())
        .filter(Boolean)
        .every((tok) => {
          if (tok.toLowerCase().startsWith('not ')) {
            return !evalSelection(tok.slice(4).trim());
          }
          return evalSelection(tok);
        })
    );
  }

  for (const selName of selections.keys()) {
    if (evalSelection(selName)) return true;
  }
  return false;
}

function evaluateLogForSIEM(
  sql: SqlAdapter,
  tenantId: string,
  rec: LogRecord,
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): void {
  const attrs = rec.attrs ?? {};
  const bodyLow = rec.body.toLowerCase();
  const wafAction = (attrs['waf.action'] ?? attrs['cf.waf_action'] ?? '').toLowerCase();

  if (wafAction) {
    const wafId = attrs['waf.webacl'] || 'cloudflare-edge';
    const hourTs = Math.floor(rec.timestamp / (3600 * 1e9)) * (3600 * 1e9);
    const blocked = wafAction === 'block' || wafAction === 'challenge' ? 1 : 0;
    const allowed = blocked ? 0 : 1;
    sql.exec(
      `INSERT INTO waf_hourly_stats (tenant_id, hour_ts, waf_id, service, blocked_count, allowed_count)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(tenant_id, hour_ts, waf_id, service) DO UPDATE SET
         blocked_count = waf_hourly_stats.blocked_count + excluded.blocked_count,
         allowed_count = waf_hourly_stats.allowed_count + excluded.allowed_count`,
      tenantId,
      hourTs,
      wafId,
      rec.service,
      blocked,
      allowed
    );
  }

  const rules = listSiemRules(sql, tenantId);
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.type === 'anomaly' || rule.id === 'sbx-anomalous-egress') continue;

    let matched = false;
    let dedupKey = `rule:${rule.id}:${rec.service}:${attrs.src_ip ?? rec.host ?? 'global'}`;
    let entityType: string = attrs.src_ip ? 'ip' : 'service';
    let entityId: string = attrs.src_ip || rec.service;
    let summary = rec.body.slice(0, 280);
    const sigAttrs: Record<string, string> = {
      service: rec.service,
      ...(attrs.src_ip ? { src_ip: attrs.src_ip } : {}),
    };

    if (rule.id === 'sbx-waf-sqli-probe' && rule.builtin) {
      matched = wafAction === 'block' || bodyLow.includes('sqli') || bodyLow.includes('sql injection');
      dedupKey = `waf:${rec.service}:${attrs.src_ip ?? 'edge'}`;
    } else if (rule.id === 'sbx-auth-bruteforce' && rule.builtin) {
      matched =
        bodyLow.includes('invalid credentials') ||
        bodyLow.includes('authentication failed') ||
        bodyLow.includes('brute force');
      dedupKey = `auth:${rec.service}:${attrs.src_ip ?? rec.host ?? 'unknown'}`;
    } else if (rule.id === 'sbx-secret-exposure' && rule.builtin) {
      matched = RE_SECRET_TELEMETRY.test(rec.body);
      dedupKey = `secret:${rec.service}`;
      entityType = 'service';
      entityId = rec.service;
      summary = `Sensitive credential pattern observed in ${rec.service} log stream (redacted)`;
    } else if (rule.id === 'sbx-runtime-critical-error' && rule.builtin) {
      matched = rec.severity === 'FATAL' || rec.severity === 'CRITICAL';
      dedupKey = `fatal:${rec.service}`;
      entityType = 'service';
      entityId = rec.service;
    } else {
      matched = matchesSiemYamlDetection(rule.yaml_body, rec);
      if (matched && RE_SECRET_TELEMETRY.test(summary)) {
        summary = scrubAuditString(summary);
      }
    }

    if (!matched) continue;

    emitSignalAndRisk(
      sql,
      tenantId,
      {
        timestamp: rec.timestamp,
        rule_id: rule.id,
        rule_title: rule.title,
        severity: (rule.level || 'medium').toLowerCase(),
        dedup_key: dedupKey,
        status: 'open',
        mitre_tactics: rule.mitre_tactics ?? [],
        mitre_techniques: rule.mitre_techniques ?? [],
        entity_type: entityType,
        entity_id: entityId,
        summary,
        matched_trace_ids: rec.trace_id ? [rec.trace_id] : [],
        attrs: sigAttrs,
      },
      broadcast,
      siemCtx
    );
  }
}

export function ingestLogs(
  sql: SqlAdapter,
  tenantId: string,
  records: LogRecord[],
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): number {
  const now = nowNs();
  for (const rec of records) {
    const ts = rec.timestamp > 0 ? rec.timestamp : now;
    const { severity, severity_num } = normalizeLogSeverity(rec.severity);
    const service = (rec.service || 'unknown').trim();
    const host = (rec.host || '').trim();
    const attrs = rec.attrs ?? {};
    const env = attrs['deployment.environment'] || attrs.env || attrs.environment || '';
    const internetFacing =
      service.toLowerCase().includes('edge') ||
      service.toLowerCase().includes('gateway') ||
      Boolean(attrs['http.host']) ||
      Boolean(attrs['waf.action']);

    sql.exec(
      `INSERT INTO logs (
        tenant_id, timestamp, ingest_ts, trace_id, span_id, severity, severity_num,
        service, host, body, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      tenantId,
      ts,
      now,
      rec.trace_id ?? '',
      rec.span_id ?? '',
      severity,
      severity_num,
      service,
      host,
      rec.body,
      JSON.stringify(attrs)
    );

    if (service && service !== 'ci-scanner') {
      sql.exec(
        `INSERT INTO runtime_assets (
          tenant_id, asset_type, asset_id, service, environment, host, internet_facing,
          first_seen_ts, last_seen_ts, attrs
        ) VALUES (?, 'service', ?, ?, ?, ?, ?, ?, ?, '{"origin":"runtime"}')
        ON CONFLICT(tenant_id, asset_type, asset_id) DO UPDATE SET
          environment = CASE WHEN excluded.environment != '' THEN excluded.environment ELSE runtime_assets.environment END,
          host = CASE WHEN excluded.host != '' THEN excluded.host ELSE runtime_assets.host END,
          internet_facing = MAX(runtime_assets.internet_facing, excluded.internet_facing),
          last_seen_ts = MAX(runtime_assets.last_seen_ts, excluded.last_seen_ts),
          attrs = CASE WHEN runtime_assets.attrs = '{}' OR runtime_assets.attrs = '{"origin":"scan"}' THEN '{"origin":"runtime"}' ELSE runtime_assets.attrs END`,
        tenantId,
        service,
        service,
        env,
        host,
        internetFacing ? 1 : 0,
        ts,
        ts
      );
    }

    const normalized: LogRecord = {
      ...rec,
      tenant_id: tenantId,
      timestamp: ts,
      ingest_ts: now,
      severity,
      severity_num,
      service,
      host,
      attrs,
    };
    evaluateLogForSIEM(sql, tenantId, normalized, broadcast, siemCtx);
    broadcast?.('logs', normalized as unknown as Record<string, unknown>);
  }
  return records.length;
}

export function ingestNDJSONText(
  sql: SqlAdapter,
  tenantId: string,
  text: string,
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): number {
  const now = nowNs();
  const lines = text.split('\n');
  const records: LogRecord[] = [];
  for (let idx = 0; idx < lines.length; idx++) {
    const trimmed = lines[idx].trim();
    if (!trimmed) continue;
    let obj: Record<string, unknown>;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('line must be a JSON object');
      }
      obj = parsed as Record<string, unknown>;
    } catch (e) {
      throw new Error(`invalid NDJSON on line ${idx + 1}: ${(e as Error).message}`);
    }

    const attrs: Record<string, string> = {};
    flattenObj('', obj, attrs);

    let service = firstNonEmpty(attrs.service, attrs['service.name'], attrs.app);
    let host = firstNonEmpty(attrs.host, attrs['host.name'], attrs.hostname);
    let body = firstNonEmpty(attrs.body, attrs.message, attrs.msg, attrs.log);
    let sevRaw = firstNonEmpty(attrs.severity, attrs.level, attrs.lvl);
    const traceId = firstNonEmpty(attrs.trace_id, attrs.traceId);
    const spanId = firstNonEmpty(attrs.span_id, attrs.spanId);
    const ts = parseTimestampNs(
      obj.timestamp ?? obj.ts ?? obj.time ?? obj['@timestamp'] ?? obj.EdgeStartTimestamp,
      now
    );

    // Cloudflare Logpush HTTP semantic field promotion
    let isCF = false;
    if (attrs.ClientIP) {
      attrs.src_ip = attrs.ClientIP;
      delete attrs.ClientIP;
      isCF = true;
    }
    if (attrs.ClientRequestHost) {
      attrs['http.host'] = attrs.ClientRequestHost;
      if (!host) host = attrs.ClientRequestHost;
      delete attrs.ClientRequestHost;
      isCF = true;
    }
    if (attrs.EdgeResponseStatus) {
      attrs['http.status_code'] = attrs.EdgeResponseStatus;
      delete attrs.EdgeResponseStatus;
      isCF = true;
    }
    if (attrs.WAFAction) {
      attrs['cf.waf_action'] = attrs.WAFAction;
      attrs['waf.action'] = attrs.WAFAction.toUpperCase();
      attrs['waf.webacl'] = 'cloudflare-edge';
      delete attrs.WAFAction;
      isCF = true;
    }
    if (attrs.ClientRequestMethod) {
      attrs['http.method'] = attrs.ClientRequestMethod;
      delete attrs.ClientRequestMethod;
      isCF = true;
    }
    if (attrs.ClientRequestURI) {
      attrs['http.target'] = attrs.ClientRequestURI;
      delete attrs.ClientRequestURI;
      isCF = true;
    }
    if (isCF) {
      if (!service) service = 'cloudflare-edge';
      if (!body) {
        body = `${attrs['http.method'] ?? ''} ${attrs['http.target'] ?? ''} ${attrs['http.status_code'] ?? ''}`.trim();
      }
      if (!sevRaw) {
        const sc = Number.parseInt(attrs['http.status_code'] ?? '200', 10);
        const waf = (attrs['cf.waf_action'] ?? '').toLowerCase();
        sevRaw = sc >= 500 ? 'ERROR' : waf === 'block' || sc >= 400 ? 'WARN' : 'INFO';
      }
    }

    for (const k of [
      'timestamp',
      'ts',
      'time',
      '@timestamp',
      'EdgeStartTimestamp',
      'trace_id',
      'traceId',
      'span_id',
      'spanId',
      'service',
      'service.name',
      'app',
      'host',
      'host.name',
      'hostname',
      'body',
      'message',
      'msg',
      'log',
      'severity',
      'level',
      'lvl',
    ]) {
      delete attrs[k];
    }

    records.push({
      timestamp: ts,
      trace_id: traceId || undefined,
      span_id: spanId || undefined,
      severity: sevRaw || 'INFO',
      service: service || 'ndjson',
      host: host || undefined,
      body: body || trimmed,
      attrs,
    });
  }

  return ingestLogs(sql, tenantId, records, broadcast, siemCtx);
}

export function ingestSyslogText(
  sql: SqlAdapter,
  tenantId: string,
  text: string,
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): number {
  const now = nowNs();
  const records: LogRecord[] = [];
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    let rest = line;
    let severity = 'INFO';
    let service = 'syslog';
    let host = '';
    const attrs: Record<string, string> = {};

    const priMatch = /^<(\d{1,3})>\s*(.*)$/.exec(rest);
    if (priMatch) {
      const pri = Number.parseInt(priMatch[1], 10);
      const sevCode = pri % 8;
      attrs['syslog.facility'] = String(Math.floor(pri / 8));
      severity = sevCode <= 2 ? 'FATAL' : sevCode === 3 ? 'ERROR' : sevCode === 4 ? 'WARN' : 'INFO';
      rest = priMatch[2];
    }

    if (rest.startsWith('CEF:')) {
      const parts = rest.split('|');
      service = parts[2] || 'cef';
      attrs['cef.vendor'] = parts[1] || '';
      attrs['cef.name'] = parts[5] || '';
    } else if (rest.startsWith('1 ')) {
      const toks = rest.slice(2).split(' ');
      if (toks.length >= 4) {
        host = toks[1] === '-' ? '' : toks[1];
        service = toks[2] === '-' ? 'syslog' : toks[2];
        rest = toks.slice(5).join(' ') || rest;
      }
    } else {
      const rfc3164 = /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+([^\s:]+)(?:\[\d+\])?:\s*(.*)$/.exec(rest);
      if (rfc3164) {
        host = rfc3164[1];
        service = rfc3164[2];
        rest = rfc3164[3];
      }
    }

    records.push({
      timestamp: now,
      severity,
      service,
      host: host || undefined,
      body: rest || line,
      attrs,
    });
  }
  return ingestLogs(sql, tenantId, records, broadcast, siemCtx);
}

function otlpAttrsToMap(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!Array.isArray(raw)) return out;
  for (const kv of raw) {
    if (!kv || typeof kv !== 'object') continue;
    const k = asStr((kv as Record<string, unknown>).key);
    const valObj = (kv as Record<string, unknown>).value as Record<string, unknown> | undefined;
    if (!k || !valObj) continue;
    const v =
      valObj.stringValue ??
      valObj.intValue ??
      valObj.doubleValue ??
      valObj.boolValue ??
      '';
    out[k] = String(v);
  }
  return out;
}

function severityFromOTLPNumber(num: number): string {
  if (!Number.isFinite(num) || num <= 0) return 'INFO';
  if (num <= 4) return 'TRACE';
  if (num <= 8) return 'DEBUG';
  if (num <= 12) return 'INFO';
  if (num <= 16) return 'WARN';
  if (num <= 20) return 'ERROR';
  return 'FATAL';
}

export function ingestOTLPLogsJSON(
  sql: SqlAdapter,
  tenantId: string,
  payload: Record<string, unknown>,
  broadcast?: TailBroadcastFn,
  siemCtx?: SiemEvalContext
): number {
  const now = nowNs();
  const records: LogRecord[] = [];
  const resLogs = Array.isArray(payload.resourceLogs)
    ? (payload.resourceLogs as Record<string, unknown>[])
    : [];
  for (const rl of resLogs) {
    const resAttrs = otlpAttrsToMap((rl.resource as Record<string, unknown> | undefined)?.attributes);
    const service = resAttrs['service.name'] || 'otlp';
    const host = resAttrs['host.name'] || '';
    const scopeLogs = Array.isArray(rl.scopeLogs)
      ? (rl.scopeLogs as Record<string, unknown>[])
      : [];
    for (const sl of scopeLogs) {
      const logRecs = Array.isArray(sl.logRecords)
        ? (sl.logRecords as Record<string, unknown>[])
        : [];
      for (const lr of logRecs) {
        const attrs = { ...resAttrs, ...otlpAttrsToMap(lr.attributes) };
        const bodyObj = lr.body as Record<string, unknown> | undefined;
        const body = asStr(bodyObj?.stringValue ?? lr.body);
        const sevText = asStr(lr.severityText).trim();
        const severity = sevText || severityFromOTLPNumber(asNum(lr.severityNumber, 0));
        records.push({
          timestamp: parseTimestampNs(lr.timeUnixNano ?? lr.observedTimeUnixNano, now),
          trace_id: asStr(lr.traceId) || undefined,
          span_id: asStr(lr.spanId) || undefined,
          severity,
          service,
          host: host || undefined,
          body,
          attrs,
        });
      }
    }
  }
  return ingestLogs(sql, tenantId, records, broadcast, siemCtx);
}

export function ingestOTLPTracesJSON(
  sql: SqlAdapter,
  tenantId: string,
  payload: Record<string, unknown>,
  broadcast?: TailBroadcastFn
): number {
  const now = nowNs();
  let count = 0;
  const resSpans = Array.isArray(payload.resourceSpans)
    ? (payload.resourceSpans as Record<string, unknown>[])
    : [];
  for (const rs of resSpans) {
    const resAttrs = otlpAttrsToMap((rs.resource as Record<string, unknown> | undefined)?.attributes);
    const service = resAttrs['service.name'] || 'otlp';
    const host = resAttrs['host.name'] || '';
    const env = resAttrs['deployment.environment'] || '';
    const scopeSpans = Array.isArray(rs.scopeSpans)
      ? (rs.scopeSpans as Record<string, unknown>[])
      : [];
    for (const ss of scopeSpans) {
      const spans = Array.isArray(ss.spans) ? (ss.spans as Record<string, unknown>[]) : [];
      for (const sp of spans) {
        const startNs = parseTimestampNs(sp.startTimeUnixNano, now);
        const endNs = parseTimestampNs(sp.endTimeUnixNano, startNs);
        const durNs = Math.max(0, endNs - startNs);
        const statusObj = (sp.status as Record<string, unknown> | undefined) ?? {};
        const rawCode = statusObj.code;
        const statusCode =
          rawCode === 2 || asStr(rawCode).toUpperCase().includes('ERROR')
            ? 'ERROR'
            : rawCode === 1 || asStr(rawCode).toUpperCase().includes('OK')
              ? 'OK'
              : 'UNSET';
        const attrs = { ...resAttrs, ...otlpAttrsToMap(sp.attributes) };
        const rawEvents = Array.isArray(sp.events)
          ? (sp.events as Record<string, unknown>[])
          : [];
        const events = rawEvents.map((ev) => ({
          timestamp: parseTimestampNs(ev.timeUnixNano, startNs),
          name: asStr(ev.name),
          attrs: otlpAttrsToMap(ev.attributes),
        }));
        const spanRec: SpanRecord = {
          tenant_id: tenantId,
          timestamp: startNs,
          end_timestamp: endNs,
          duration_ns: durNs,
          trace_id: asStr(sp.traceId) || randomId().replace(/-/g, ''),
          span_id: asStr(sp.spanId) || randomId().replace(/-/g, '').slice(0, 16),
          parent_span_id: asStr(sp.parentSpanId) || undefined,
          service,
          operation: asStr(sp.name) || 'span',
          kind: asStr(sp.kind) || 'INTERNAL',
          status_code: statusCode,
          status_msg: asStr(statusObj.message) || undefined,
          host: host || undefined,
          attrs,
          events,
        };

        sql.exec(
          `INSERT INTO spans (
            tenant_id, timestamp, end_timestamp, duration_ns, trace_id, span_id,
            parent_span_id, service, operation, kind, status_code, status_msg, host, attrs, events
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          tenantId,
          spanRec.timestamp,
          spanRec.end_timestamp,
          spanRec.duration_ns,
          spanRec.trace_id,
          spanRec.span_id,
          spanRec.parent_span_id ?? '',
          spanRec.service,
          spanRec.operation,
          spanRec.kind,
          spanRec.status_code,
          spanRec.status_msg ?? '',
          spanRec.host ?? '',
          JSON.stringify(attrs),
          JSON.stringify(events)
        );
        sql.exec(
          `INSERT INTO runtime_assets (
            tenant_id, asset_type, asset_id, service, environment, host, internet_facing,
            first_seen_ts, last_seen_ts, attrs
          ) VALUES (?, 'service', ?, ?, ?, ?, ?, ?, ?, '{"origin":"runtime"}')
          ON CONFLICT(tenant_id, asset_type, asset_id) DO UPDATE SET
            last_seen_ts = MAX(runtime_assets.last_seen_ts, excluded.last_seen_ts),
            attrs = CASE WHEN runtime_assets.attrs = '{}' OR runtime_assets.attrs = '{"origin":"scan"}' THEN '{"origin":"runtime"}' ELSE runtime_assets.attrs END`,
          tenantId,
          service,
          service,
          env,
          host,
          attrs['http.method'] || attrs['http.route'] ? 1 : 0,
          startNs,
          endNs
        );
        broadcast?.('spans', spanRec as unknown as Record<string, unknown>);
        count++;
      }
    }
  }
  return count;
}

export function ingestOTLPMetricsJSON(
  sql: SqlAdapter,
  tenantId: string,
  payload: Record<string, unknown>,
  broadcast?: TailBroadcastFn
): number {
  const now = nowNs();
  let count = 0;
  const resMetrics = Array.isArray(payload.resourceMetrics)
    ? (payload.resourceMetrics as Record<string, unknown>[])
    : [];
  for (const rm of resMetrics) {
    const resAttrs = otlpAttrsToMap((rm.resource as Record<string, unknown> | undefined)?.attributes);
    const service = resAttrs['service.name'] || 'otlp';
    const host = resAttrs['host.name'] || '';
    const scopeMetrics = Array.isArray(rm.scopeMetrics)
      ? (rm.scopeMetrics as Record<string, unknown>[])
      : [];
    for (const sm of scopeMetrics) {
      const metrics = Array.isArray(sm.metrics) ? (sm.metrics as Record<string, unknown>[]) : [];
      for (const m of metrics) {
        const name = asStr(m.name);
        if (!name) continue;
        const gauge = (m.gauge as Record<string, unknown> | undefined)?.dataPoints;
        const sum = (m.sum as Record<string, unknown> | undefined)?.dataPoints;
        const hist = (m.histogram as Record<string, unknown> | undefined)?.dataPoints;
        const kind = hist ? 'histogram' : sum ? 'counter' : 'gauge';
        const dps = (Array.isArray(gauge) ? gauge : Array.isArray(sum) ? sum : Array.isArray(hist) ? hist : []) as Record<string, unknown>[];

        for (const dp of dps) {
          const ts = parseTimestampNs(dp.timeUnixNano, now);
          const val =
            dp.asDouble !== undefined
              ? asNum(dp.asDouble)
              : dp.asInt !== undefined
                ? asNum(dp.asInt)
                : dp.sum !== undefined
                  ? asNum(dp.sum) / Math.max(1, asNum(dp.count, 1))
                  : 0;
          const exemplars = Array.isArray(dp.exemplars)
            ? (dp.exemplars as Record<string, unknown>[])
            : [];
          const ex = exemplars[0];
          const attrs = { ...resAttrs, ...otlpAttrsToMap(dp.attributes) };
          const pt: MetricPoint = {
            tenant_id: tenantId,
            timestamp: ts,
            name,
            kind,
            service,
            host: host || undefined,
            value: val,
            exemplar_trace_id: asStr(ex?.traceId) || undefined,
            exemplar_span_id: asStr(ex?.spanId) || undefined,
            attrs,
          };
          sql.exec(
            `INSERT INTO metrics (
              tenant_id, timestamp, name, kind, service, host, value,
              exemplar_trace_id, exemplar_span_id, attrs
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            tenantId,
            pt.timestamp,
            pt.name,
            pt.kind,
            pt.service,
            pt.host ?? '',
            pt.value,
            pt.exemplar_trace_id ?? '',
            pt.exemplar_span_id ?? '',
            JSON.stringify(attrs)
          );
          broadcast?.('metrics', pt as unknown as Record<string, unknown>);
          count++;
        }
      }
    }
  }
  return count;
}

// --- Overview, Traces, Topology, Metrics Queries ---

export function getOverview(
  sql: SqlAdapter,
  blobs: BlobStorage,
  tenantId: string,
  limit = 10,
  liveSubscribers = 0
): Record<string, unknown> {
  const settings = loadTenantSettings(sql, tenantId);
  const cutoff60 = nowNs() - 60 * 1e9;
  const usage = computeTenantStorageUsage(sql, tenantId, blobs);
  const {
    storageBytes,
    rawBytes,
    telemetryHotBytes,
    blobByKind,
    logCount,
    spanCount,
    metricCount,
    logsRawBytes,
    spansRawBytes,
    metricsRawBytes,
  } = usage;

  const logRecent = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(body) + LENGTH(attrs) + LENGTH(service) + LENGTH(host) + 48), 0) AS raw_b
     FROM logs WHERE tenant_id = ? AND ingest_ts >= ?`,
    tenantId,
    cutoff60
  )[0];
  const spanRecent = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(operation) + LENGTH(status_msg) + LENGTH(attrs) + LENGTH(events) + LENGTH(service) + LENGTH(host) + 64), 0) AS raw_b
     FROM spans WHERE tenant_id = ? AND timestamp >= ?`,
    tenantId,
    cutoff60
  )[0];
  const metricRecent = sql.exec<{ cnt: number; raw_b: number }>(
    `SELECT COUNT(*) AS cnt,
            COALESCE(SUM(LENGTH(name) + LENGTH(service) + LENGTH(host) + LENGTH(attrs) + 48), 0) AS raw_b
     FROM metrics WHERE tenant_id = ? AND timestamp >= ?`,
    tenantId,
    cutoff60
  )[0];

  const logsRecentCnt = asNum(logRecent?.cnt);
  const spansRecentCnt = asNum(spanRecent?.cnt);
  const metricsRecentCnt = asNum(metricRecent?.cnt);
  const recentRawBytes =
    asNum(logRecent?.raw_b) + asNum(spanRecent?.raw_b) + asNum(metricRecent?.raw_b);
  const ingestBPS = Math.round(recentRawBytes / 60);

  const savedBytes = Math.max(0, rawBytes - storageBytes);
  const ratio =
    storageBytes > 0 && rawBytes > 0 ? Math.round((rawBytes / storageBytes) * 100) / 100 : 0;
  const pct =
    rawBytes > 0 && savedBytes > 0 ? Math.round((savedBytes / rawBytes) * 1000) / 10 : 0;

  const telemetryBlobs = blobByKind.telemetry;
  const telemetrySegs =
    telemetryBlobs.blob_count > 0
      ? telemetryBlobs.blob_count
      : (logCount > 0 ? 1 : 0) + (spanCount > 0 ? 1 : 0) + (metricCount > 0 ? 1 : 0);

  const streamStats = (cnt: number, recentCnt: number, streamRaw: number, retDays: number, signal: string) => {
    const eps = Math.round((recentCnt / 60) * 100) / 100;
    if (cnt === 0) {
      return {
        signal,
        ingest_eps: eps,
        total_rows: 0,
        cold_rows: 0,
        l0_rows: 0,
        hot_rows: 0,
        raw_bytes: 0,
        storage_bytes: 0,
        saved_bytes: 0,
        compression_ratio: 0,
        compression_pct: 0,
        segment_count: 0,
        l0_segments: 0,
        l1_segments: 0,
        retention_days: retDays,
      };
    }
    const stored =
      telemetryBlobs.raw_bytes > 0 && telemetryBlobs.stored_bytes > 0
        ? Math.max(
            1,
            Math.round((streamRaw * telemetryBlobs.stored_bytes) / telemetryBlobs.raw_bytes)
          )
        : streamRaw;
    const saved = Math.max(0, streamRaw - stored);
    const streamRatio = stored > 0 ? Math.round((streamRaw / stored) * 100) / 100 : 0;
    const streamPct = streamRaw > 0 ? Math.round((saved / streamRaw) * 1000) / 10 : 0;
    return {
      signal,
      ingest_eps: eps,
      total_rows: cnt,
      cold_rows: cnt,
      l0_rows: 0,
      hot_rows: cnt,
      raw_bytes: streamRaw,
      storage_bytes: stored,
      saved_bytes: saved,
      compression_ratio: streamRatio,
      compression_pct: streamPct,
      segment_count: 1,
      l0_segments: 1,
      l1_segments: 0,
      retention_days: retDays,
    };
  };

  const sevCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const statusCounts: Record<string, number> = { open: 0, triaging: 0, escalated: 0, benign: 0 };
  for (const r of sql.exec<{ severity: string; status: string }>(
    `SELECT severity, status FROM security_signals WHERE tenant_id = ?`,
    tenantId
  )) {
    const st = asStr(r.status);
    if (st in statusCounts) statusCounts[st]++;
    if (st !== 'benign') {
      const sv = asStr(r.severity).toLowerCase();
      if (sv in sevCounts) sevCounts[sv]++;
    }
  }

  const caseCounts: Record<string, number> = {
    open: 0,
    investigating: 0,
    resolved: 0,
    false_positive: 0,
  };
  for (const r of sql.exec<{ status: string }>(
    `SELECT status FROM cases WHERE tenant_id = ?`,
    tenantId
  )) {
    const st = asStr(r.status);
    if (st in caseCounts) caseCounts[st]++;
  }

  const topEntities = listEntities(sql, tenantId, limit);
  const topo = getTopology(sql, tenantId, 0, 0);
  const metricNames = listMetricNames(sql, tenantId);
  const activeServices = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM runtime_assets WHERE tenant_id = ? AND asset_type = 'service'`,
      tenantId
    )[0]?.c
  );
  const activeHosts = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM (
        SELECT DISTINCT host FROM logs WHERE tenant_id = ? AND host != ''
        UNION
        SELECT DISTINCT host FROM spans WHERE tenant_id = ? AND host != ''
        UNION
        SELECT DISTINCT host FROM runtime_assets WHERE tenant_id = ? AND host != ''
      )`,
      tenantId,
      tenantId,
      tenantId
    )[0]?.c
  );
  const logServices = sql.exec<{ service: string; total: number; errs: number }>(
    `SELECT service, COUNT(*) AS total,
            SUM(CASE WHEN UPPER(severity) IN ('ERROR', 'FATAL', 'CRITICAL') THEN 1 ELSE 0 END) AS errs
     FROM logs WHERE tenant_id = ? AND service != ''
     GROUP BY service
     ORDER BY total DESC LIMIT 50`,
    tenantId
  );
  const serviceStats: Array<{
    service: string;
    requests: number;
    errors: number;
    error_rate: number;
    has_spans: boolean;
    telemetry_source: 'spans' | 'logs';
    p50_ms?: number;
    p95_ms?: number;
    p99_ms?: number;
  }> = topo.nodes.map((n) => ({
    service: n.service,
    requests: n.calls,
    errors: n.errors,
    error_rate: n.calls > 0 ? n.errors / n.calls : 0,
    has_spans: true,
    telemetry_source: 'spans',
    p50_ms: n.p50_ms,
    p95_ms: n.p95_ms,
    p99_ms: n.p99_ms,
  }));
  const seenSvcs = new Set(serviceStats.map((s) => s.service.toLowerCase()));
  for (const ls of logServices) {
    if (seenSvcs.has(ls.service.toLowerCase())) continue;
    seenSvcs.add(ls.service.toLowerCase());
    const reqs = asNum(ls.total);
    const errs = asNum(ls.errs);
    serviceStats.push({
      service: ls.service,
      requests: reqs,
      errors: errs,
      error_rate: reqs > 0 ? errs / reqs : 0,
      has_spans: false,
      telemetry_source: 'logs',
    });
  }
  const rules = listSiemRules(sql, tenantId);

  return {
    tenant_id: tenantId,
    ingest_eps: Math.round(((logsRecentCnt + spansRecentCnt + metricsRecentCnt) / 60) * 100) / 100,
    ingest_bytes_per_sec: ingestBPS,
    ingest_logs_eps: Math.round((logsRecentCnt / 60) * 100) / 100,
    ingest_spans_eps: Math.round((spansRecentCnt / 60) * 100) / 100,
    ingest_metrics_eps: Math.round((metricsRecentCnt / 60) * 100) / 100,
    storage_bytes: storageBytes,
    storage_raw_bytes: rawBytes,
    storage_saved_bytes: savedBytes,
    compression_ratio: ratio,
    compression_pct: pct,
    quota_bytes: settings.quota_bytes,
    hot_ring_bytes: telemetryHotBytes,
    hot_ring_cap_bytes: 64 * 1024 * 1024,
    hot_events: logCount + spanCount + metricCount,
    live_subscribers: liveSubscribers,
    wal_bytes: 0,
    l0_buffered_rows: 0,
    l0_buffered_bytes: 0,
    segment_count: telemetrySegs,
    l0_segments: telemetrySegs,
    l1_segments: 0,
    cold_rows: logCount + spanCount + metricCount,
    scan_archive_blobs: blobByKind.scans.blob_count,
    scan_archive_bytes: blobByKind.scans.stored_bytes,
    signals_by_severity: sevCounts,
    signals_by_status: statusCounts,
    enabled_rules: rules.filter((r) => r.enabled).length,
    total_rules: rules.length,
    correlation_keys: topEntities.length,
    tracked_entities: topEntities.length,
    open_cases: caseCounts.open + caseCounts.investigating,
    cases_by_status: caseCounts,
    active_services: Math.max(activeServices, serviceStats.length),
    active_hosts: activeHosts,
    metric_series: metricNames.length,
    metric_names: metricNames.length,
    retention_logs_days: settings.retention_logs_days,
    retention_metrics_days: settings.retention_metrics_days,
    streams: [
      streamStats(logCount, logsRecentCnt, logsRawBytes, settings.retention_logs_days, 'logs'),
      streamStats(spanCount, spansRecentCnt, spansRawBytes, settings.retention_spans_days, 'spans'),
      streamStats(
        metricCount,
        metricsRecentCnt,
        metricsRawBytes,
        settings.retention_metrics_days,
        'metrics'
      ),
    ],
    top_entities: topEntities,
    services: serviceStats,
    service_edges: topo.edges.length,
  };
}

export function listTraces(
  sql: SqlAdapter,
  tenantId: string,
  opts: { service?: string; minDurationMs?: number; status?: string; startNs?: number; endNs?: number; limit?: number }
): Array<{
  trace_id: string;
  root_service: string;
  root_operation: string;
  start_ts: number;
  duration_ms: number;
  span_count: number;
  error_count: number;
  services: string[];
}> {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (opts.startNs && opts.startNs > 0) {
    clauses.push('timestamp >= ?');
    params.push(opts.startNs);
  }
  if (opts.endNs && opts.endNs > 0) {
    clauses.push('timestamp <= ?');
    params.push(opts.endNs);
  }
  const rows = sql.exec<{
    trace_id: string;
    span_id: string;
    parent_span_id: string;
    service: string;
    operation: string;
    status_code: string;
    timestamp: number;
    end_timestamp: number;
    duration_ns: number;
  }>(
    `SELECT trace_id, span_id, parent_span_id, service, operation, status_code, timestamp, end_timestamp, duration_ns
     FROM spans WHERE ${clauses.join(' AND ')} ORDER BY timestamp DESC LIMIT 5000`,
    ...params
  );

  const byTrace = new Map<
    string,
    {
      trace_id: string;
      root_service: string;
      root_operation: string;
      min_ts: number;
      max_end: number;
      span_count: number;
      error_count: number;
      services: Set<string>;
    }
  >();

  for (const r of rows) {
    let t = byTrace.get(r.trace_id);
    const ts = asNum(r.timestamp);
    const end = asNum(r.end_timestamp) || ts + asNum(r.duration_ns);
    if (!t) {
      t = {
        trace_id: r.trace_id,
        root_service: r.service,
        root_operation: r.operation,
        min_ts: ts,
        max_end: end,
        span_count: 0,
        error_count: 0,
        services: new Set(),
      };
      byTrace.set(r.trace_id, t);
    }
    if (!r.parent_span_id) {
      t.root_service = r.service;
      t.root_operation = r.operation;
    }
    if (ts < t.min_ts) t.min_ts = ts;
    if (end > t.max_end) t.max_end = end;
    t.span_count++;
    if (r.status_code.toUpperCase() === 'ERROR') t.error_count++;
    t.services.add(r.service);
  }

  let summaries = [...byTrace.values()].map((t) => ({
    trace_id: t.trace_id,
    root_service: t.root_service,
    root_operation: t.root_operation,
    start_ts: t.min_ts,
    duration_ms: Math.round(((t.max_end - t.min_ts) / 1e6) * 100) / 100,
    span_count: t.span_count,
    error_count: t.error_count,
    services: [...t.services],
  }));

  if (opts.service) {
    summaries = summaries.filter(
      (s) => s.root_service === opts.service || s.services.includes(opts.service!)
    );
  }
  if (opts.minDurationMs && opts.minDurationMs > 0) {
    summaries = summaries.filter((s) => s.duration_ms >= opts.minDurationMs!);
  }
  if (opts.status === 'error' || opts.status === 'err') {
    summaries = summaries.filter((s) => s.error_count > 0);
  } else if (opts.status === 'ok') {
    summaries = summaries.filter((s) => s.error_count === 0);
  }
  summaries.sort((a, b) => b.start_ts - a.start_ts);
  const limit = Math.min(Math.max(Math.trunc(opts.limit ?? 50) || 50, 1), 500);
  return summaries.slice(0, limit);
}

export function getTraceWaterfall(
  sql: SqlAdapter,
  tenantId: string,
  traceId: string
): {
  trace_id: string;
  start_ts: number;
  duration_ns: number;
  critical_path_span_ids: string[];
  spans: SpanRecord[];
  logs: LogRecord[];
} | null {
  const spans: SpanRecord[] = sql
    .exec(
      `SELECT * FROM spans WHERE tenant_id = ? AND trace_id = ? ORDER BY timestamp ASC`,
      tenantId,
      traceId
    )
    .map((r) => ({
      tenant_id: asStr(r.tenant_id),
      seq: asNum(r.seq),
      timestamp: asNum(r.timestamp),
      end_timestamp: asNum(r.end_timestamp),
      duration_ns: asNum(r.duration_ns),
      trace_id: asStr(r.trace_id),
      span_id: asStr(r.span_id),
      parent_span_id: asStr(r.parent_span_id) || undefined,
      service: asStr(r.service),
      operation: asStr(r.operation),
      kind: asStr(r.kind),
      status_code: asStr(r.status_code),
      status_msg: asStr(r.status_msg) || undefined,
      host: asStr(r.host) || undefined,
      attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
      events: safeJsonParse(r.events, []),
    }));

  const logs: LogRecord[] = sql
    .exec(
      `SELECT * FROM logs WHERE tenant_id = ? AND trace_id = ? ORDER BY timestamp ASC`,
      tenantId,
      traceId
    )
    .map((r) => ({
      tenant_id: asStr(r.tenant_id),
      seq: asNum(r.seq),
      timestamp: asNum(r.timestamp),
      ingest_ts: asNum(r.ingest_ts),
      trace_id: asStr(r.trace_id),
      span_id: asStr(r.span_id) || undefined,
      severity: asStr(r.severity),
      severity_num: asNum(r.severity_num),
      service: asStr(r.service),
      host: asStr(r.host) || undefined,
      body: asStr(r.body),
      attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
    }));

  if (spans.length === 0 && logs.length === 0) return null;

  const startTs = spans[0]?.timestamp ?? logs[0]?.timestamp ?? 0;
  const maxEnd = spans.reduce((m, s) => Math.max(m, s.end_timestamp || s.timestamp + s.duration_ns), startTs);
  const longestSpan = [...spans].sort((a, b) => b.duration_ns - a.duration_ns)[0];

  return {
    trace_id: traceId,
    start_ts: startTs,
    duration_ns: Math.max(0, maxEnd - startTs),
    critical_path_span_ids: longestSpan ? [longestSpan.span_id] : [],
    spans,
    logs,
  };
}

export function getTopology(
  sql: SqlAdapter,
  tenantId: string,
  startNs: number,
  endNs: number
): {
  nodes: Array<{ service: string; calls: number; errors: number; p50_ms?: number; p95_ms?: number; p99_ms?: number }>;
  edges: Array<{ source: string; target: string; calls: number; errors: number; p50_ms?: number; p95_ms?: number; p99_ms?: number }>;
} {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (startNs > 0) {
    clauses.push('timestamp >= ?');
    params.push(startNs);
  }
  if (endNs > 0) {
    clauses.push('timestamp <= ?');
    params.push(endNs);
  }
  const spans = sql.exec<{
    trace_id: string;
    span_id: string;
    parent_span_id: string;
    service: string;
    status_code: string;
    duration_ns: number;
  }>(
    `SELECT trace_id, span_id, parent_span_id, service, status_code, duration_ns
     FROM spans WHERE ${clauses.join(' AND ')} ORDER BY timestamp DESC LIMIT 5000`,
    ...params
  );

  const byId = new Map<string, string>();
  const nodeMap = new Map<string, { service: string; calls: number; errors: number; durs: number[] }>();
  for (const s of spans) {
    byId.set(`${s.trace_id}:${s.span_id}`, s.service);
    let n = nodeMap.get(s.service);
    if (!n) {
      n = { service: s.service, calls: 0, errors: 0, durs: [] };
      nodeMap.set(s.service, n);
    }
    n.calls++;
    if (s.status_code.toUpperCase() === 'ERROR') n.errors++;
    n.durs.push(asNum(s.duration_ns) / 1e6);
  }

  const edgeMap = new Map<string, { source: string; target: string; calls: number; errors: number; durs: number[] }>();
  for (const s of spans) {
    if (!s.parent_span_id) continue;
    const parent = byId.get(`${s.trace_id}:${s.parent_span_id}`);
    if (!parent || parent === s.service) continue;
    const k = `${parent}->${s.service}`;
    let e = edgeMap.get(k);
    if (!e) {
      e = { source: parent, target: s.service, calls: 0, errors: 0, durs: [] };
      edgeMap.set(k, e);
    }
    e.calls++;
    if (s.status_code.toUpperCase() === 'ERROR') e.errors++;
    e.durs.push(asNum(s.duration_ns) / 1e6);
  }

  const pct = (arr: number[], p: number): number | undefined => {
    if (!arr.length) return undefined;
    const s = [...arr].sort((a, b) => a - b);
    const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1));
    return Math.round(s[idx] * 100) / 100;
  };

  return {
    nodes: [...nodeMap.values()].map((n) => ({
      service: n.service,
      calls: n.calls,
      errors: n.errors,
      p50_ms: pct(n.durs, 50),
      p95_ms: pct(n.durs, 95),
      p99_ms: pct(n.durs, 99),
    })),
    edges: [...edgeMap.values()].map((e) => ({
      source: e.source,
      target: e.target,
      calls: e.calls,
      errors: e.errors,
      p50_ms: pct(e.durs, 50),
      p95_ms: pct(e.durs, 95),
      p99_ms: pct(e.durs, 99),
    })),
  };
}

export function listMetricNames(sql: SqlAdapter, tenantId: string): string[] {
  return sql
    .exec<{ name: string }>(
      `SELECT DISTINCT name FROM metrics WHERE tenant_id = ? ORDER BY name ASC`,
      tenantId
    )
    .map((r) => asStr(r.name));
}

export function getMetricSeries(
  sql: SqlAdapter,
  tenantId: string,
  name: string,
  startNs: number,
  endNs: number
): { name: string; series: Array<{ service: string; points: Array<Record<string, unknown>> }> } {
  const rows = sql.exec<{
    service: string;
    timestamp: number;
    value: number;
    exemplar_trace_id: string;
    exemplar_span_id: string;
  }>(
    `SELECT service, timestamp, value, exemplar_trace_id, exemplar_span_id
     FROM metrics WHERE tenant_id = ? AND name = ? AND timestamp >= ? AND timestamp <= ?
     ORDER BY timestamp ASC LIMIT 2000`,
    tenantId,
    name,
    startNs,
    endNs
  );

  const bySvc = new Map<string, Array<Record<string, unknown>>>();
  for (const r of rows) {
    const arr = bySvc.get(r.service) ?? [];
    const val = asNum(r.value);
    arr.push({
      timestamp: asNum(r.timestamp),
      value: val,
      p50: val,
      p95: val,
      p99: val,
      exemplar_trace_id: asStr(r.exemplar_trace_id) || undefined,
      exemplar_span_id: asStr(r.exemplar_span_id) || undefined,
    });
    bySvc.set(r.service, arr);
  }
  return {
    name,
    series: [...bySvc.entries()].map(([service, points]) => ({ service, points })),
  };
}

// --- SIEM Signals, MITRE, Entities, Rules, Replay, Cases ---

export function listSignals(
  sql: SqlAdapter,
  tenantId: string,
  opts: { status?: string; severity?: string; limit?: number }
): SecuritySignal[] {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (opts.status && opts.status !== 'all') {
    clauses.push('status = ?');
    params.push(opts.status);
  }
  if (opts.severity && opts.severity !== 'all') {
    clauses.push('LOWER(severity) = LOWER(?)');
    params.push(opts.severity);
  }
  params.push(Math.min(Math.max(opts.limit ?? 100, 1), 1000));
  return sql
    .exec(
      `SELECT * FROM security_signals WHERE ${clauses.join(' AND ')} ORDER BY timestamp DESC LIMIT ?`,
      ...params
    )
    .map((r) => ({
      id: asStr(r.id),
      tenant_id: asStr(r.tenant_id),
      timestamp: asNum(r.timestamp),
      rule_id: asStr(r.rule_id),
      rule_title: asStr(r.rule_title),
      severity: asStr(r.severity),
      dedup_key: asStr(r.dedup_key),
      status: asStr(r.status),
      mitre_tactics: safeJsonParse<string[]>(r.mitre_tactics, []),
      mitre_techniques: safeJsonParse<string[]>(r.mitre_techniques, []),
      entity_type: asStr(r.entity_type) || undefined,
      entity_id: asStr(r.entity_id) || undefined,
      summary: asStr(r.summary),
      matched_log_seqs: safeJsonParse<number[]>(r.matched_log_seqs, []),
      matched_trace_ids: safeJsonParse<string[]>(r.matched_trace_ids, []),
      attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
    }));
}

export function updateSignalStatus(
  sql: SqlAdapter,
  tenantId: string,
  id: string,
  statusRaw: string
): boolean {
  const status = statusRaw.trim().toLowerCase();
  if (!['open', 'triaging', 'benign', 'escalated'].includes(status)) {
    throw new Error('invalid signal status (expected open, triaging, benign, or escalated)');
  }
  const ex = sql.exec(`SELECT id FROM security_signals WHERE tenant_id = ? AND id = ?`, tenantId, id);
  if (ex.length === 0) return false;
  sql.exec(
    `UPDATE security_signals SET status = ? WHERE tenant_id = ? AND id = ?`,
    status,
    tenantId,
    id
  );
  if (status === 'benign') {
    const stories = sql.exec<{ id: string; signal_ids: string }>(
      `SELECT id, signal_ids FROM attack_stories WHERE tenant_id = ?`,
      tenantId
    );
    for (const st of stories) {
      const ids = safeJsonParse<string[]>(st.signal_ids, []);
      if (ids.includes(id)) {
        const nextIds = ids.filter((x) => x !== id);
        sql.exec(
          `UPDATE attack_stories SET signal_ids = ?, signal_count = ? WHERE tenant_id = ? AND id = ?`,
          JSON.stringify(nextIds),
          nextIds.length,
          tenantId,
          st.id
        );
      }
    }
  }
  return true;
}

export function getMITREMatrix(sql: SqlAdapter, tenantId: string): {
  tactics: Array<{
    id: string;
    name: string;
    techniques: Array<{ id: string; name: string; rule_count: number; active_signals: number }>;
  }>;
} {
  const sigs = listSignals(sql, tenantId, { limit: 1000 }).filter((s) => s.status !== 'benign');
  const rules = listSiemRules(sql, tenantId);
  const sigCountByTech = new Map<string, number>();
  for (const s of sigs) {
    for (const t of s.mitre_techniques ?? []) {
      sigCountByTech.set(t, (sigCountByTech.get(t) ?? 0) + 1);
    }
  }
  const ruleCountByTech = new Map<string, number>();
  for (const r of rules) {
    if (!r.enabled) continue;
    for (const t of r.mitre_techniques ?? []) {
      ruleCountByTech.set(t, (ruleCountByTech.get(t) ?? 0) + 1);
    }
  }

  const catalog = [
    {
      id: 'TA0001',
      name: 'Initial Access',
      techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application' }],
    },
    {
      id: 'TA0006',
      name: 'Credential Access',
      techniques: [
        { id: 'T1110', name: 'Brute Force' },
        { id: 'T1552', name: 'Unsecured Credentials' },
      ],
    },
    {
      id: 'TA0010',
      name: 'Exfiltration',
      techniques: [{ id: 'T1041', name: 'Exfiltration Over C2 Channel' }],
    },
    {
      id: 'TA0011',
      name: 'Command and Control',
      techniques: [{ id: 'T1071', name: 'Application Layer Protocol' }],
    },
    {
      id: 'TA0040',
      name: 'Impact',
      techniques: [{ id: 'T1499', name: 'Endpoint Denial of Service' }],
    },
  ];

  return {
    tactics: catalog.map((tac) => ({
      id: tac.id,
      name: tac.name,
      techniques: tac.techniques.map((tech) => ({
        id: tech.id,
        name: tech.name,
        rule_count: ruleCountByTech.get(tech.id) ?? 0,
        active_signals: sigCountByTech.get(tech.id) ?? 0,
      })),
    })),
  };
}

export function listEntities(sql: SqlAdapter, tenantId: string, limit = 50): EntityRisk[] {
  return sql
    .exec(
      `SELECT * FROM entity_risks WHERE tenant_id = ? ORDER BY score DESC, last_seen_ts DESC LIMIT ?`,
      tenantId,
      Math.min(Math.max(limit, 1), 500)
    )
    .map((r) => ({
      tenant_id: asStr(r.tenant_id),
      entity_type: asStr(r.entity_type),
      entity_id: asStr(r.entity_id),
      score: asNum(r.score),
      signal_count: asNum(r.signal_count),
      last_seen_ts: asNum(r.last_seen_ts),
      recent_rules: safeJsonParse<string[]>(r.recent_rules, []),
      updated_at: asNum(r.updated_at),
    }));
}

export function listSiemRules(sql: SqlAdapter, tenantId: string): SiemRule[] {
  const custom = sql
    .exec(`SELECT * FROM siem_rules WHERE tenant_id = ? ORDER BY updated_at DESC`, tenantId)
    .map((r) => ({
      id: asStr(r.id),
      title: asStr(r.title),
      level: asStr(r.level),
      enabled: asNum(r.enabled) === 1,
      builtin: false,
      type: asStr(r.rule_type) || 'stateless',
      mitre_tactics: safeJsonParse<string[]>(r.mitre_tactics, []),
      mitre_techniques: safeJsonParse<string[]>(r.mitre_techniques, []),
      yaml_body: asStr(r.yaml_body),
    }));
  const customIds = new Set(custom.map((c) => c.id));
  return [...BUILTIN_SIEM_RULES.filter((b) => !customIds.has(b.id)), ...custom];
}

export function saveSiemRule(
  sql: SqlAdapter,
  tenantId: string,
  yamlBody: string,
  enabled = true
): SiemRule {
  const trimmed = yamlBody.trim();
  if (!trimmed) throw new Error('yaml_body is required');
  const getYamlField = (key: string) => {
    const m = new RegExp(`^${key}:\\s*(.+)$`, 'mi').exec(trimmed);
    return m ? m[1].trim().replace(/^["']|["']$/g, '') : '';
  };
  const id = getYamlField('id') || `custom-${randomId().slice(0, 8)}`;
  const title = getYamlField('title') || id;
  const level = getYamlField('level') || 'medium';
  const ruleType = getYamlField('type') || 'stateless';
  const now = nowNs();

  sql.exec(
    `INSERT INTO siem_rules (id, tenant_id, title, level, enabled, rule_type, mitre_tactics, mitre_techniques, yaml_body, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, '[]', '[]', ?, ?)
     ON CONFLICT(tenant_id, id) DO UPDATE SET
       title = excluded.title,
       level = excluded.level,
       enabled = excluded.enabled,
       rule_type = excluded.rule_type,
       yaml_body = excluded.yaml_body,
       updated_at = excluded.updated_at`,
    id,
    tenantId,
    title,
    level,
    enabled ? 1 : 0,
    ruleType,
    trimmed,
    now
  );

  return { id, title, level, enabled, builtin: false, type: ruleType, yaml_body: trimmed };
}

export function replaySiemRule(
  yamlBody: string,
  logs: LogRecord[]
): { valid: boolean; matched_count: number; signals: SecuritySignal[]; diagnostics: string[] } {
  const trimmed = yamlBody.trim();
  if (!trimmed) {
    return { valid: false, matched_count: 0, signals: [], diagnostics: ['yaml_body is empty'] };
  }
  const titleMatch = /^title:\s*(.+)$/mi.exec(trimmed);
  const idMatch = /^id:\s*(.+)$/mi.exec(trimmed);
  const levelMatch = /^level:\s*(.+)$/mi.exec(trimmed);
  const hasDetection = /^detection:/mi.test(trimmed);
  const matchTerm = /contains:\s*(.+)$/mi.exec(trimmed)?.[1]?.trim().replace(/^["']|["']$/g, '');
  const signals: SecuritySignal[] = [];

  for (const log of logs) {
    const hit = hasDetection
      ? matchesSiemYamlDetection(trimmed, log)
      : matchTerm
        ? log.body.toLowerCase().includes(matchTerm.toLowerCase())
        : ['ERROR', 'FATAL', 'WARN'].includes((log.severity || '').toUpperCase());
    if (hit) {
      signals.push({
        id: randomId(),
        tenant_id: log.tenant_id || 'replay',
        timestamp: log.timestamp || nowNs(),
        rule_id: idMatch?.[1]?.trim() || 'replay-rule',
        rule_title: titleMatch?.[1]?.trim() || 'Replayed Rule',
        severity: (levelMatch?.[1]?.trim() || 'medium').toLowerCase(),
        dedup_key: `replay:${log.service}`,
        status: 'open',
        entity_type: 'service',
        entity_id: log.service,
        summary: log.body,
      });
    }
  }
  return { valid: true, matched_count: signals.length, signals, diagnostics: [] };
}

function rowToCase(r: Record<string, unknown>): CaseRecord {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    title: asStr(r.title),
    description: asStr(r.description) || undefined,
    severity: asStr(r.severity),
    status: asStr(r.status),
    assignee: asStr(r.assignee) || undefined,
    signal_ids: safeJsonParse<string[]>(r.signal_ids, []),
    log_seqs: safeJsonParse<number[]>(r.log_seqs, []),
    trace_ids: safeJsonParse<string[]>(r.trace_ids, []),
    ioc_tags: safeJsonParse<string[]>(r.ioc_tags, []),
    created_at: asNum(r.created_at),
    updated_at: asNum(r.updated_at),
  };
}

export function listCases(sql: SqlAdapter, tenantId: string): CaseRecord[] {
  return sql
    .exec(`SELECT * FROM cases WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 200`, tenantId)
    .map(rowToCase);
}

export function createCase(
  sql: SqlAdapter,
  tenantId: string,
  input: {
    title: string;
    description?: string;
    severity?: string;
    assignee?: string;
    signal_ids?: string[];
    trace_ids?: string[];
    ioc_tags?: string[];
  }
): CaseRecord {
  const title = input.title.trim();
  if (!title) throw new Error('case title is required');
  const now = nowNs();
  const rec: CaseRecord = {
    id: randomId(),
    tenant_id: tenantId,
    title,
    description: input.description?.trim() || undefined,
    severity: (input.severity || 'medium').trim().toLowerCase(),
    status: 'open',
    assignee: input.assignee?.trim() || undefined,
    signal_ids: input.signal_ids ?? [],
    log_seqs: [],
    trace_ids: input.trace_ids ?? [],
    ioc_tags: input.ioc_tags ?? [],
    created_at: now,
    updated_at: now,
  };
  sql.exec(
    `INSERT INTO cases (
      id, tenant_id, title, description, severity, status, assignee,
      signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)`,
    rec.id,
    tenantId,
    rec.title,
    rec.description ?? '',
    rec.severity,
    rec.status,
    rec.assignee ?? '',
    JSON.stringify(rec.signal_ids),
    JSON.stringify(rec.trace_ids),
    JSON.stringify(rec.ioc_tags),
    now,
    now
  );
  return rec;
}

export function getCaseDetail(
  sql: SqlAdapter,
  tenantId: string,
  id: string
): { case: CaseRecord; comments: CaseComment[] } | null {
  const row = sql.exec(`SELECT * FROM cases WHERE tenant_id = ? AND id = ?`, tenantId, id)[0];
  if (!row) return null;
  const comments = sql
    .exec(
      `SELECT * FROM case_comments WHERE tenant_id = ? AND case_id = ? ORDER BY created_at ASC`,
      tenantId,
      id
    )
    .map((c) => ({
      id: asStr(c.id),
      case_id: asStr(c.case_id),
      tenant_id: asStr(c.tenant_id),
      author: asStr(c.author),
      body: asStr(c.body),
      kind: asStr(c.kind) || undefined,
      created_at: asNum(c.created_at),
    }));
  return { case: rowToCase(row), comments };
}

export function updateCaseStatus(
  sql: SqlAdapter,
  tenantId: string,
  id: string,
  statusRaw: string
): boolean {
  const status = statusRaw.trim().toLowerCase();
  if (!['open', 'investigating', 'resolved', 'false_positive'].includes(status)) {
    throw new Error('invalid case status');
  }
  const ex = sql.exec(`SELECT id FROM cases WHERE tenant_id = ? AND id = ?`, tenantId, id);
  if (ex.length === 0) return false;
  sql.exec(
    `UPDATE cases SET status = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
    status,
    nowNs(),
    tenantId,
    id
  );
  return true;
}

export function addCaseComment(
  sql: SqlAdapter,
  tenantId: string,
  caseId: string,
  author: string,
  body: string
): CaseComment | null {
  const ex = sql.exec(`SELECT id FROM cases WHERE tenant_id = ? AND id = ?`, tenantId, caseId);
  if (ex.length === 0) return null;
  const trimmed = body.trim();
  if (!trimmed) throw new Error('comment body is required');
  const cmt: CaseComment = {
    id: randomId(),
    case_id: caseId,
    tenant_id: tenantId,
    author: author.trim() || 'operator',
    body: trimmed,
    created_at: nowNs(),
  };
  sql.exec(
    `INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
     VALUES (?, ?, ?, ?, ?, 'note', ?)`,
    cmt.id,
    caseId,
    tenantId,
    cmt.author,
    cmt.body,
    cmt.created_at
  );
  return cmt;
}

// --- Settings & Cleanup (5m Single-Use Confirm Token, Never Deletes audit_logs!) ---

export function loadTenantSettings(sql: SqlAdapter, tenantId: string): TenantSettings {
  const ten = sql.exec<{ name: string; quota_bytes: number }>(
    `SELECT name, quota_bytes FROM tenants WHERE id = ?`,
    tenantId
  )[0];
  const row = sql.exec(
    `SELECT * FROM tenant_settings WHERE tenant_id = ?`,
    tenantId
  )[0];

  const quota = Math.min(asNum(ten?.quota_bytes, PLATFORM_QUOTA_BYTES), PLATFORM_QUOTA_BYTES);
  return {
    tenant_id: tenantId,
    workspace_name: asStr(ten?.name) || 'Siembox Cloud',
    retention_logs_days: asNum(row?.retention_logs_days, 30),
    retention_spans_days: asNum(row?.retention_spans_days, 30),
    retention_metrics_days: asNum(row?.retention_metrics_days, 90),
    quota_bytes: quota,
    platform_quota_bytes: PLATFORM_QUOTA_BYTES,
    onboarding_completed: asNum(row?.onboarding_completed) === 1,
    updated_at: asNum(row?.updated_at),
  };
}

export function loadInstanceSettings(sql: SqlAdapter, blobs: BlobStorage): InstanceSettings {
  const row = sql.exec(`SELECT * FROM instance_settings WHERE id = 1`)[0];
  const backend = blobs.isR2Bound ? 'r2' : asStr(row?.storage_backend) || 'local';
  return {
    storage_backend: blobs.isR2Bound ? 'r2' : backend,
    r2_bound: blobs.isR2Bound,
    s3_endpoint: asStr(row?.s3_endpoint) || undefined,
    s3_region: asStr(row?.s3_region) || 'auto',
    s3_bucket: asStr(row?.s3_bucket) || (blobs.isR2Bound ? 'siembox-storage' : undefined),
    s3_prefix: asStr(row?.s3_prefix) || undefined,
    has_s3_credentials: asNum(row?.has_s3_credentials) === 1,
    s3_path_style: asNum(row?.s3_path_style, 1) === 1,
    object_cache_bytes: asNum(row?.object_cache_bytes, 64 * 1024 * 1024),
    updated_at: asNum(row?.updated_at),
  };
}

export function getSettingsResponse(
  sql: SqlAdapter,
  blobs: BlobStorage,
  principal: Principal
): SettingsResponse {
  const ts = loadTenantSettings(sql, principal.tenant_id);
  const is = loadInstanceSettings(sql, blobs);
  return {
    tenant_settings: ts,
    instance_settings: is,
    can_manage_storage: canManageOwners(principal),
    active_backend: blobs.activeBackend,
    storage_backend: blobs.activeBackend,
    r2_bound: blobs.isR2Bound,
  };
}

export async function patchSettings(
  sql: SqlAdapter,
  blobs: BlobStorage,
  vault: SecretVault,
  principal: Principal,
  body: Record<string, unknown>,
  allowPrivateUrls = false
): Promise<{ response: Record<string, unknown>; status: number; error?: string }> {
  const ts = loadTenantSettings(sql, principal.tenant_id);
  const is = loadInstanceSettings(sql, blobs);
  let quotaClamped = false;
  const now = nowNs();

  const validateDays = (field: string, v: unknown): number | undefined => {
    if (v === undefined) return undefined;
    const n = asNum(v, -1);
    if (!Number.isInteger(n) || n < 1 || n > 3650) {
      throw new Error(`${field} must be between 1 and 3650`);
    }
    return n;
  };

  try {
    // Phase 1: Validate and authorize ALL fields before mutating any database rows.
    const lDays = validateDays('retention_logs_days', body.retention_logs_days);
    const sDays = validateDays('retention_spans_days', body.retention_spans_days);
    const mDays = validateDays('retention_metrics_days', body.retention_metrics_days);
    if (lDays !== undefined) ts.retention_logs_days = lDays;
    if (sDays !== undefined) ts.retention_spans_days = sDays;
    if (mDays !== undefined) ts.retention_metrics_days = mDays;

    let pendingQuotaBytes: number | undefined;
    if (body.quota_bytes !== undefined) {
      let q = asNum(body.quota_bytes, -1);
      if (q <= 0) throw new Error('quota_bytes must be > 0');
      if (q > PLATFORM_QUOTA_BYTES) {
        q = PLATFORM_QUOTA_BYTES;
        quotaClamped = true;
      }
      ts.quota_bytes = q;
      pendingQuotaBytes = q;
    }

    let pendingWorkspaceName: string | undefined;
    if (typeof body.workspace_name === 'string' && body.workspace_name.trim()) {
      ts.workspace_name = body.workspace_name.trim();
      pendingWorkspaceName = ts.workspace_name;
    }
    if (typeof body.onboarding_completed === 'boolean') {
      ts.onboarding_completed = body.onboarding_completed;
    }

    const storageKeys = [
      'storage_backend',
      's3_endpoint',
      's3_region',
      's3_bucket',
      's3_prefix',
      's3_access_key',
      's3_secret_key',
      's3_session_token',
      's3_path_style',
      'object_cache_bytes',
    ];
    const hasStoragePatch = storageKeys.some((k) => body[k] !== undefined);
    let s3CredsEnc = '';
    if (hasStoragePatch) {
      if (!canManageOwners(principal)) {
        return {
          status: 403,
          error: 'instance storage switchover requires single-org owner role',
          response: {},
        };
      }
      if (typeof body.storage_backend === 'string') {
        const b = body.storage_backend.trim().toLowerCase();
        if (!['local', 's3', 'r2'].includes(b)) {
          throw new Error('storage_backend must be local, s3, or r2');
        }
        is.storage_backend = b;
      }
      if (typeof body.s3_endpoint === 'string') {
        const ep = body.s3_endpoint.trim();
        if (ep) validateBaseURL(ep, allowPrivateUrls);
        is.s3_endpoint = ep;
      }
      if (typeof body.s3_region === 'string') is.s3_region = body.s3_region.trim();
      if (typeof body.s3_bucket === 'string') is.s3_bucket = body.s3_bucket.trim();
      if (typeof body.s3_prefix === 'string') is.s3_prefix = body.s3_prefix.trim();
      if (typeof body.s3_path_style === 'boolean') is.s3_path_style = body.s3_path_style;
      if (body.object_cache_bytes !== undefined && asNum(body.object_cache_bytes) > 0) {
        is.object_cache_bytes = asNum(body.object_cache_bytes);
      }
      if (
        typeof body.s3_access_key === 'string' &&
        body.s3_access_key.trim() &&
        typeof body.s3_secret_key === 'string' &&
        body.s3_secret_key.trim()
      ) {
        const credsPayload: Record<string, string> = {
          access_key: body.s3_access_key.trim(),
          secret_key: body.s3_secret_key.trim(),
        };
        if (typeof body.s3_session_token === 'string' && body.s3_session_token.trim()) {
          credsPayload.session_token = body.s3_session_token.trim();
        }
        s3CredsEnc = await vault.encryptJSON(credsPayload);
        is.has_s3_credentials = true;
      }
    }

    // Phase 2: All validation and authorization succeeded — commit writes atomically.
    if (pendingQuotaBytes !== undefined) {
      sql.exec(`UPDATE tenants SET quota_bytes = ? WHERE id = ?`, pendingQuotaBytes, principal.tenant_id);
    }
    if (pendingWorkspaceName !== undefined) {
      sql.exec(`UPDATE tenants SET name = ? WHERE id = ?`, pendingWorkspaceName, principal.tenant_id);
    }
    if (hasStoragePatch) {
      sql.exec(
        `INSERT INTO instance_settings (
          id, storage_backend, s3_endpoint, s3_region, s3_bucket, s3_prefix,
          s3_creds_enc, has_s3_credentials, s3_path_style, object_cache_bytes, updated_at
        ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          storage_backend = excluded.storage_backend,
          s3_endpoint = excluded.s3_endpoint,
          s3_region = excluded.s3_region,
          s3_bucket = excluded.s3_bucket,
          s3_prefix = excluded.s3_prefix,
          s3_creds_enc = CASE WHEN excluded.s3_creds_enc != '' THEN excluded.s3_creds_enc ELSE instance_settings.s3_creds_enc END,
          has_s3_credentials = CASE WHEN excluded.has_s3_credentials = 1 THEN 1 ELSE instance_settings.has_s3_credentials END,
          s3_path_style = excluded.s3_path_style,
          object_cache_bytes = excluded.object_cache_bytes,
          updated_at = excluded.updated_at`,
        is.storage_backend,
        is.s3_endpoint ?? '',
        is.s3_region ?? 'auto',
        is.s3_bucket ?? '',
        is.s3_prefix ?? '',
        s3CredsEnc,
        is.has_s3_credentials ? 1 : 0,
        is.s3_path_style ? 1 : 0,
        is.object_cache_bytes,
        now
      );
    }

    sql.exec(
      `INSERT INTO tenant_settings (
        tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
        onboarding_completed, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id) DO UPDATE SET
        retention_logs_days = excluded.retention_logs_days,
        retention_spans_days = excluded.retention_spans_days,
        retention_metrics_days = excluded.retention_metrics_days,
        onboarding_completed = excluded.onboarding_completed,
        updated_at = excluded.updated_at`,
      principal.tenant_id,
      ts.retention_logs_days,
      ts.retention_spans_days,
      ts.retention_metrics_days,
      ts.onboarding_completed ? 1 : 0,
      now
    );

    const updated = getSettingsResponse(sql, blobs, principal);
    return {
      status: 200,
      response: { ...updated, quota_clamped: quotaClamped },
    };
  } catch (e) {
    return { status: 400, error: (e as Error).message, response: {} };
  }
}

export async function runTenantCleanup(
  sql: SqlAdapter,
  blobs: BlobStorage,
  tenantId: string,
  actorId: string,
  dryRun: boolean,
  confirmToken?: string
): Promise<CleanupResult> {
  const now = nowNs();
  const ts = loadTenantSettings(sql, tenantId);
  const logsCutoff = now - ts.retention_logs_days * 86_400 * 1e9;
  const spansCutoff = now - ts.retention_spans_days * 86_400 * 1e9;
  const metricsCutoff = now - ts.retention_metrics_days * 86_400 * 1e9;

  const expiredLogs = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM logs WHERE tenant_id = ? AND timestamp < ?`,
      tenantId,
      logsCutoff
    )[0]?.c
  );
  const expiredSpans = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM spans WHERE tenant_id = ? AND timestamp < ?`,
      tenantId,
      spansCutoff
    )[0]?.c
  );
  const expiredMetrics = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM metrics WHERE tenant_id = ? AND timestamp < ?`,
      tenantId,
      metricsCutoff
    )[0]?.c
  );
  const expiredSessions = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM sessions WHERE tenant_id = ? AND expires_at < ?`,
      tenantId,
      now
    )[0]?.c
  );
  const expiredClosedStories = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM attack_stories WHERE tenant_id = ? AND status IN ('contained', 'false_positive') AND last_seen_ts < ?`,
      tenantId,
      logsCutoff
    )[0]?.c
  );
  const expiredWaf = asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM waf_hourly_stats WHERE tenant_id = ? AND hour_ts < ?`,
      tenantId,
      logsCutoff
    )[0]?.c
  );
  const expiredBlobs = sql.exec<{ cnt: number; sz: number }>(
    `SELECT COUNT(*) AS cnt, COALESCE(SUM(stored_bytes), 0) AS sz FROM blob_store WHERE tenant_id = ? AND created_at < ?`,
    tenantId,
    logsCutoff
  )[0];

  const expiredSegments = expiredLogs + expiredSpans + expiredMetrics + asNum(expiredBlobs?.cnt);
  const reclaimableBytes =
    asNum(expiredBlobs?.sz) + expiredLogs * 256 + expiredSpans * 320 + expiredMetrics * 128;

  const planHash = await sha256Hex(
    `${tenantId}:${expiredSegments}:${expiredSessions}:${expiredClosedStories}:${expiredWaf}`
  );

  const plan: CleanupPlan = {
    tenant_id: tenantId,
    expired_segments: expiredSegments,
    reclaimable_bytes: reclaimableBytes,
    l0_compactable_segments: 0,
    expired_containers: 0,
    expired_waf_stats: expiredWaf,
    expired_closed_stories: expiredClosedStories,
    expired_sessions: expiredSessions,
    audit_logs_preserved: true,
    plan_hash: planHash,
  };

  if (dryRun) {
    sql.exec(`DELETE FROM cleanup_tokens WHERE expires_at < ?`, now);
    const plainTok = randomToken('sbx_cfm_', 20);
    const tokHash = await sha256Hex(plainTok);
    const expiresAt = now + 5 * 60 * 1e9; // 5 minutes
    sql.exec(
      `INSERT INTO cleanup_tokens (token_hash, tenant_id, actor_id, plan_hash, expires_at, used_at)
       VALUES (?, ?, ?, ?, ?, 0)`,
      tokHash,
      tenantId,
      actorId,
      planHash,
      expiresAt
    );
    plan.confirm_token = plainTok;
    plan.confirm_expires_at = expiresAt;
    return {
      dry_run: true,
      plan,
      deleted_segments: 0,
      compacted_segments: 0,
      freed_bytes: 0,
      pruned_containers: 0,
      pruned_waf_stats: 0,
      pruned_closed_stories: 0,
      pruned_sessions: 0,
      audit_logs_preserved: true,
    };
  }

  // Validate single-use 5m confirm_token bound to tenant + actor + plan_hash
  sql.exec(`DELETE FROM cleanup_tokens WHERE expires_at < ?`, now);
  const cleanTok = (confirmToken ?? '').trim();
  if (!cleanTok) {
    throw new Error('confirm_token from a recent dry_run is required to execute cleanup');
  }
  const tokHash = await sha256Hex(cleanTok);
  const tokRow = sql.exec<{
    tenant_id: string;
    actor_id: string;
    plan_hash: string;
    expires_at: number;
    used_at: number;
  }>(
    `SELECT tenant_id, actor_id, plan_hash, expires_at, used_at FROM cleanup_tokens WHERE token_hash = ?`,
    tokHash
  )[0];
  if (
    !tokRow ||
    tokRow.tenant_id !== tenantId ||
    tokRow.actor_id !== actorId ||
    tokRow.plan_hash !== planHash ||
    asNum(tokRow.used_at) > 0 ||
    asNum(tokRow.expires_at) < now
  ) {
    throw new Error('invalid, expired, stale, or already-used cleanup confirm_token');
  }

  // Mark token used immediately (single-use!)
  sql.exec(`UPDATE cleanup_tokens SET used_at = ? WHERE token_hash = ?`, now, tokHash);

  // Execute retention pruning — NEVER touches audit_logs!
  sql.exec(`DELETE FROM logs WHERE tenant_id = ? AND timestamp < ?`, tenantId, logsCutoff);
  sql.exec(`DELETE FROM spans WHERE tenant_id = ? AND timestamp < ?`, tenantId, spansCutoff);
  sql.exec(`DELETE FROM metrics WHERE tenant_id = ? AND timestamp < ?`, tenantId, metricsCutoff);
  sql.exec(`DELETE FROM sessions WHERE tenant_id = ? AND expires_at < ?`, tenantId, now);
  sql.exec(
    `DELETE FROM attack_stories WHERE tenant_id = ? AND status IN ('contained', 'false_positive') AND last_seen_ts < ?`,
    tenantId,
    logsCutoff
  );
  sql.exec(
    `DELETE FROM waf_hourly_stats WHERE tenant_id = ? AND hour_ts < ?`,
    tenantId,
    logsCutoff
  );
  const blobDel = await blobs.deleteExpiredBlobs(tenantId, undefined, logsCutoff);

  return {
    dry_run: false,
    plan,
    deleted_segments: expiredLogs + expiredSpans + expiredMetrics + blobDel.deleted_count,
    compacted_segments: 0,
    freed_bytes: blobDel.freed_bytes + expiredLogs * 256 + expiredSpans * 320 + expiredMetrics * 128,
    pruned_containers: 0,
    pruned_waf_stats: expiredWaf,
    pruned_closed_stories: expiredClosedStories,
    pruned_sessions: expiredSessions,
    audit_logs_preserved: true,
  };
}

// --- Users & 5-Role RBAC Management ---

function rowToUser(r: Record<string, unknown>): UserRecord {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    email: asStr(r.email),
    role: (normalizeRole(asStr(r.role)) || 'viewer') as UserRecord['role'],
    created_at: asNum(r.created_at),
    disabled_at: asNum(r.disabled_at) || undefined,
    last_login_at: asNum(r.last_login_at) || undefined,
  };
}

export function listUsers(sql: SqlAdapter, tenantId: string): UserRecord[] {
  return sql
    .exec(`SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at ASC`, tenantId)
    .map(rowToUser);
}

export function countActiveOwners(sql: SqlAdapter, tenantId: string): number {
  return asNum(
    sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM users WHERE tenant_id = ? AND LOWER(role) = 'owner' AND disabled_at = 0`,
      tenantId
    )[0]?.c
  );
}

export async function createUserAccount(
  sql: SqlAdapter,
  principal: Principal,
  input: { email: string; password: string; role?: string }
): Promise<{ status: number; user?: UserRecord; error?: string }> {
  const email = input.email.trim().toLowerCase();
  if (!email || !email.includes('@')) return { status: 400, error: 'valid email is required' };
  const role = input.role ? normalizeRole(input.role) : 'viewer';
  if (!validRole(role)) {
    return {
      status: 400,
      error: 'invalid role (expected owner, admin, operator, analyst, or viewer)',
    };
  }
  if (isPrivilegedRole(role) && !canManageOwners(principal)) {
    return { status: 403, error: 'owner role required to create owner or admin accounts' };
  }
  const dup = sql.exec(
    `SELECT id FROM users WHERE tenant_id = ? AND LOWER(email) = LOWER(?)`,
    principal.tenant_id,
    email
  );
  if (dup.length > 0) return { status: 400, error: 'user email already exists' };

  let hash: string;
  try {
    hash = await hashPasswordPBKDF2(input.password);
  } catch (e) {
    return { status: 400, error: (e as Error).message };
  }

  const now = nowNs();
  const id = randomId();
  sql.exec(
    `INSERT INTO users (id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, 0)`,
    id,
    principal.tenant_id,
    email,
    hash,
    role,
    now
  );
  return {
    status: 201,
    user: { id, tenant_id: principal.tenant_id, email, role, created_at: now },
  };
}

export async function updateUserAccount(
  sql: SqlAdapter,
  principal: Principal,
  userId: string,
  input: { role?: string; disabled?: boolean; password?: string }
): Promise<{ status: number; user?: UserRecord; before?: Record<string, unknown>; error?: string }> {
  const row = sql.exec(
    `SELECT * FROM users WHERE tenant_id = ? AND id = ?`,
    principal.tenant_id,
    userId
  )[0];
  if (!row) return { status: 404, error: 'user not found' };
  const target = rowToUser(row);

  let newRole = target.role;
  if (input.role && input.role.trim()) {
    const norm = normalizeRole(input.role);
    if (!validRole(norm)) {
      return {
        status: 400,
        error: 'invalid role (expected owner, admin, operator, analyst, or viewer)',
      };
    }
    newRole = norm;
  }

  if ((isPrivilegedRole(target.role) || isPrivilegedRole(newRole)) && !canManageOwners(principal)) {
    return { status: 403, error: 'owner role required to manage owner or admin accounts' };
  }

  let newDisabledAt = target.disabled_at ?? 0;
  if (typeof input.disabled === 'boolean') {
    newDisabledAt = input.disabled ? newDisabledAt || nowNs() : 0;
  }

  // Last-active-owner safeguard (409 Conflict)
  if (target.role === 'owner' && !target.disabled_at) {
    if (newRole !== 'owner' || newDisabledAt > 0) {
      if (countActiveOwners(sql, principal.tenant_id) <= 1) {
        return { status: 409, error: 'cannot demote or disable the last active owner' };
      }
    }
  }

  let newHash = '';
  if (input.password && input.password.trim()) {
    try {
      newHash = await hashPasswordPBKDF2(input.password);
    } catch (e) {
      return { status: 400, error: (e as Error).message };
    }
  }

  sql.exec(
    `UPDATE users SET role = ?, disabled_at = ? WHERE tenant_id = ? AND id = ?`,
    newRole,
    newDisabledAt,
    principal.tenant_id,
    userId
  );
  if (newHash) {
    sql.exec(
      `UPDATE users SET password_hash = ? WHERE tenant_id = ? AND id = ?`,
      newHash,
      principal.tenant_id,
      userId
    );
  }
  if (newHash || newDisabledAt > 0) {
    sql.exec(`DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, principal.tenant_id, userId);
  }

  const updated = rowToUser(
    sql.exec(`SELECT * FROM users WHERE tenant_id = ? AND id = ?`, principal.tenant_id, userId)[0]
  );
  return {
    status: 200,
    user: updated,
    before: { email: target.email, role: target.role, disabled_at: target.disabled_at ?? 0 },
  };
}

export function deleteUserAccount(
  sql: SqlAdapter,
  principal: Principal,
  userId: string
): { status: number; target?: UserRecord; error?: string } {
  const row = sql.exec(
    `SELECT * FROM users WHERE tenant_id = ? AND id = ?`,
    principal.tenant_id,
    userId
  )[0];
  if (!row) return { status: 404, error: 'user not found' };
  const target = rowToUser(row);

  if (isPrivilegedRole(target.role) && !canManageOwners(principal)) {
    return { status: 403, error: 'owner role required to delete owner or admin accounts' };
  }
  if (target.role === 'owner' && !target.disabled_at) {
    if (countActiveOwners(sql, principal.tenant_id) <= 1) {
      return { status: 409, error: 'cannot delete the last active owner' };
    }
  }
  sql.exec(`DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, principal.tenant_id, userId);
  sql.exec(`DELETE FROM users WHERE tenant_id = ? AND id = ?`, principal.tenant_id, userId);
  return { status: 200, target };
}

// --- Scoped API & AI Agent Keys ---

function prefixForScope(scope: KeyScope): string {
  switch (scope) {
    case 'admin':
      return 'sbx_adm_';
    case 'ingest':
      return 'sbx_ing_';
    case 'query':
      return 'sbx_qry_';
    case 'agent':
      return 'sbx_agt_';
    case 'readonly_demo':
      return 'sbx_dem_';
  }
}

export function rowToAPIKey(r: Record<string, unknown>): APIKeyRecord {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    name: asStr(r.name),
    prefix: asStr(r.prefix),
    scope: asStr(r.scope) as KeyScope,
    agent_name: asStr(r.agent_name) || undefined,
    agent_permissions: asStr(r.agent_permissions) || undefined,
    expires_at: asNum(r.expires_at) || undefined,
    rate_limit_rpm: asNum(r.rate_limit_rpm) || undefined,
    created_by_user_id: asStr(r.created_by_user_id) || undefined,
    created_at: asNum(r.created_at),
    revoked_at: asNum(r.revoked_at) || undefined,
    last_used_at: asNum(r.last_used_at) || undefined,
  };
}

export function listAPIKeys(sql: SqlAdapter, tenantId: string): APIKeyRecord[] {
  return sql
    .exec(`SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC`, tenantId)
    .map(rowToAPIKey);
}

export async function createAPIKey(
  sql: SqlAdapter,
  principal: Principal,
  input: {
    name: string;
    scope: string;
    agent_name?: string;
    agent_permissions?: string;
    expires_at?: number;
    expires_in_days?: number;
    rate_limit_rpm?: number;
  }
): Promise<{ status: number; plain_key?: string; record?: APIKeyRecord; error?: string }> {
  const scope = input.scope.trim().toLowerCase() as KeyScope;
  if (!['ingest', 'query', 'admin', 'agent'].includes(scope)) {
    return { status: 400, error: 'invalid key scope (expected ingest, query, admin, or agent)' };
  }
  if (scope === 'admin' && !canManageOwners(principal)) {
    return { status: 403, error: 'owner role required to mint admin keys' };
  }
  if ((input.expires_at ?? 0) < 0 || (input.expires_in_days ?? 0) < 0) {
    return { status: 400, error: 'expires_at and expires_in_days must not be negative' };
  }
  const now = nowNs();
  let expiresAt = input.expires_at ?? 0;
  if (!expiresAt && (input.expires_in_days ?? 0) > 0) {
    expiresAt = now + input.expires_in_days! * 86_400 * 1e9;
  }

  const plainKey = randomToken(prefixForScope(scope), 24);
  const keyHash = await sha256Hex(plainKey);
  const prefix = plainKey.slice(0, 16);
  const id = randomId();
  const agentName = scope === 'agent' ? (input.agent_name?.trim() || input.name.trim() || 'ai-agent') : '';
  const agentPerm = scope === 'agent' ? normalizeAgentPermissions(input.agent_permissions) : '';
  const rpm = scope === 'agent' ? Math.max(1, input.rate_limit_rpm ?? 120) : 0;

  sql.exec(
    `INSERT INTO api_keys (
      id, tenant_id, name, key_hash, prefix, scope, agent_name, agent_permissions,
      expires_at, rate_limit_rpm, created_by_user_id, bootstrap_owner, created_at, revoked_at, last_used_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 0)`,
    id,
    principal.tenant_id,
    input.name.trim() || `${scope}-key`,
    keyHash,
    prefix,
    scope,
    agentName,
    agentPerm,
    expiresAt,
    rpm,
    principal.user_id ?? '',
    now
  );

  return {
    status: 201,
    plain_key: plainKey,
    record: {
      id,
      tenant_id: principal.tenant_id,
      name: input.name.trim() || `${scope}-key`,
      prefix,
      scope,
      agent_name: agentName || undefined,
      agent_permissions: agentPerm || undefined,
      expires_at: expiresAt || undefined,
      rate_limit_rpm: rpm || undefined,
      created_by_user_id: principal.user_id,
      created_at: now,
    },
  };
}

export function revokeAPIKey(
  sql: SqlAdapter,
  principal: Principal,
  id: string
): { status: number; target?: APIKeyRecord; error?: string } {
  const row = sql.exec(
    `SELECT * FROM api_keys WHERE tenant_id = ? AND id = ?`,
    principal.tenant_id,
    id
  )[0];
  if (!row) return { status: 404, error: 'api key not found' };
  const target = rowToAPIKey(row);
  if (target.scope === 'admin' && !canManageOwners(principal)) {
    return { status: 403, error: 'owner role required to revoke admin keys' };
  }
  sql.exec(
    `UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND id = ?`,
    nowNs(),
    principal.tenant_id,
    id
  );
  return { status: 200, target };
}

// --- Outbound Alert Webhooks ---

function maskWebhookURL(provider: string, raw: string): string {
  try {
    const u = new URL(raw);
    if (provider === 'slack' || provider === 'discord') {
      const segs = u.pathname.split('/');
      if (segs.length > 2) segs[segs.length - 1] = '***';
      return `${u.origin}${segs.join('/')}`;
    }
    return `${u.origin}${u.pathname}`;
  } catch {
    return raw;
  }
}

export async function listWebhooks(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string
): Promise<AlertWebhook[]> {
  const rows = sql.exec(
    `SELECT * FROM alert_webhooks WHERE tenant_id = ? ORDER BY created_at DESC`,
    tenantId
  );
  const out: AlertWebhook[] = [];
  for (const r of rows) {
    const provider = asStr(r.provider);
    let decryptedUrl = '';
    try {
      decryptedUrl = await vault.decrypt(asStr(r.url));
    } catch {
      decryptedUrl = '';
    }
    out.push({
      id: asStr(r.id),
      tenant_id: asStr(r.tenant_id),
      name: asStr(r.name),
      provider,
      url: decryptedUrl ? maskWebhookURL(provider, decryptedUrl) : '[encrypted]',
      has_secret: asNum(r.has_secret) === 1,
      min_severity: asStr(r.min_severity),
      events: safeJsonParse<string[]>(r.events_json, []),
      enabled: asNum(r.enabled) === 1,
      last_status_code: asNum(r.last_status_code) || undefined,
      last_error: asStr(r.last_error) || undefined,
      last_sent_ts: asNum(r.last_sent_ts) || undefined,
      created_at: asNum(r.created_at),
    });
  }
  return out;
}

export async function createWebhook(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  input: {
    name: string;
    provider?: string;
    url: string;
    secret?: string;
    min_severity?: string;
    events?: string[];
    enabled?: boolean;
  },
  allowPrivate = false
): Promise<AlertWebhook> {
  const url = input.url.trim();
  if (!url) throw new Error('webhook url is required');
  validateBaseURL(url, allowPrivate);
  const provider = (input.provider || 'generic').trim().toLowerCase();
  const id = randomId();
  const now = nowNs();
  const urlEnc = await vault.encrypt(url);
  const secretEnc = input.secret?.trim() ? await vault.encrypt(input.secret.trim()) : '';
  const hasSecret = Boolean(secretEnc);
  const events = input.events?.length ? input.events : ['story', 'signal', 'scan_gate'];
  const minSev = (input.min_severity || 'high').trim().toLowerCase();
  const enabled = input.enabled !== undefined ? input.enabled : true;

  sql.exec(
    `INSERT INTO alert_webhooks (
      id, tenant_id, name, provider, url, secret_enc, has_secret, min_severity,
      events_json, enabled, last_status_code, last_error, last_sent_ts, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', 0, ?)`,
    id,
    tenantId,
    input.name.trim() || `${provider}-webhook`,
    provider,
    urlEnc,
    secretEnc,
    hasSecret ? 1 : 0,
    minSev,
    JSON.stringify(events),
    enabled ? 1 : 0,
    now
  );

  return {
    id,
    tenant_id: tenantId,
    name: input.name.trim() || `${provider}-webhook`,
    provider,
    url: maskWebhookURL(provider, url),
    has_secret: hasSecret,
    min_severity: minSev,
    events,
    enabled,
    created_at: now,
  };
}

export function deleteWebhook(sql: SqlAdapter, tenantId: string, id: string): boolean {
  const ex = sql.exec(`SELECT id FROM alert_webhooks WHERE tenant_id = ? AND id = ?`, tenantId, id);
  if (ex.length === 0) return false;
  sql.exec(`DELETE FROM alert_webhooks WHERE tenant_id = ? AND id = ?`, tenantId, id);
  return true;
}

async function deliverWebhookRequest(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  row: Record<string, unknown>,
  payload: Record<string, unknown>,
  fetchImpl: typeof fetch,
  allowPrivate: boolean
): Promise<{ ok: boolean; status_code: number; error?: string }> {
  const id = asStr(row.id);
  const provider = asStr(row.provider);
  try {
    const targetUrl = await vault.decrypt(asStr(row.url));
    if (!targetUrl) throw new Error('webhook url is empty');
    validateBaseURL(targetUrl, allowPrivate);
    const secret = asStr(row.secret_enc) ? await vault.decrypt(asStr(row.secret_enc)) : '';
    const outgoing =
      provider === 'slack' || provider === 'discord'
        ? {
            ...payload,
            text: `[${asStr(payload.severity).toUpperCase() || 'ALERT'}] ${asStr(payload.title)}`,
          }
        : payload;
    const bodyStr = JSON.stringify(outgoing);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'User-Agent': 'siembox-edge/3.2.0',
    };
    if (secret) {
      headers['X-Siembox-Signature'] = await computeWebhookSignature(secret, bodyStr);
    }
    const signal =
      typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(8000)
        : undefined;
    const resp = await fetchImpl(targetUrl, {
      method: 'POST',
      redirect: 'manual',
      signal,
      headers,
      body: bodyStr,
    });
    await resp.body?.cancel().catch(() => {});
    const ok = resp.status >= 200 && resp.status < 300;
    const errText = ok ? '' : `HTTP ${resp.status}`;
    sql.exec(
      `UPDATE alert_webhooks SET last_status_code = ?, last_error = ?, last_sent_ts = ?
       WHERE tenant_id = ? AND id = ?`,
      resp.status,
      errText,
      nowNs(),
      tenantId,
      id
    );
    return { ok, status_code: resp.status, error: errText || undefined };
  } catch (e) {
    const errText = (e as Error).message;
    sql.exec(
      `UPDATE alert_webhooks SET last_status_code = 0, last_error = ?, last_sent_ts = ?
       WHERE tenant_id = ? AND id = ?`,
      errText,
      nowNs(),
      tenantId,
      id
    );
    return { ok: false, status_code: 0, error: errText };
  }
}

export async function dispatchMatchingWebhooks(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  eventType: string,
  severity: string,
  payload: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
  allowPrivate = false
): Promise<number> {
  const rows = sql.exec(
    `SELECT * FROM alert_webhooks WHERE tenant_id = ? AND enabled = 1`,
    tenantId
  );
  if (rows.length === 0) return 0;
  let sent = 0;
  for (const row of rows) {
    const events = safeJsonParse<string[]>(row.events_json, []);
    if (events.length > 0 && !events.includes(eventType)) continue;
    const minSev = asStr(row.min_severity || 'high');
    if (siemSeverityRank(severity) < siemSeverityRank(minSev)) continue;
    await deliverWebhookRequest(sql, vault, tenantId, row, payload, fetchImpl, allowPrivate);
    sent++;
  }
  return sent;
}

export async function testWebhook(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
  allowPrivate = false
): Promise<{ found: boolean; ok: boolean; status_code: number; error?: string }> {
  const row = sql.exec(
    `SELECT * FROM alert_webhooks WHERE tenant_id = ? AND id = ?`,
    tenantId,
    id
  )[0];
  if (!row) return { found: false, ok: false, status_code: 404 };
  const res = await deliverWebhookRequest(
    sql,
    vault,
    tenantId,
    row,
    {
      event: 'test',
      title: 'Siembox Edge Test Sitrep',
      severity: 'high',
      tenant: tenantId,
      sent_at: new Date().toISOString(),
    },
    fetchImpl,
    allowPrivate
  );
  return { found: true, ...res };
}
