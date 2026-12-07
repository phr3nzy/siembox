import { randomId } from './crypto';
import {
  extractHostFromEndpoint,
  listScanFindings,
  matchAssetMapping,
  severityRank,
} from './scans';
import {
  asNum,
  asStr,
  firstNonEmpty,
  nowNs,
  safeJsonParse,
  type AssetMapping,
  type AttackStory,
  type CaseRecord,
  type CommandAssetDossier,
  type CommandGraphEdge,
  type CommandGraphNode,
  type CommandGraphResponse,
  type CommandSitrepResponse,
  type CommandSitrepSummary,
  type CommandTraceSummary,
  type DriftVerdict,
  type ObservedDestination,
  type ObservedTLSIssuer,
  type RuntimeAsset,
  type ScanFinding,
  type SecuritySignal,
  type SqlAdapter,
  type StoryEvent,
  type TenantBaseline,
  type ToxicCombination,
  type ToxicFactor,
} from './types';

function parseCommandRange(raw?: string | null): { label: '1h' | '24h' | '7d'; durNs: number } {
  const s = (raw ?? '').trim().toLowerCase();
  if (s === '1h') return { label: '1h', durNs: 3600 * 1e9 };
  if (s === '7d') return { label: '7d', durNs: 7 * 24 * 3600 * 1e9 };
  return { label: '24h', durNs: 24 * 3600 * 1e9 };
}

function isDatastoreName(name: string): boolean {
  const ln = name.toLowerCase();
  return (
    ln.includes('postgres') ||
    ln.includes('redis') ||
    ln.endsWith('-db') ||
    ln.endsWith('-cache') ||
    ln.startsWith('rds-') ||
    ln.includes('sqlite') ||
    ln.includes('r2-')
  );
}

function rowToRuntimeAsset(r: Record<string, unknown>): RuntimeAsset {
  return {
    tenant_id: asStr(r.tenant_id),
    asset_type: asStr(r.asset_type),
    asset_id: asStr(r.asset_id),
    service: asStr(r.service) || undefined,
    environment: asStr(r.environment) || undefined,
    host: asStr(r.host) || undefined,
    region: asStr(r.region) || undefined,
    cloud_account: asStr(r.cloud_account) || undefined,
    container_id: asStr(r.container_id) || undefined,
    ecs_task_arn: asStr(r.ecs_task_arn) || undefined,
    image_name: asStr(r.image_name) || undefined,
    image_digest: asStr(r.image_digest) || undefined,
    commit_sha: asStr(r.commit_sha) || undefined,
    version: asStr(r.version) || undefined,
    internet_facing: asNum(r.internet_facing) === 1,
    observed_hosts: safeJsonParse<string[]>(r.observed_hosts, []),
    observed_egress: safeJsonParse<ObservedDestination[]>(r.observed_egress, []),
    observed_tls_issuers: safeJsonParse<ObservedTLSIssuer[]>(r.observed_tls_issuers, []),
    first_seen_ts: asNum(r.first_seen_ts),
    last_seen_ts: asNum(r.last_seen_ts),
    attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
  };
}

function rowToStory(r: Record<string, unknown>): AttackStory {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    cluster_key: asStr(r.cluster_key),
    title: asStr(r.title),
    severity: asStr(r.severity),
    status: asStr(r.status),
    suppressed_until: asNum(r.suppressed_until) || undefined,
    primary_actor: asStr(r.primary_actor) || undefined,
    affected_services: safeJsonParse<string[]>(r.affected_services, []),
    affected_assets: safeJsonParse<string[]>(r.affected_assets, []),
    mitre_tactics: safeJsonParse<string[]>(r.mitre_tactics, []),
    mitre_techniques: safeJsonParse<string[]>(r.mitre_techniques, []),
    signal_ids: safeJsonParse<string[]>(r.signal_ids, []),
    trace_ids: safeJsonParse<string[]>(r.trace_ids, []),
    finding_ids: safeJsonParse<string[]>(r.finding_ids, []),
    timeline: safeJsonParse<StoryEvent[]>(r.timeline, []),
    signal_count: asNum(r.signal_count),
    first_seen_ts: asNum(r.first_seen_ts),
    last_seen_ts: asNum(r.last_seen_ts),
    case_id: asStr(r.case_id) || undefined,
  };
}

function rowToMapping(r: Record<string, unknown>): AssetMapping {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    match_kind: asStr(r.match_kind),
    pattern: asStr(r.pattern),
    target_asset_type: asStr(r.target_asset_type),
    target_asset_id: asStr(r.target_asset_id),
    created_at: asNum(r.created_at),
  };
}

function rowToBaseline(r: Record<string, unknown>): TenantBaseline {
  return {
    tenant_id: asStr(r.tenant_id),
    scope_key: asStr(r.scope_key),
    kind: asStr(r.kind),
    value: asStr(r.value),
    state: asStr(r.state),
    first_seen_ts: asNum(r.first_seen_ts),
    last_seen_ts: asNum(r.last_seen_ts),
    last_alert_ts: asNum(r.last_alert_ts),
    hit_count: asNum(r.hit_count),
  };
}

function reconcileStoriesWithLiveSignals(
  sql: SqlAdapter,
  tenantId: string,
  stories: AttackStory[]
): AttackStory[] {
  if (stories.length === 0) return stories;
  const liveIds = new Set(
    sql
      .exec<{ id: string }>(
        `SELECT id FROM security_signals WHERE tenant_id = ? AND status != 'benign'`,
        tenantId
      )
      .map((r) => asStr(r.id))
  );
  return stories.map((st) => {
    const filteredIds = st.signal_ids.filter((id) => liveIds.has(id));
    return {
      ...st,
      signal_ids: filteredIds,
      signal_count: filteredIds.length,
    };
  });
}

// --- Auto-Derived Attack Stories ---

export function syncAutoDerivedStories(sql: SqlAdapter, tenantId: string): void {
  const now = nowNs();
  const activeFinds = listScanFindings(sql, tenantId, {
    status: 'active',
    branch: 'default',
    limit: 1000,
  });
  const recentSignals = sql
    .exec(
      `SELECT * FROM security_signals WHERE tenant_id = ? AND status IN ('open', 'triaging', 'escalated')
       ORDER BY timestamp DESC LIMIT 500`,
      tenantId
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
      entity_type: asStr(r.entity_type),
      entity_id: asStr(r.entity_id),
      summary: asStr(r.summary),
      matched_trace_ids: safeJsonParse<string[]>(r.matched_trace_ids, []),
      attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
    }));

  // Group critical/high signals and critical/high runtime-exposed or secret findings by service.
  const svcBundles = new Map<
    string,
    {
      service: string;
      signals: SecuritySignal[];
      findings: ScanFinding[];
      actor?: string;
    }
  >();

  for (const sig of recentSignals) {
    const sev = sig.severity.toLowerCase();
    if (sev !== 'critical' && sev !== 'high') continue;
    const svc = firstNonEmpty(
      sig.attrs?.service,
      sig.entity_type === 'service' ? sig.entity_id : '',
      'siembox-edge'
    );
    const key = svc.toLowerCase();
    let b = svcBundles.get(key);
    if (!b) {
      b = { service: svc, signals: [], findings: [] };
      svcBundles.set(key, b);
    }
    b.signals.push(sig);
    if (!b.actor && sig.attrs?.src_ip) b.actor = `ip:${sig.attrs.src_ip}`;
    else if (!b.actor && sig.entity_type === 'ip' && sig.entity_id) b.actor = `ip:${sig.entity_id}`;
  }

  for (const f of activeFinds) {
    const sev = f.severity.toLowerCase();
    if (sev !== 'critical' && sev !== 'high') continue;
    if (!f.runtime_exposed && sev !== 'critical' && f.category !== 'secret') continue;
    const svc = firstNonEmpty(f.service, f.repo, 'siembox-platform');
    const key = svc.toLowerCase();
    let b = svcBundles.get(key);
    if (!b) {
      b = { service: svc, signals: [], findings: [] };
      svcBundles.set(key, b);
    }
    b.findings.push(f);
  }

  for (const [, bundle] of svcBundles) {
    const hasCritFinding = bundle.findings.some((f) => f.severity === 'critical' || f.category === 'secret');
    const hasSignals = bundle.signals.length > 0;
    const hasHighRuntimeFinding = bundle.findings.some((f) => f.runtime_exposed && f.severity === 'high');
    if (!hasSignals && !hasCritFinding && !hasHighRuntimeFinding) continue;

    const clusterKey = `auto:svc:${bundle.service.toLowerCase()}`;
    const maxSev =
      bundle.signals.some((s) => s.severity === 'critical') || hasCritFinding
        ? 'critical'
        : 'high';

    const tactics = new Set<string>();
    const techniques = new Set<string>();
    const traceIds = new Set<string>();
    const timeline: StoryEvent[] = [];

    for (const f of bundle.findings.slice(0, 6)) {
      if (f.category === 'secret') {
        tactics.add('Credential Access');
        techniques.add('T1552');
      } else if (f.category === 'sast' || f.category === 'sca') {
        tactics.add('Initial Access');
        techniques.add('T1190');
      } else {
        tactics.add('Defense Evasion');
      }
      timeline.push({
        timestamp: f.last_seen_ts || now,
        kind: 'finding',
        label: `[${f.category.toUpperCase()}] ${f.title}`,
        detail: f.file_path
          ? `${f.file_path}${f.start_line ? `:${f.start_line}` : ''} (${f.scanner})`
          : f.scanner,
        service: bundle.service,
        finding_id: f.id,
        file_path: f.file_path,
        start_line: f.start_line,
      });
    }

    for (const sig of bundle.signals.slice(0, 8)) {
      for (const t of sig.mitre_tactics ?? []) tactics.add(t);
      for (const t of sig.mitre_techniques ?? []) techniques.add(t);
      for (const tr of sig.matched_trace_ids ?? []) traceIds.add(tr);
      timeline.push({
        timestamp: sig.timestamp,
        kind: 'signal',
        label: sig.rule_title,
        detail: sig.summary,
        service: bundle.service,
        entity: sig.entity_id,
        trace_id: sig.matched_trace_ids?.[0],
      });
    }

    timeline.sort((a, b) => a.timestamp - b.timestamp);

    const title =
      hasSignals && bundle.findings.length > 0
        ? `Runtime threat + ${bundle.findings.length} code finding(s) on ${bundle.service}`
        : hasSignals
          ? `${bundle.signals[0].rule_title} targeting ${bundle.service}`
          : `Exposed ${maxSev.toUpperCase()} vulnerability chain in ${bundle.service}`;

    const existing = sql.exec<{ id: string; status: string; case_id: string }>(
      `SELECT id, status, case_id FROM attack_stories WHERE tenant_id = ? AND cluster_key = ?`,
      tenantId,
      clusterKey
    )[0];

    const firstTs = timeline[0]?.timestamp ?? now;
    const lastTs = timeline[timeline.length - 1]?.timestamp ?? now;
    const signalCount = bundle.signals.length;

    if (!existing) {
      sql.exec(
        `INSERT INTO attack_stories (
          id, tenant_id, cluster_key, title, severity, status, suppressed_until,
          primary_actor, affected_services, affected_assets, mitre_tactics, mitre_techniques,
          signal_ids, trace_ids, finding_ids, timeline, signal_count, first_seen_ts, last_seen_ts, case_id
        ) VALUES (?, ?, ?, ?, ?, 'open', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')`,
        randomId(),
        tenantId,
        clusterKey,
        title,
        maxSev,
        bundle.actor ?? '',
        JSON.stringify([bundle.service]),
        JSON.stringify([`service:${bundle.service}`]),
        JSON.stringify([...tactics]),
        JSON.stringify([...techniques]),
        JSON.stringify(bundle.signals.map((s) => s.id)),
        JSON.stringify([...traceIds]),
        JSON.stringify(bundle.findings.map((f) => f.id)),
        JSON.stringify(timeline),
        signalCount,
        firstTs,
        lastTs
      );
    } else if (existing.status === 'open' || existing.status === 'investigating') {
      sql.exec(
        `UPDATE attack_stories SET
          title = ?, severity = ?, primary_actor = CASE WHEN ? != '' THEN ? ELSE primary_actor END,
          mitre_tactics = ?, mitre_techniques = ?, signal_ids = ?, trace_ids = ?,
          finding_ids = ?, timeline = ?, signal_count = ?, last_seen_ts = ?
         WHERE tenant_id = ? AND id = ?`,
        title,
        maxSev,
        bundle.actor ?? '',
        bundle.actor ?? '',
        JSON.stringify([...tactics]),
        JSON.stringify([...techniques]),
        JSON.stringify(bundle.signals.map((s) => s.id)),
        JSON.stringify([...traceIds]),
        JSON.stringify(bundle.findings.map((f) => f.id)),
        JSON.stringify(timeline),
        signalCount,
        lastTs,
        tenantId,
        existing.id
      );
    }
  }

  // Reconcile any previously auto-derived open/investigating stories whose signals/findings are all cleared.
  const activeAutoKeys = new Set(
    [...svcBundles.entries()]
      .filter(([, b]) =>
        b.signals.length > 0 ||
        b.findings.some((f) => f.severity === 'critical' || f.category === 'secret') ||
        b.findings.some((f) => f.runtime_exposed && f.severity === 'high')
      )
      .map(([, b]) => `auto:svc:${b.service.toLowerCase()}`)
  );
  for (const row of sql.exec<{ id: string; cluster_key: string; status: string; case_id: string }>(
    `SELECT id, cluster_key, status, case_id FROM attack_stories
     WHERE tenant_id = ? AND cluster_key LIKE 'auto:svc:%' AND status IN ('open', 'investigating')`,
    tenantId
  )) {
    if (activeAutoKeys.has(row.cluster_key)) continue;
    const nextStatus = row.status === 'open' && !row.case_id ? 'contained' : row.status;
    sql.exec(
      `UPDATE attack_stories SET status = ?, signal_ids = '[]', finding_ids = '[]', signal_count = 0
       WHERE tenant_id = ? AND id = ?`,
      nextStatus,
      tenantId,
      row.id
    );
  }
  invalidateFleetCache(sql, tenantId);
}

// --- Topology & Fleet Snapshot ---

const FLEET_CACHE_TTL_MS = 5000;
const FLEET_CACHE_MAX_ENTRIES = 64;
const fleetCacheBySql = new WeakMap<
  SqlAdapter,
  Map<string, { expiresAt: number; snap: FleetSnapshot }>
>();

export function invalidateFleetCache(sql: SqlAdapter, tenantId?: string): void {
  const map = fleetCacheBySql.get(sql);
  if (!map) return;
  if (!tenantId) {
    map.clear();
    return;
  }
  const prefix = `${tenantId}\0`;
  for (const k of [...map.keys()]) {
    if (k.startsWith(prefix)) map.delete(k);
  }
}

interface ServiceREDStats {
  service: string;
  calls: number;
  errors: number;
  has_spans: boolean;
  p50_ms?: number;
  p95_ms?: number;
  p99_ms?: number;
}

interface FleetSnapshot {
  rangeLabel: '1h' | '24h' | '7d';
  nowNS: number;
  sinceNS: number;
  assets: RuntimeAsset[];
  mappings: AssetMapping[];
  openFinds: ScanFinding[];
  findingsBySvc: Map<string, ScanFinding[]>;
  findingsByDS: Map<string, ScanFinding[]>;
  stories: AttackStory[];
  signals24h: SecuritySignal[];
  baselines: TenantBaseline[];
  wafStats: Array<{ waf_id: string; service: string; blocked: number; allowed: number }>;
  redBySvc: Map<string, ServiceREDStats>;
  spanEdges: Array<{ source: string; target: string; calls: number; errors: number; p95_ms: number; p99_ms: number }>;
  driftBySvc: Map<string, DriftVerdict>;
  toxicList: ToxicCombination[];
  toxicBySvc: Map<string, ToxicCombination>;
  summary: CommandSitrepSummary;
}

function percentile(sorted: number[], p: number): number | undefined {
  if (sorted.length === 0) return undefined;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function buildFleetSnapshot(sql: SqlAdapter, tenantId: string, rawRange?: string | null): FleetSnapshot {
  const { label: rangeLabel, durNs } = parseCommandRange(rawRange);
  const cacheKey = `${tenantId}\0${rangeLabel}`;
  let cache = fleetCacheBySql.get(sql);
  if (!cache) {
    cache = new Map();
    fleetCacheBySql.set(sql, cache);
  }
  const nowMs = Date.now();
  const cached = cache.get(cacheKey);
  if (cached && nowMs < cached.expiresAt) {
    return cached.snap;
  }

  const nowNS = nowNs();
  const sinceNS = nowNS - durNs;
  const since24h = nowNS - 24 * 3600 * 1e9;

  const assets = sql
    .exec(`SELECT * FROM runtime_assets WHERE tenant_id = ?`, tenantId)
    .map(rowToRuntimeAsset);
  const mappings = sql
    .exec(`SELECT * FROM asset_mappings WHERE tenant_id = ? ORDER BY created_at DESC`, tenantId)
    .map(rowToMapping);
  const openFinds = listScanFindings(sql, tenantId, {
    status: 'active',
    branch: 'default',
    limit: 3000,
  });
  const rawStories = sql
    .exec(
      `SELECT * FROM attack_stories WHERE tenant_id = ? AND status IN ('open', 'investigating')
       ORDER BY last_seen_ts DESC LIMIT 100`,
      tenantId
    )
    .map(rowToStory);
  const stories = reconcileStoriesWithLiveSignals(sql, tenantId, rawStories);

  const signals24h: SecuritySignal[] = sql
    .exec(
      `SELECT * FROM security_signals WHERE tenant_id = ? AND timestamp >= ? ORDER BY timestamp DESC LIMIT 1000`,
      tenantId,
      since24h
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
      entity_type: asStr(r.entity_type),
      entity_id: asStr(r.entity_id),
      summary: asStr(r.summary),
      matched_trace_ids: safeJsonParse<string[]>(r.matched_trace_ids, []),
      attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
    }));

  const baselines = sql
    .exec(`SELECT * FROM tenant_baselines WHERE tenant_id = ?`, tenantId)
    .map(rowToBaseline);

  const wafStats = sql
    .exec<{ waf_id: string; service: string; blocked: number; allowed: number }>(
      `SELECT waf_id, service, SUM(blocked_count) AS blocked, SUM(allowed_count) AS allowed
       FROM waf_hourly_stats WHERE tenant_id = ? AND hour_ts >= ?
       GROUP BY waf_id, service`,
      tenantId,
      sinceNS
    )
    .map((r) => ({
      waf_id: asStr(r.waf_id) || 'cloudflare-edge',
      service: asStr(r.service),
      blocked: asNum(r.blocked),
      allowed: asNum(r.allowed),
    }));

  // Compute RED stats from spans AND log counts so services with logs-only still show activity!
  const recentSpans = sql.exec<{
    trace_id: string;
    span_id: string;
    parent_span_id: string;
    service: string;
    status_code: string;
    duration_ns: number;
  }>(
    `SELECT trace_id, span_id, parent_span_id, service, status_code, duration_ns
     FROM spans WHERE tenant_id = ? AND timestamp >= ? ORDER BY timestamp DESC LIMIT 5000`,
    tenantId,
    sinceNS
  );

  const spanById = new Map<string, string>();
  const svcDurations = new Map<string, { name: string; calls: number; errors: number; durs: number[] }>();
  for (const sp of recentSpans) {
    if (sp.span_id) spanById.set(`${sp.trace_id}:${sp.span_id}`, sp.service);
    const low = sp.service.toLowerCase();
    let rec = svcDurations.get(low);
    if (!rec) {
      rec = { name: sp.service, calls: 0, errors: 0, durs: [] };
      svcDurations.set(low, rec);
    }
    rec.calls++;
    if (sp.status_code.toUpperCase() === 'ERROR') rec.errors++;
    rec.durs.push(asNum(sp.duration_ns) / 1e6);
  }

  // Exclude WAF edge emitters and host OS daemons from being promoted as unscanned microservices via logs-only.
  const wafDeviceIds = new Set<string>(['aws-waf', 'cloudflare-edge']);
  const explicitSvcIds = new Set<string>();
  for (const a of assets) {
    const low = a.asset_id.toLowerCase();
    if (a.asset_type === 'waf') wafDeviceIds.add(low);
    else if (a.asset_type === 'service') explicitSvcIds.add(low);
  }
  for (const ws of wafStats) {
    if (ws.waf_id) wafDeviceIds.add(ws.waf_id.toLowerCase());
  }
  const ignoredLogDaemonSvcs = new Set(['sshd', 'systemd', 'kernel', 'cron', 'ci-scanner', 'ndjson', 'unknown']);

  // Also include application services seen in recent logs!
  const logSvcRows = sql.exec<{ service: string; total: number; errs: number }>(
    `SELECT service, COUNT(*) AS total,
            SUM(CASE WHEN UPPER(severity) IN ('ERROR', 'FATAL', 'CRITICAL') THEN 1 ELSE 0 END) AS errs
     FROM logs WHERE tenant_id = ? AND timestamp >= ? AND service != ''
     GROUP BY service`,
    tenantId,
    sinceNS
  );
  for (const lr of logSvcRows) {
    const low = lr.service.toLowerCase();
    if (
      !svcDurations.has(low) &&
      (explicitSvcIds.has(low) || (!wafDeviceIds.has(low) && !ignoredLogDaemonSvcs.has(low)))
    ) {
      svcDurations.set(low, {
        name: lr.service,
        calls: asNum(lr.total),
        errors: asNum(lr.errs),
        durs: [],
      });
    }
  }

  const edgeAgg = new Map<string, { source: string; target: string; calls: number; errors: number; durs: number[] }>();
  for (const sp of recentSpans) {
    if (!sp.parent_span_id) continue;
    const parentSvc = spanById.get(`${sp.trace_id}:${sp.parent_span_id}`);
    if (!parentSvc || parentSvc.toLowerCase() === sp.service.toLowerCase()) continue;
    const k = `${parentSvc}->${sp.service}`;
    let e = edgeAgg.get(k);
    if (!e) {
      e = { source: parentSvc, target: sp.service, calls: 0, errors: 0, durs: [] };
      edgeAgg.set(k, e);
    }
    e.calls++;
    if (sp.status_code.toUpperCase() === 'ERROR') e.errors++;
    e.durs.push(asNum(sp.duration_ns) / 1e6);
  }

  const redBySvc = new Map<string, ServiceREDStats>();
  for (const [low, v] of svcDurations) {
    const sorted = [...v.durs].sort((a, b) => a - b);
    const hasSpans = sorted.length > 0;
    redBySvc.set(low, {
      service: v.name,
      calls: v.calls,
      errors: v.errors,
      has_spans: hasSpans,
      ...(hasSpans
        ? {
            p50_ms: percentile(sorted, 50),
            p95_ms: percentile(sorted, 95),
            p99_ms: percentile(sorted, 99),
          }
        : {}),
    });
  }

  const spanEdges = [...edgeAgg.values()].map((e) => {
    const sorted = [...e.durs].sort((a, b) => a - b);
    return {
      source: e.source,
      target: e.target,
      calls: e.calls,
      errors: e.errors,
      p95_ms: percentile(sorted, 95) ?? 0,
      p99_ms: percentile(sorted, 99) ?? 0,
    };
  });

  // Collect all services and datastores
  const datastores = new Set<string>();
  const serviceAssets = new Map<string, RuntimeAsset>();
  for (const a of assets) {
    const low = a.asset_id.toLowerCase();
    if (a.asset_type === 'datastore' || isDatastoreName(a.asset_id)) {
      datastores.add(low);
    } else if (a.asset_type === 'service') {
      serviceAssets.set(low, a);
    }
  }
  for (const [low, red] of redBySvc) {
    if (isDatastoreName(red.service)) {
      datastores.add(low);
    } else if (!serviceAssets.has(low)) {
      serviceAssets.set(low, {
        tenant_id: tenantId,
        asset_type: 'service',
        asset_id: red.service,
        service: red.service,
        internet_facing: low.includes('edge') || low.includes('gateway') || low.includes('web'),
        first_seen_ts: nowNS,
        last_seen_ts: nowNS,
      });
    }
  }
  // Ensure services mentioned in findings appear on the posture map too!
  for (const f of openFinds) {
    const svc = (f.service ?? '').trim();
    if (svc && !serviceAssets.has(svc.toLowerCase()) && !datastores.has(svc.toLowerCase())) {
      serviceAssets.set(svc.toLowerCase(), {
        tenant_id: tenantId,
        asset_type: 'service',
        asset_id: svc,
        service: svc,
        environment: f.environment,
        internet_facing: svc.toLowerCase().includes('edge') || svc.toLowerCase().includes('platform'),
        first_seen_ts: f.first_seen_ts || nowNS,
        last_seen_ts: f.last_seen_ts || nowNS,
      });
    }
  }

  let totalWAFBlocks = 0;
  let totalWAFAllows = 0;
  const wafProtected = new Set<string>();
  for (const ws of wafStats) {
    totalWAFBlocks += ws.blocked;
    totalWAFAllows += ws.allowed;
    if (ws.service) wafProtected.add(ws.service.toLowerCase());
  }

  // 7-pillar posture counts + findings per service & datastore
  const hostToService = new Map<string, string>();
  for (const [lowSvc, a] of serviceAssets) {
    for (const h of a.observed_hosts ?? []) {
      hostToService.set(h.toLowerCase(), lowSvc);
    }
  }
  for (const m of mappings) {
    if (
      m.target_asset_type === 'service' &&
      (m.match_kind === 'dast_host' || m.match_kind === 'waf_host')
    ) {
      hostToService.set(m.pattern.toLowerCase(), m.target_asset_id.toLowerCase());
    }
  }

  const posture: Record<string, number> = {
    sast: 0,
    dast: 0,
    sca: 0,
    secret: 0,
    iac: 0,
    misconfig: 0,
    container: 0,
    waf_blocks: totalWAFBlocks,
    waf_allows: totalWAFAllows,
  };
  const findingsBySvc = new Map<string, ScanFinding[]>();
  const findingsByDS = new Map<string, ScanFinding[]>();
  for (const f of openFinds) {
    const cat = f.category.toLowerCase();
    if (cat in posture) posture[cat]++;
    let svcKey = (f.service ?? '').trim().toLowerCase();
    if (!svcKey && f.repo) {
      const m = matchAssetMapping(mappings, 'repo', f.repo);
      if (m && m.target_asset_type === 'service') svcKey = m.target_asset_id.toLowerCase();
    }
    if (!svcKey && f.endpoint_url) {
      const h = extractHostFromEndpoint(f.endpoint_url);
      if (h) {
        const m = matchAssetMapping(mappings, 'dast_host', h);
        if (m && m.target_asset_type === 'service') {
          svcKey = m.target_asset_id.toLowerCase();
        } else {
          svcKey = hostToService.get(h) ?? '';
        }
      }
    }
    if (svcKey) {
      const arr = findingsBySvc.get(svcKey) ?? [];
      arr.push(f);
      findingsBySvc.set(svcKey, arr);
    }
    if (f.resource_id) {
      const m = matchAssetMapping(mappings, 'cloud_arn_prefix', f.resource_id);
      if (m) {
        const tgtLow = m.target_asset_id.toLowerCase();
        if (m.target_asset_type === 'datastore') {
          const arr = findingsByDS.get(tgtLow) ?? [];
          arr.push(f);
          findingsByDS.set(tgtLow, arr);
        } else if (m.target_asset_type === 'service' && !svcKey) {
          const arr = findingsBySvc.get(tgtLow) ?? [];
          arr.push(f);
          findingsBySvc.set(tgtLow, arr);
        }
      }
    }
  }

  // Stories & anomalies by service
  const storiesBySvc = new Map<string, AttackStory[]>();
  let critStories = 0;
  let highStories = 0;
  for (const st of stories) {
    const sev = st.severity.toLowerCase();
    if (sev === 'critical') critStories++;
    else if (sev === 'high') highStories++;
    for (const svc of st.affected_services) {
      const low = svc.toLowerCase();
      const arr = storiesBySvc.get(low) ?? [];
      arr.push(st);
      storiesBySvc.set(low, arr);
    }
  }

  const anomaliesBySvc = new Map<string, number>();
  let totalAnomalies24h = 0;
  for (const sig of signals24h) {
    if (!['open', 'triaging', 'escalated'].includes(sig.status)) continue;
    if (sig.attrs?.signal_origin === 'behavioral_anomaly') {
      totalAnomalies24h++;
      const sk = firstNonEmpty(
        sig.attrs.service,
        sig.attrs.baseline_scope,
        sig.entity_type === 'service' ? sig.entity_id : ''
      ).toLowerCase();
      if (sk) anomaliesBySvc.set(sk, (anomaliesBySvc.get(sk) ?? 0) + 1);
    }
  }

  // Latest scanned digests per service for drift verdict (keep container digest scans separate from SAST/IaC scans)
  const latestAnyScanBySvc = new Map<string, { id: string; digest: string; ts: number }>();
  const latestImageScanBySvc = new Map<string, { id: string; digest: string; ts: number }>();
  for (const r of sql.exec<{ id: string; service: string; image_digest: string; timestamp: number }>(
    `SELECT id, service, image_digest, timestamp FROM scan_runs
     WHERE tenant_id = ? AND service != '' ORDER BY timestamp DESC LIMIT 200`,
    tenantId
  )) {
    const sk = r.service.toLowerCase();
    if (!latestAnyScanBySvc.has(sk)) {
      latestAnyScanBySvc.set(sk, { id: r.id, digest: r.image_digest, ts: asNum(r.timestamp) });
    }
    if (r.image_digest && !latestImageScanBySvc.has(sk)) {
      latestImageScanBySvc.set(sk, { id: r.id, digest: r.image_digest, ts: asNum(r.timestamp) });
    }
  }

  // Build directed span adjacency maps for 2-hop internet exposure & datastore reachability.
  const outEdges = new Map<string, Array<{ low: string; name: string }>>();
  for (const e of spanEdges) {
    const src = e.source.toLowerCase();
    const dst = e.target.toLowerCase();
    const arr = outEdges.get(src) ?? [];
    arr.push({ low: dst, name: e.target });
    outEdges.set(src, arr);
  }

  // 2-hop BFS from directly internet-facing / WAF-exposed services.
  const internetReachable = new Map<string, number>(); // svcLow -> min hops (0 = direct, 1..2 = transitive)
  const bfsQueue: Array<{ svc: string; hops: number }> = [];
  for (const [lowSvc, asset] of serviceAssets) {
    if (datastores.has(lowSvc)) continue;
    if (asset.internet_facing || wafProtected.has(lowSvc)) {
      internetReachable.set(lowSvc, 0);
      bfsQueue.push({ svc: lowSvc, hops: 0 });
    }
  }
  while (bfsQueue.length > 0) {
    const cur = bfsQueue.shift()!;
    if (cur.hops >= 2) continue;
    for (const next of outEdges.get(cur.svc) ?? []) {
      if (datastores.has(next.low)) continue;
      if (!internetReachable.has(next.low)) {
        internetReachable.set(next.low, cur.hops + 1);
        bfsQueue.push({ svc: next.low, hops: cur.hops + 1 });
      }
    }
  }

  const findReachedDatastores = (startLow: string): string[] => {
    const found = new Map<string, string>();
    const seen = new Set<string>([startLow]);
    const q: Array<{ svc: string; hops: number }> = [{ svc: startLow, hops: 0 }];
    while (q.length > 0) {
      const cur = q.shift()!;
      if (cur.hops >= 2) continue;
      for (const next of outEdges.get(cur.svc) ?? []) {
        if (datastores.has(next.low)) {
          if (!found.has(next.low)) found.set(next.low, next.name);
        } else if (!seen.has(next.low)) {
          seen.add(next.low);
          q.push({ svc: next.low, hops: cur.hops + 1 });
        }
      }
    }
    return [...found.values()].sort();
  };

  const driftBySvc = new Map<string, DriftVerdict>();
  const toxicBySvc = new Map<string, ToxicCombination>();
  const toxicList: ToxicCombination[] = [];
  let driftedServices = 0;
  let unscannedServices = 0;
  let verifiedServices = 0;

  for (const [lowSvc, asset] of serviceAssets) {
    if (datastores.has(lowSvc)) continue;
    const svcName = asset.asset_id;
    const anyScan = latestAnyScanBySvc.get(lowSvc);
    const imgScan = latestImageScanBySvc.get(lowSvc);
    const scanInfo = asset.image_digest ? imgScan : anyScan;

    let driftStatus = 'unknown';
    let reason = '';
    if (asset.image_digest && imgScan?.digest) {
      if (asset.image_digest === imgScan.digest) {
        driftStatus = 'verified';
        verifiedServices++;
      } else {
        driftStatus = 'drifted';
        driftedServices++;
        reason = `Running digest differs from last scanned image`;
      }
    } else if (asset.image_digest) {
      driftStatus = 'unscanned';
      unscannedServices++;
      reason = 'Running container image digest has no linked container scan';
    } else if (anyScan) {
      driftStatus = 'verified';
      verifiedServices++;
    } else if (redBySvc.has(lowSvc)) {
      driftStatus = 'unscanned';
      unscannedServices++;
      reason = 'Service active in runtime without a linked CI security scan';
    }

    const drift: DriftVerdict = {
      service: svcName,
      status: driftStatus,
      running_digest: asset.image_digest,
      expected_digest: scanInfo?.digest,
      reason: reason || undefined,
      active_containers: asset.container_id ? 1 : 0,
      drifted_containers: driftStatus === 'drifted' ? 1 : 0,
      unscanned_containers: driftStatus === 'unscanned' ? 1 : 0,
      last_scan_id: scanInfo?.id,
      last_scan_ts: scanInfo?.ts,
    };
    driftBySvc.set(lowSvc, drift);

    // Deterministic 0-100 Toxic Combination score
    let score = 0;
    const factors: ToxicFactor[] = [];
    const internetHops = internetReachable.get(lowSvc);
    const isInternet = internetHops !== undefined;
    if (isInternet) {
      score += 25;
      factors.push({
        kind: 'internet_facing',
        label: internetHops === 0 ? 'Internet-Facing' : `Internet-Reachable (${internetHops}-hop)`,
        points: 25,
        detail:
          internetHops > 0
            ? `Reachable within ${internetHops} service hop(s) from public ingress`
            : wafProtected.has(lowSvc)
              ? 'Exposed behind WAF/edge perimeter'
              : 'Receives direct public ingress',
      });
    }

    const svcStories = storiesBySvc.get(lowSvc) ?? [];
    const topStory = svcStories.find((s) => s.severity === 'critical' || s.severity === 'high');
    if (topStory) {
      score += 25;
      factors.push({
        kind: 'active_story',
        label: `Active Attack Story (${svcStories.length})`,
        points: 25,
        detail: topStory.title,
      });
    }

    const svcFinds = findingsBySvc.get(lowSvc) ?? [];
    let critFinds = 0;
    let highFinds = 0;
    let topFindingId = '';
    let topFindingLabel = '';
    for (const f of svcFinds) {
      if (f.severity === 'critical') {
        critFinds++;
        if (!topFindingId) {
          topFindingId = f.id;
          topFindingLabel = `Critical ${f.category.toUpperCase()}`;
        }
      } else if (f.severity === 'high') {
        highFinds++;
        if (!topFindingId) {
          topFindingId = f.id;
          topFindingLabel = `High ${f.category.toUpperCase()}`;
        }
      }
    }
    if (critFinds > 0 || highFinds > 0) {
      score += 20;
      factors.push({
        kind: 'finding',
        label: topFindingLabel || 'Critical/High Finding',
        points: 20,
        detail: `${critFinds} critical, ${highFinds} high open findings`,
      });
    }

    const anomCount = anomaliesBySvc.get(lowSvc) ?? 0;
    const hasDrift = driftStatus === 'drifted' || driftStatus === 'unscanned';
    if (anomCount > 0 || hasDrift) {
      score += 15;
      factors.push({
        kind: 'anomaly_or_drift',
        label: hasDrift ? `Image ${driftStatus}` : 'Behavioral Anomaly',
        points: 15,
        detail: hasDrift ? reason : `${anomCount} behavioral anomaly signal(s)`,
      });
    }

    // Reached datastores via up to 2-hop span BFS
    const reachedDS = findReachedDatastores(lowSvc);
    if (reachedDS.length > 0) {
      score += 15;
      factors.push({
        kind: 'datastore_reachability',
        label: `Reaches ${reachedDS[0]}`,
        points: 15,
        detail: `Reaches ${reachedDS.join(', ')}`,
      });
    }

    const tcSev = score >= 80 ? 'critical' : score >= 65 ? 'high' : 'medium';
    const tc: ToxicCombination = {
      service: svcName,
      environment: asset.environment,
      score,
      severity: tcSev,
      internet_facing: isInternet,
      drift_status: driftStatus,
      open_findings: svcFinds.length,
      critical_findings: critFinds,
      high_findings: highFinds,
      active_stories: svcStories.length,
      anomaly_count: anomCount,
      datastores: reachedDS.length ? reachedDS : undefined,
      factors,
      top_finding_id: topFindingId || undefined,
      top_story_id: topStory?.id,
    };
    toxicBySvc.set(lowSvc, tc);
    if (score >= 45) toxicList.push(tc);
  }

  toxicList.sort((a, b) => b.score - a.score || a.service.localeCompare(b.service));

  const summary: CommandSitrepSummary = {
    active_stories: stories.length,
    critical_stories: critStories,
    high_stories: highStories,
    toxic_count: toxicList.length,
    top_toxic_service: toxicList[0]?.service,
    top_toxic_score: toxicList[0]?.score,
    drifted_services: driftedServices,
    unscanned_services: unscannedServices,
    verified_services: verifiedServices,
    anomalies_24h: totalAnomalies24h,
    posture,
  };

  const snap: FleetSnapshot = {
    rangeLabel,
    nowNS,
    sinceNS,
    assets: [...serviceAssets.values(), ...assets.filter((a) => a.asset_type !== 'service')],
    mappings,
    openFinds,
    findingsBySvc,
    findingsByDS,
    stories,
    signals24h,
    baselines,
    wafStats,
    redBySvc,
    spanEdges,
    driftBySvc,
    toxicList,
    toxicBySvc,
    summary,
  };
  if (cache.size >= FLEET_CACHE_MAX_ENTRIES) {
    cache.clear();
  }
  cache.set(cacheKey, { expiresAt: Date.now() + FLEET_CACHE_TTL_MS, snap });
  return snap;
}

function buildGraphFromSnapshot(snap: FleetSnapshot): CommandGraphResponse {
  const nodeMap = new Map<string, CommandGraphNode>();
  const edgeMap = new Map<string, CommandGraphEdge>();

  const postureBySvc = new Map<string, Record<string, number>>();
  for (const [sk, finds] of snap.findingsBySvc) {
    const counts: Record<string, number> = {};
    for (const f of finds) {
      counts[f.category] = (counts[f.category] ?? 0) + 1;
    }
    postureBySvc.set(sk, counts);
  }
  const postureByDS = new Map<string, Record<string, number>>();
  for (const [dk, finds] of snap.findingsByDS) {
    const counts: Record<string, number> = {};
    for (const f of finds) {
      counts[f.category] = (counts[f.category] ?? 0) + 1;
    }
    postureByDS.set(dk, counts);
  }

  // Layer 1: WAF / Edge nodes
  const wafForSvc = new Map<string, string>();
  for (const ws of snap.wafStats) {
    const wafNodeId = `waf:${ws.waf_id}`;
    const existing = nodeMap.get(wafNodeId);
    if (!existing) {
      nodeMap.set(wafNodeId, {
        id: wafNodeId,
        asset_type: 'waf',
        asset_id: ws.waf_id,
        label: ws.waf_id,
        layer: 1,
        status: ws.blocked > 0 ? 'warn' : 'ok',
        internet_facing: true,
        calls: ws.blocked + ws.allowed,
        errors: ws.blocked,
        error_rate: ws.blocked + ws.allowed > 0 ? (ws.blocked * 100) / (ws.blocked + ws.allowed) : 0,
        active_stories: 0,
        anomaly_count: 0,
        toxic_score: 0,
        waf_blocks: ws.blocked,
      });
    } else {
      existing.calls += ws.blocked + ws.allowed;
      existing.errors += ws.blocked;
      existing.waf_blocks = (existing.waf_blocks ?? 0) + ws.blocked;
      existing.error_rate = existing.calls > 0 ? (existing.errors * 100) / existing.calls : 0;
      if ((existing.waf_blocks ?? 0) > 0) existing.status = 'warn';
    }
    if (ws.service) {
      wafForSvc.set(ws.service.toLowerCase(), wafNodeId);
      const tgt = `service:${ws.service}`;
      const ek = `${wafNodeId}->${tgt}`;
      edgeMap.set(ek, {
        id: ek,
        source: wafNodeId,
        target: tgt,
        kind: ws.blocked > 0 ? 'waf_attack' : 'waf_traffic',
        calls: ws.allowed + ws.blocked,
        blocked_count: ws.blocked || undefined,
        badge: ws.blocked > 0 ? `${ws.blocked} blocked` : undefined,
      });
    }
  }

  // Layer 2 (non-WAF/EDGE): Mapped Repository nodes -> Service edges (visualizes Code-to-Runtime link!)
  const ensureRepoNode = (repoSlug: string): string => {
    const repoId = `repo:${repoSlug}`;
    if (!nodeMap.has(repoId)) {
      const repoFinds = snap.openFinds.filter(
        (f) => (f.repo ?? '').toLowerCase() === repoSlug.toLowerCase()
      );
      const crit = repoFinds.filter((f) => f.severity === 'critical').length;
      const high = repoFinds.filter((f) => f.severity === 'high').length;
      const pCounts: Record<string, number> = {};
      for (const f of repoFinds) pCounts[f.category] = (pCounts[f.category] ?? 0) + 1;
      nodeMap.set(repoId, {
        id: repoId,
        asset_type: 'repo',
        asset_id: repoSlug,
        label: repoSlug,
        layer: 2,
        status: crit > 0 ? 'critical' : high > 0 ? 'warn' : 'ok',
        internet_facing: false,
        calls: 0,
        errors: 0,
        error_rate: 0,
        posture_counts: Object.keys(pCounts).length ? pCounts : undefined,
        active_stories: 0,
        anomaly_count: 0,
        toxic_score: 0,
      });
    }
    return repoId;
  };

  for (const m of snap.mappings) {
    if (m.match_kind !== 'repo' || !m.pattern || !m.target_asset_id) continue;
    const repoId = ensureRepoNode(m.pattern);
    const tgt = `${m.target_asset_type || 'service'}:${m.target_asset_id}`;
    const ek = `${repoId}->${tgt}`;
    edgeMap.set(ek, {
      id: ek,
      source: repoId,
      target: tgt,
      kind: 'service_call',
      label: 'deploys',
      badge: 'CI',
    });
  }

  // Also link monorepo / scan-observed (repo -> service) pairs so every scanned service appears connected.
  for (const f of snap.openFinds) {
    const repo = (f.repo ?? '').trim();
    const svc = (f.service ?? '').trim();
    if (!repo || !svc) continue;
    const repoId = ensureRepoNode(repo);
    const tgt = `service:${svc}`;
    const ek = `${repoId}->${tgt}`;
    if (!edgeMap.has(ek)) {
      edgeMap.set(ek, {
        id: ek,
        source: repoId,
        target: tgt,
        kind: 'service_call',
        label: 'deploys',
        badge: 'CI',
      });
    }
  }

  // Layer 0: Actor nodes from active stories
  for (const st of snap.stories) {
    if (!st.primary_actor) continue;
    const actorId = `actor:${st.primary_actor}`;
    const ex = nodeMap.get(actorId);
    if (!ex) {
      nodeMap.set(actorId, {
        id: actorId,
        asset_type: 'actor',
        asset_id: st.primary_actor,
        label: st.primary_actor,
        layer: 0,
        status: 'critical',
        internet_facing: false,
        calls: st.signal_count,
        errors: st.signal_count,
        error_rate: st.signal_count > 0 ? 100 : 0,
        active_stories: 1,
        anomaly_count: 0,
        toxic_score: 0,
      });
    } else {
      ex.active_stories++;
    }
    const targetSvc = st.affected_services[0];
    const targetId = targetSvc
      ? wafForSvc.get(targetSvc.toLowerCase()) ?? `service:${targetSvc}`
      : '';
    if (targetId) {
      const ek = `${actorId}->${targetId}`;
      edgeMap.set(ek, {
        id: ek,
        source: actorId,
        target: targetId,
        kind: 'waf_attack',
        anomalous: true,
        badge: st.severity.toUpperCase(),
      });
    }
  }

  // Layer 2: Services & Layer 3: Datastores / Egress
  const ensureService = (svcName: string, asset?: RuntimeAsset) => {
    const low = svcName.toLowerCase();
    const isDS = asset?.asset_type === 'datastore' || isDatastoreName(svcName);
    const nid = isDS ? `datastore:${svcName}` : `service:${svcName}`;
    if (nodeMap.has(nid)) return;

    const red = snap.redBySvc.get(low);
    const calls = red?.calls ?? 0;
    const errors = red?.errors ?? 0;
    const errRate = calls > 0 ? (errors * 100) / calls : 0;
    const drift = snap.driftBySvc.get(low);
    const tc = snap.toxicBySvc.get(low);
    const dsFinds = isDS ? (snap.findingsByDS.get(low) ?? []) : [];
    const dsCritHigh = dsFinds.some((f) => f.severity === 'critical' || f.severity === 'high');
    let status = 'ok';
    if ((tc?.score ?? 0) >= 80 || (tc?.active_stories ?? 0) > 0 || errRate >= 10) {
      status = 'critical';
    } else if (
      (tc?.score ?? 0) >= 45 ||
      drift?.status === 'drifted' ||
      drift?.status === 'unscanned' ||
      (tc?.critical_findings ?? 0) > 0 ||
      (tc?.high_findings ?? 0) > 0 ||
      dsCritHigh ||
      errRate > 0
    ) {
      status = 'warn';
    }

    nodeMap.set(nid, {
      id: nid,
      asset_type: isDS ? 'datastore' : 'service',
      asset_id: svcName,
      label: svcName,
      layer: isDS ? 3 : 2,
      environment: asset?.environment ?? tc?.environment,
      status,
      drift_status: isDS ? undefined : drift?.status,
      internet_facing: tc?.internet_facing ?? Boolean(asset?.internet_facing),
      calls,
      errors,
      error_rate: Math.round(errRate * 100) / 100,
      ...(red?.has_spans ? { p95_ms: red.p95_ms, p99_ms: red.p99_ms } : {}),
      posture_counts: isDS ? postureByDS.get(low) : postureBySvc.get(low),
      active_stories: tc?.active_stories ?? 0,
      anomaly_count: tc?.anomaly_count ?? 0,
      toxic_score: tc?.score ?? 0,
      image_digest: drift?.running_digest ?? asset?.image_digest,
      running_containers: asset?.container_id ? 1 : undefined,
    });
  };

  for (const a of snap.assets) {
    if (a.asset_type === 'service' || a.asset_type === 'datastore') {
      ensureService(a.asset_id, a);
      for (const eg of a.observed_egress ?? []) {
        const egId = `egress:${eg.host}`;
        if (!nodeMap.has(egId)) {
          nodeMap.set(egId, {
            id: egId,
            asset_type: 'egress',
            asset_id: eg.host,
            label: eg.host,
            layer: 3,
            status: eg.state === 'anomalous' ? 'critical' : 'ok',
            internet_facing: false,
            calls: eg.hit_count ?? 1,
            errors: 0,
            error_rate: 0,
            active_stories: 0,
            anomaly_count: eg.state === 'anomalous' ? 1 : 0,
            toxic_score: 0,
          });
        }
        const ek = `service:${a.asset_id}->${egId}`;
        edgeMap.set(ek, {
          id: ek,
          source: `service:${a.asset_id}`,
          target: egId,
          kind: 'egress',
          calls: eg.hit_count ?? 1,
          anomalous: eg.state === 'anomalous',
          badge: eg.state === 'anomalous' ? 'NEW EGRESS' : undefined,
        });
      }
    }
  }

  for (const e of snap.spanEdges) {
    ensureService(e.source);
    ensureService(e.target);
    const srcId = isDatastoreName(e.source) ? `datastore:${e.source}` : `service:${e.source}`;
    const dstId = isDatastoreName(e.target) ? `datastore:${e.target}` : `service:${e.target}`;
    const ek = `${srcId}->${dstId}`;
    edgeMap.set(ek, {
      id: ek,
      source: srcId,
      target: dstId,
      kind: isDatastoreName(e.target) ? 'datastore_access' : 'service_call',
      calls: e.calls,
      errors: e.errors,
      p95_ms: e.p95_ms,
      p99_ms: e.p99_ms,
    });
  }

  for (const e of edgeMap.values()) {
    if (e.target.startsWith('service:')) {
      ensureService(e.target.slice('service:'.length));
    }
  }

  const nodes = [...nodeMap.values()].sort(
    (a, b) => a.layer - b.layer || b.toxic_score - a.toxic_score || a.label.localeCompare(b.label)
  );
  const edges = [...edgeMap.values()].sort((a, b) => a.id.localeCompare(b.id));

  return { range: snap.rangeLabel, nodes, edges };
}

// --- Public Posture APIs ---

export function getCommandSitrep(
  sql: SqlAdapter,
  tenantId: string,
  rawRange?: string | null,
  section?: string | null
): CommandSitrepResponse {
  const snap = buildFleetSnapshot(sql, tenantId, rawRange);
  const sec = (section ?? '').trim().toLowerCase();
  const base: CommandSitrepResponse = {
    range: snap.rangeLabel,
    generated_at: snap.nowNS,
  };
  if (sec === 'summary') {
    base.summary = snap.summary;
  } else if (sec === 'stories') {
    base.stories = snap.stories;
  } else if (sec === 'toxic') {
    base.toxic_combinations = snap.toxicList;
  } else if (sec === 'graph') {
    base.graph = buildGraphFromSnapshot(snap);
  } else {
    base.summary = snap.summary;
    base.stories = snap.stories;
    base.toxic_combinations = snap.toxicList;
  }
  return base;
}

export function getCommandGraph(
  sql: SqlAdapter,
  tenantId: string,
  rawRange?: string | null
): CommandGraphResponse {
  const snap = buildFleetSnapshot(sql, tenantId, rawRange);
  return buildGraphFromSnapshot(snap);
}

export function getCommandAssetDossier(
  sql: SqlAdapter,
  tenantId: string,
  assetTypeRaw: string,
  assetIdRaw: string,
  rawRange?: string | null
): CommandAssetDossier {
  const assetType = assetTypeRaw.trim().toLowerCase();
  const assetId = assetIdRaw.trim();
  const snap = buildFleetSnapshot(sql, tenantId, rawRange);

  let effectiveType = assetType;
  let effectiveId = assetId;
  let resolvedTarget: string | undefined;

  if (assetId.toLowerCase().startsWith('arn:')) {
    const m = matchAssetMapping(snap.mappings, 'cloud_arn_prefix', assetId);
    if (m) {
      effectiveType = m.target_asset_type;
      effectiveId = m.target_asset_id;
      resolvedTarget = `${effectiveType}:${effectiveId}`;
    }
  } else if (assetType === 'repo') {
    const m = matchAssetMapping(snap.mappings, 'repo', assetId);
    if (m) {
      resolvedTarget = `${m.target_asset_type}:${m.target_asset_id}`;
    }
  }

  const asset = snap.assets.find(
    (a) =>
      a.asset_type.toLowerCase() === effectiveType &&
      a.asset_id.toLowerCase() === effectiveId.toLowerCase()
  );

  const mappings = snap.mappings.filter(
    (m) =>
      (m.target_asset_type.toLowerCase() === effectiveType &&
        m.target_asset_id.toLowerCase() === effectiveId.toLowerCase()) ||
      m.pattern.toLowerCase() === assetId.toLowerCase()
  );
  const linkedRepos = mappings
    .filter((m) => m.match_kind === 'repo' && m.pattern)
    .map((m) => m.pattern);

  const redStats = snap.redBySvc.get(effectiveId.toLowerCase());
  let calls = redStats?.calls ?? 0;
  let errors = redStats?.errors ?? 0;

  let wafBlocked = 0;
  let wafAllowed = 0;
  const wafProtectedSvcs = new Set<string>();
  for (const ws of snap.wafStats) {
    if (
      (effectiveType === 'waf' && ws.waf_id.toLowerCase() === effectiveId.toLowerCase()) ||
      ws.service.toLowerCase() === effectiveId.toLowerCase()
    ) {
      wafBlocked += ws.blocked;
      wafAllowed += ws.allowed;
      if (effectiveType === 'waf' && ws.service) {
        wafProtectedSvcs.add(ws.service.toLowerCase());
      }
    }
  }
  if (effectiveType === 'waf' && calls === 0 && wafBlocked + wafAllowed > 0) {
    calls = wafBlocked + wafAllowed;
    errors = wafBlocked;
  }

  let observedEgress: ObservedDestination[] = asset?.observed_egress ?? [];
  let observedTLSIssuers: ObservedTLSIssuer[] = asset?.observed_tls_issuers ?? [];
  const egressCallers = new Set<string>();
  if (effectiveType === 'egress') {
    const egressList: ObservedDestination[] = [];
    const tlsList: ObservedTLSIssuer[] = [];
    let totalHits = 0;
    const targetLow = effectiveId.toLowerCase();
    for (const a of snap.assets) {
      if (a.asset_type !== 'service') continue;
      for (const eg of a.observed_egress ?? []) {
        if (eg.host.toLowerCase() !== targetLow) continue;
        egressCallers.add(a.asset_id.toLowerCase());
        egressList.push({ ...eg, scope_key: eg.scope_key || a.asset_id });
        totalHits += (eg.hit_count ?? 0) > 0 ? (eg.hit_count ?? 1) : 1;
      }
      for (const tls of a.observed_tls_issuers ?? []) {
        if (tls.upstream_host.toLowerCase() !== targetLow) continue;
        egressCallers.add(a.asset_id.toLowerCase());
        tlsList.push({ ...tls, scope_key: tls.scope_key || a.asset_id });
        if (egressList.length === 0) {
          totalHits += (tls.hit_count ?? 0) > 0 ? (tls.hit_count ?? 1) : 1;
        }
      }
    }
    observedEgress = egressList;
    observedTLSIssuers = tlsList;
    if (calls === 0 && totalHits > 0) calls = totalHits;
  }

  let findings: ScanFinding[] = [];
  if (effectiveType === 'repo') {
    findings = snap.openFinds.filter(
      (f) => (f.repo ?? '').toLowerCase() === effectiveId.toLowerCase()
    );
  } else if (effectiveType === 'datastore') {
    const seen = new Set<string>();
    for (const f of snap.findingsByDS.get(effectiveId.toLowerCase()) ?? []) {
      seen.add(f.id);
      findings.push(f);
    }
    for (const f of snap.openFinds) {
      if (seen.has(f.id)) continue;
      if (
        (f.service ?? '').trim().toLowerCase() === effectiveId.toLowerCase() ||
        (f.resource_id && f.resource_id.toLowerCase() === effectiveId.toLowerCase())
      ) {
        seen.add(f.id);
        findings.push(f);
      }
    }
  } else {
    const seen = new Set<string>();
    for (const f of snap.findingsBySvc.get(effectiveId.toLowerCase()) ?? []) {
      seen.add(f.id);
      findings.push(f);
    }
    for (const f of snap.openFinds) {
      if (seen.has(f.id)) continue;
      const findingSvc = (f.service ?? '').trim().toLowerCase();
      if (findingSvc === effectiveId.toLowerCase()) {
        seen.add(f.id);
        findings.push(f);
      } else if (
        !findingSvc &&
        f.repo &&
        linkedRepos.some((lr) => lr.toLowerCase() === f.repo?.toLowerCase())
      ) {
        seen.add(f.id);
        findings.push(f);
      } else if (f.resource_id && f.resource_id.toLowerCase() === effectiveId.toLowerCase()) {
        seen.add(f.id);
        findings.push(f);
      }
    }
  }

  const findingsByCategory: Record<string, ScanFinding[]> = {};
  for (const f of findings) {
    findingsByCategory[f.category] = findingsByCategory[f.category] ?? [];
    findingsByCategory[f.category].push(f);
  }

  const actorNoPrefix = effectiveType === 'actor' ? assetId.replace(/^ip:/i, '').toLowerCase() : '';
  const egressSignalIDs = new Set<string>();
  const recentSignals = snap.signals24h
    .filter((sig) => {
      const effLow = effectiveId.toLowerCase();
      const sigSvc = (sig.attrs?.service ?? sig.attrs?.baseline_scope ?? '').toLowerCase();
      if (
        sigSvc === effLow ||
        (sig.entity_id ?? '').toLowerCase() === effLow ||
        (actorNoPrefix !== '' &&
          ((sig.entity_id ?? '').toLowerCase() === actorNoPrefix ||
            (sig.attrs?.src_ip ?? '').toLowerCase() === actorNoPrefix ||
            (sig.attrs?.client_ip ?? '').toLowerCase() === actorNoPrefix))
      ) {
        return true;
      }
      if (
        effectiveType === 'waf' &&
        ((sig.dedup_key ?? '').toLowerCase().startsWith(`waf:${effLow}:`) ||
          wafProtectedSvcs.has((sig.attrs?.service ?? '').toLowerCase()))
      ) {
        return true;
      }
      if (effectiveType === 'egress') {
        const dstHost = (sig.attrs?.dst_host ?? '').trim().toLowerCase();
        const upHost = (sig.attrs?.upstream_host ?? '').trim().toLowerCase();
        const bVal = (sig.attrs?.baseline_value ?? '').trim().toLowerCase();
        if (
          dstHost === effLow ||
          upHost === effLow ||
          bVal === effLow ||
          bVal.startsWith(`${effLow}|`)
        ) {
          egressSignalIDs.add(sig.id);
          return true;
        }
      }
      return false;
    })
    .slice(0, 15);

  const stories = snap.stories.filter(
    (st) =>
      (effectiveType === 'actor' &&
        (st.primary_actor ?? '').toLowerCase() === assetId.toLowerCase()) ||
      st.affected_services.some((s) => {
        const low = s.toLowerCase();
        return (
          low === effectiveId.toLowerCase() ||
          (effectiveType === 'egress' && egressCallers.has(low)) ||
          (effectiveType === 'waf' && wafProtectedSvcs.has(low))
        );
      }) ||
      (effectiveType === 'egress' && st.signal_ids.some((sid) => egressSignalIDs.has(sid))) ||
      st.affected_assets.some((a) => a.toLowerCase() === `${effectiveType}:${effectiveId}`.toLowerCase())
  );

  const recentTraces: CommandTraceSummary[] = sql
    .exec<{
      trace_id: string;
      span_id: string;
      operation: string;
      status_code: string;
      duration_ns: number;
      timestamp: number;
    }>(
      `SELECT trace_id, span_id, operation, status_code, duration_ns, timestamp
       FROM spans WHERE tenant_id = ? AND LOWER(service) = LOWER(?)
       ORDER BY timestamp DESC LIMIT 12`,
      tenantId,
      effectiveId
    )
    .map((r) => ({
      trace_id: asStr(r.trace_id),
      span_id: asStr(r.span_id),
      operation: asStr(r.operation),
      status_code: asStr(r.status_code),
      duration_ms: asNum(r.duration_ns) / 1e6,
      timestamp: asNum(r.timestamp),
    }));

  const containers = snap.assets.filter(
    (a) =>
      a.asset_type === 'container' &&
      (a.service ?? '').toLowerCase() === effectiveId.toLowerCase()
  );

  return {
    asset_type: assetType,
    asset_id: assetId,
    resolved_target: resolvedTarget,
    asset,
    drift: snap.driftBySvc.get(effectiveId.toLowerCase()),
    toxic: snap.toxicBySvc.get(effectiveId.toLowerCase()),
    red: {
      calls,
      errors,
      error_rate: calls > 0 ? Math.round((errors * 10000) / calls) / 100 : 0,
      has_spans: Boolean(redStats?.has_spans),
      ...(redStats?.has_spans
        ? {
            p50_ms: redStats.p50_ms,
            p95_ms: redStats.p95_ms,
            p99_ms: redStats.p99_ms,
          }
        : {}),
    },
    waf: {
      blocked_count: wafBlocked,
      allowed_count: wafAllowed,
      range: snap.rangeLabel,
    },
    containers,
    observed_egress: observedEgress,
    observed_tls_issuers: observedTLSIssuers,
    findings,
    findings_by_category: findingsByCategory,
    stories,
    recent_signals: recentSignals,
    recent_traces: recentTraces,
    mappings,
    linked_repos: linkedRepos.length ? linkedRepos : undefined,
  };
}

export function listCommandStories(
  sql: SqlAdapter,
  tenantId: string,
  opts: { status?: string; severity?: string; service?: string; actor?: string; limit?: number }
): AttackStory[] {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (opts.status && opts.status !== 'all') {
    if (opts.status === 'active') clauses.push(`status IN ('open', 'investigating')`);
    else {
      clauses.push('status = ?');
      params.push(opts.status);
    }
  }
  if (opts.severity && opts.severity !== 'all') {
    clauses.push('LOWER(severity) = LOWER(?)');
    params.push(opts.severity);
  }
  if (opts.actor) {
    clauses.push('LOWER(primary_actor) = LOWER(?)');
    params.push(opts.actor);
  }
  const limit = Math.min(Math.max(opts.limit ?? 100, 1), 500);
  params.push(limit);

  let stories = sql
    .exec(
      `SELECT * FROM attack_stories WHERE ${clauses.join(' AND ')} ORDER BY last_seen_ts DESC LIMIT ?`,
      ...params
    )
    .map(rowToStory);

  if (opts.service) {
    const svcLow = opts.service.toLowerCase();
    stories = stories.filter((s) =>
      s.affected_services.some((x) => x.toLowerCase() === svcLow)
    );
  }
  return reconcileStoriesWithLiveSignals(sql, tenantId, stories);
}

export function getCommandStory(
  sql: SqlAdapter,
  tenantId: string,
  id: string
): AttackStory | null {
  const rows = sql.exec(
    `SELECT * FROM attack_stories WHERE tenant_id = ? AND id = ?`,
    tenantId,
    id
  );
  if (!rows[0]) return null;
  return reconcileStoriesWithLiveSignals(sql, tenantId, [rowToStory(rows[0])])[0];
}

export function updateCommandStoryStatus(
  sql: SqlAdapter,
  tenantId: string,
  id: string,
  statusRaw: string
): AttackStory | null {
  const status = statusRaw.trim().toLowerCase();
  if (!['open', 'investigating', 'contained', 'false_positive'].includes(status)) {
    throw new Error(
      `invalid story status "${statusRaw}" (expected open, investigating, contained, or false_positive)`
    );
  }
  const existing = getCommandStory(sql, tenantId, id);
  if (!existing) return null;
  const suppressedUntil =
    status === 'false_positive' ? nowNs() + 24 * 3600 * 1e9 : 0;
  sql.exec(
    `UPDATE attack_stories SET status = ?, suppressed_until = ? WHERE tenant_id = ? AND id = ?`,
    status,
    suppressedUntil,
    tenantId,
    id
  );
  invalidateFleetCache(sql, tenantId);
  return { ...existing, status, suppressed_until: suppressedUntil || undefined };
}

export function promoteCommandStory(
  sql: SqlAdapter,
  tenantId: string,
  id: string,
  assignee?: string
): { caseRecord: CaseRecord; story: AttackStory } | null {
  const story = getCommandStory(sql, tenantId, id);
  if (!story) return null;
  if (story.case_id) {
    const existingRow = sql.exec(
      `SELECT * FROM cases WHERE tenant_id = ? AND id = ?`,
      tenantId,
      story.case_id
    )[0];
    if (existingRow) {
      const existingCase: CaseRecord = {
        id: asStr(existingRow.id),
        tenant_id: asStr(existingRow.tenant_id),
        title: asStr(existingRow.title),
        description: asStr(existingRow.description) || undefined,
        severity: asStr(existingRow.severity),
        status: asStr(existingRow.status),
        assignee: asStr(existingRow.assignee) || undefined,
        signal_ids: safeJsonParse<string[]>(existingRow.signal_ids, []),
        log_seqs: safeJsonParse<number[]>(existingRow.log_seqs, []),
        trace_ids: safeJsonParse<string[]>(existingRow.trace_ids, []),
        ioc_tags: safeJsonParse<string[]>(existingRow.ioc_tags, []),
        created_at: asNum(existingRow.created_at),
        updated_at: asNum(existingRow.updated_at),
      };
      return { caseRecord: existingCase, story };
    }
  }
  const now = nowNs();
  const caseId = randomId();
  const caseRec: CaseRecord = {
    id: caseId,
    tenant_id: tenantId,
    title: story.title,
    description: `Promoted from Attack Story ${story.id}. Affected services: ${story.affected_services.join(', ')}`,
    severity: story.severity,
    status: 'investigating',
    assignee: assignee?.trim() || undefined,
    signal_ids: story.signal_ids,
    trace_ids: story.trace_ids,
    ioc_tags: story.primary_actor ? [story.primary_actor] : [],
    created_at: now,
    updated_at: now,
  };
  sql.exec(
    `INSERT INTO cases (
      id, tenant_id, title, description, severity, status, assignee,
      signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)`,
    caseRec.id,
    tenantId,
    caseRec.title,
    caseRec.description ?? '',
    caseRec.severity,
    caseRec.status,
    caseRec.assignee ?? '',
    JSON.stringify(caseRec.signal_ids ?? []),
    JSON.stringify(caseRec.trace_ids ?? []),
    JSON.stringify(caseRec.ioc_tags ?? []),
    now,
    now
  );
  sql.exec(
    `UPDATE attack_stories SET status = 'investigating', case_id = ? WHERE tenant_id = ? AND id = ?`,
    caseId,
    tenantId,
    id
  );
  invalidateFleetCache(sql, tenantId);
  return {
    caseRecord: caseRec,
    story: { ...story, status: 'investigating', case_id: caseId },
  };
}

export function listCommandMappings(sql: SqlAdapter, tenantId: string): AssetMapping[] {
  return sql
    .exec(`SELECT * FROM asset_mappings WHERE tenant_id = ? ORDER BY created_at DESC`, tenantId)
    .map(rowToMapping);
}

export function upsertCommandMapping(
  sql: SqlAdapter,
  tenantId: string,
  input: {
    match_kind: string;
    pattern: string;
    target_asset_type: string;
    target_asset_id: string;
  }
): AssetMapping {
  const matchKind = input.match_kind.trim().toLowerCase();
  const pattern = input.pattern.trim();
  const targetType = input.target_asset_type.trim().toLowerCase() || 'service';
  const targetId = input.target_asset_id.trim();
  if (!['repo', 'waf_host', 'waf_webacl', 'dast_host', 'cloud_arn_prefix', 'db_host'].includes(matchKind)) {
    throw new Error(`invalid match_kind "${input.match_kind}"`);
  }
  if (!pattern || !targetId) {
    throw new Error('pattern and target_asset_id are required');
  }
  const now = nowNs();
  const id = randomId();
  sql.exec(
    `INSERT INTO asset_mappings (id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant_id, match_kind, pattern) DO UPDATE SET
       target_asset_type = excluded.target_asset_type,
       target_asset_id = excluded.target_asset_id`,
    id,
    tenantId,
    matchKind,
    pattern,
    targetType,
    targetId,
    now
  );
  const row = sql.exec(
    `SELECT * FROM asset_mappings WHERE tenant_id = ? AND match_kind = ? AND pattern = ?`,
    tenantId,
    matchKind,
    pattern
  )[0];
  invalidateFleetCache(sql, tenantId);
  return rowToMapping(row);
}

export function deleteCommandMapping(sql: SqlAdapter, tenantId: string, id: string): boolean {
  const existing = sql.exec(
    `SELECT id FROM asset_mappings WHERE tenant_id = ? AND id = ?`,
    tenantId,
    id
  );
  if (existing.length === 0) return false;
  sql.exec(`DELETE FROM asset_mappings WHERE tenant_id = ? AND id = ?`, tenantId, id);
  invalidateFleetCache(sql, tenantId);
  return true;
}

export function trustCommandBaseline(
  sql: SqlAdapter,
  tenantId: string,
  input: { scope_key: string; kind: string; value: string }
): TenantBaseline {
  const scopeKey = input.scope_key.trim();
  const kind = input.kind.trim().toLowerCase();
  const value = input.value.trim();
  if (!scopeKey || !kind || !value) {
    throw new Error('scope_key, kind, and value are required');
  }
  const now = nowNs();
  sql.exec(
    `INSERT INTO tenant_baselines (tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count)
     VALUES (?, ?, ?, ?, 'trusted', ?, ?, 0, 1)
     ON CONFLICT(tenant_id, scope_key, kind, value) DO UPDATE SET
       state = 'trusted',
       last_seen_ts = excluded.last_seen_ts`,
    tenantId,
    scopeKey,
    kind,
    value,
    now,
    now
  );

  // Resolve matching behavioral anomaly signals immediately.
  const sigs = sql.exec<{ id: string; attrs: string }>(
    `SELECT id, attrs FROM security_signals WHERE tenant_id = ? AND status IN ('open', 'triaging')`,
    tenantId
  );
  const benignIds = new Set<string>();
  for (const s of sigs) {
    const attrs = safeJsonParse<Record<string, string>>(s.attrs, {});
    if (
      attrs.signal_origin === 'behavioral_anomaly' &&
      (attrs.baseline_scope ?? '').toLowerCase() === scopeKey.toLowerCase() &&
      (attrs.baseline_kind ?? '').toLowerCase() === kind &&
      attrs.baseline_value === value
    ) {
      sql.exec(
        `UPDATE security_signals SET status = 'benign' WHERE tenant_id = ? AND id = ?`,
        tenantId,
        s.id
      );
      benignIds.add(s.id);
    }
  }
  if (benignIds.size > 0) {
    for (const st of sql.exec<{ id: string; signal_ids: string }>(
      `SELECT id, signal_ids FROM attack_stories WHERE tenant_id = ?`,
      tenantId
    )) {
      const ids = safeJsonParse<string[]>(st.signal_ids, []);
      const nextIds = ids.filter((id) => !benignIds.has(id));
      if (nextIds.length !== ids.length) {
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

  const row = sql.exec(
    `SELECT * FROM tenant_baselines WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?`,
    tenantId,
    scopeKey,
    kind,
    value
  )[0];
  invalidateFleetCache(sql, tenantId);
  return rowToBaseline(row);
}

export { severityRank };
