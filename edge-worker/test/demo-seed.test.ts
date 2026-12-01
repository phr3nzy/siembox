import { describe, expect, it } from 'vitest';
import {
  DEMO_REFRESH_INTERVAL_NS,
  DEMO_SEED_VERSION,
  DEMO_TENANT_ID,
  ensureDemoWorkspaceSeeded,
  refreshDemoTimestamps,
} from '../src/demo-seed';
import { BlobStorage } from '../src/storage';
import { DEMO_PUBLIC_API_KEY, nowNs } from '../src/types';
import { WorkspaceCore, initWorkspaceSchema } from '../src/workspace-core';
import {
  createMockR2Bucket,
  createNodeSqlAdapter,
  createTestWorkspace,
  loginAsOwner,
  reqJSON,
} from './helpers';

const LEGACY_REFERENCE_RE = /\b(legacy-v1-api|legacy-v1-db|legacy-secrets)\b/i;

function collectAllStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectAllStrings(item, out);
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      collectAllStrings(v, out);
    }
  }
  return out;
}

describe('synthetic demo workspace seeder', () => {
  it('populates rich live-windowed commerce data across every UI surface for unauthenticated & demo-key callers', async () => {
    const { core, sql } = createTestWorkspace({
      env: { SIEMBOX_DEMO_MODE: 'true' },
    });

    // 1. Auth status (unauthenticated visitor -> demo_enabled + demo_api_key; demo header/key -> readonly_demo principal)
    const authRes = await reqJSON<{
      demo_enabled: boolean;
      demo_api_key: string;
      single_org: boolean;
      principal: null | Record<string, unknown>;
    }>(core, 'GET', '/api/v1/auth/status');
    expect(authRes.status).toBe(200);
    expect(authRes.data.demo_enabled).toBe(true);
    expect(authRes.data.demo_api_key).toBe(DEMO_PUBLIC_API_KEY);
    expect(authRes.data.single_org).toBe(true);
    expect(authRes.data.principal).toBeNull();

    const authDemoHeaderRes = await reqJSON<{
      demo_enabled: boolean;
      principal: { tenant_id: string; scope: string; is_demo: boolean } | null;
    }>(core, 'GET', '/api/v1/auth/status', { headers: { 'X-Siembox-Demo': '1' } });
    expect(authDemoHeaderRes.status).toBe(200);
    expect(authDemoHeaderRes.data.principal).toMatchObject({
      tenant_id: 'demo',
      scope: 'readonly_demo',
      is_demo: true,
    });

    const authDemoKeyRes = await reqJSON<{
      principal: { tenant_id: string; scope: string; key_id?: string; is_demo: boolean } | null;
    }>(core, 'GET', '/api/v1/auth/status', { token: DEMO_PUBLIC_API_KEY });
    expect(authDemoKeyRes.status).toBe(200);
    expect(authDemoKeyRes.data.principal).toMatchObject({
      tenant_id: 'demo',
      scope: 'readonly_demo',
      key_id: 'demo-public-key',
      is_demo: true,
    });

    // Explicit demo header and demo bearer token both resolve identically
    const demoHeaderSitrep = await reqJSON<Record<string, unknown>>(
      core,
      'GET',
      '/api/v1/command/sitrep?range=24h',
      { headers: { 'X-Siembox-Demo': '1' } }
    );
    expect(demoHeaderSitrep.status).toBe(200);

    const demoKeySitrep = await reqJSON<{
      range: string;
      summary: {
        active_stories: number;
        critical_stories: number;
        high_stories: number;
        toxic_count: number;
        top_toxic_service?: string;
        top_toxic_score?: number;
        drifted_services: number;
        verified_services: number;
        unscanned_services: number;
        anomalies_24h: number;
        posture: Record<string, number>;
      };
      stories: Array<{ id: string }>;
      toxic_combinations: Array<{ service: string; score: number }>;
    }>(core, 'GET', '/api/v1/command/sitrep?range=24h', { token: DEMO_PUBLIC_API_KEY });
    expect(demoKeySitrep.status).toBe(200);

    // 2. Command Posture Sitrep (24h & 1h windows)
    const sitrep24 = demoKeySitrep.data;
    expect(sitrep24.summary.posture.waf_blocks).toBeGreaterThan(0);
    expect(sitrep24.summary.posture.waf_allows).toBeGreaterThan(sitrep24.summary.posture.waf_blocks);
    expect(sitrep24.summary.active_stories).toBeGreaterThanOrEqual(3);
    expect(sitrep24.summary.anomalies_24h).toBeGreaterThanOrEqual(2);
    for (const pillar of ['sast', 'dast', 'sca', 'secret', 'iac', 'misconfig', 'container']) {
      expect(sitrep24.summary.posture[pillar], `pillar ${pillar}`).toBeGreaterThan(0);
    }
    expect(sitrep24.summary.drifted_services).toBeGreaterThanOrEqual(1);
    expect(sitrep24.summary.verified_services).toBeGreaterThanOrEqual(1);
    expect(sitrep24.summary.unscanned_services).toBeGreaterThanOrEqual(1);
    expect(sitrep24.summary.top_toxic_score).toBe(100);
    expect(sitrep24.toxic_combinations.length).toBeGreaterThanOrEqual(2);
    expect(sitrep24.toxic_combinations.some((t) => t.service === 'checkout-api' && t.score === 100)).toBe(true);
    expect(sitrep24.toxic_combinations.some((t) => t.service === 'api-gateway' && t.score === 100)).toBe(true);
    expect(sitrep24.stories.length).toBeGreaterThanOrEqual(3);

    const sitrep1h = await reqJSON<{
      summary: {
        active_stories: number;
        anomalies_24h: number;
        posture: Record<string, number>;
      };
    }>(core, 'GET', '/api/v1/command/sitrep?range=1h');
    expect(sitrep1h.status).toBe(200);
    expect(sitrep1h.data.summary.posture.waf_blocks).toBeGreaterThan(0);
    expect(sitrep1h.data.summary.posture.waf_allows).toBeGreaterThan(0);
    expect(sitrep1h.data.summary.active_stories).toBeGreaterThanOrEqual(3);
    expect(sitrep1h.data.summary.anomalies_24h).toBeGreaterThanOrEqual(2);

    // 3. Tactical Command Graph & Asset Dossiers
    const graphRes = await reqJSON<{
      nodes: Array<{
        id: string;
        asset_type: string;
        posture_counts?: Record<string, number>;
        drift_status?: string;
      }>;
      edges: Array<{ source: string; target: string; calls?: number; blocked_count?: number }>;
    }>(core, 'GET', '/api/v1/command/graph?range=24h');
    expect(graphRes.status).toBe(200);
    const nodeIds = new Set(graphRes.data.nodes.map((n) => n.id));
    for (const expected of [
      'service:checkout-api',
      'service:storefront-web',
      'service:api-gateway',
      'service:auth-service',
      'service:billing-worker',
      'datastore:orders-db',
      'datastore:session-cache',
      'datastore:payments-db',
      'waf:cloudflare-edge',
      'waf:prod-api-waf',
      'repo:acme/commerce-mono',
      'egress:45.155.205.42',
    ]) {
      expect(nodeIds.has(expected), `missing graph node ${expected}`).toBe(true);
    }
    const ordersDbNode = graphRes.data.nodes.find((n) => n.id === 'datastore:orders-db');
    expect(ordersDbNode?.posture_counts?.misconfig).toBeGreaterThan(0);
    expect(graphRes.data.edges.some((e) => (e.calls ?? 0) > 0)).toBe(true);

    const checkoutDossier = await reqJSON<{
      drift: { status: string };
      findings: Array<{ rule_id: string; scanner: string; code_snippet?: string }>;
      observed_egress: Array<{ host: string; state?: string }>;
      observed_tls_issuers: Array<{ upstream_host: string; issuer: string; state?: string }>;
      recent_traces: Array<{ trace_id: string }>;
    }>(core, 'GET', '/api/v1/command/assets/service/checkout-api');
    expect(checkoutDossier.status).toBe(200);
    expect(checkoutDossier.data.drift.status).toBe('drifted');
    expect(checkoutDossier.data.findings.length).toBeGreaterThanOrEqual(4);
    expect(
      checkoutDossier.data.findings.some(
        (f) => f.scanner === 'semgrep' && (f.code_snippet ?? '').includes('$queryRawUnsafe')
      )
    ).toBe(true);
    expect(
      checkoutDossier.data.observed_egress.some(
        (b) => b.host.includes('45.155.205.42') && b.state === 'anomalous'
      )
    ).toBe(true);
    expect(
      checkoutDossier.data.observed_tls_issuers.some(
        (t) => t.issuer.includes('Rogue-Intermediate-CA') && t.state === 'anomalous'
      )
    ).toBe(true);
    expect(checkoutDossier.data.recent_traces.length).toBeGreaterThan(0);

    const storefrontDossier = await reqJSON<{
      drift: { status: string };
      findings: Array<{ scanner: string; cve?: string }>;
    }>(core, 'GET', '/api/v1/command/assets/service/storefront-web');
    expect(storefrontDossier.status).toBe(200);
    expect(storefrontDossier.data.drift.status).toBe('verified');
    expect(storefrontDossier.data.findings.some((f) => f.cve === 'CVE-2025-29927')).toBe(true);
    expect(storefrontDossier.data.findings.some((f) => f.scanner === 'nuclei')).toBe(true);

    const ordersDossier = await reqJSON<{
      findings: Array<{ scanner: string; rule_id: string }>;
    }>(core, 'GET', '/api/v1/command/assets/datastore/orders-db');
    expect(ordersDossier.status).toBe(200);
    expect(
      ordersDossier.data.findings.some(
        (f) => f.scanner === 'prowler' && f.rule_id === 'rds_instance_no_public_access'
      )
    ).toBe(true);

    // 4. Attack Stories
    const storiesRes = await reqJSON<{ stories: Array<{ id: string; timeline: unknown[] }> }>(
      core,
      'GET',
      '/api/v1/command/stories'
    );
    expect(storiesRes.status).toBe(200);
    expect(storiesRes.data.stories.length).toBeGreaterThanOrEqual(3);
    const firstStoryId = storiesRes.data.stories[0].id;
    const storyDetail = await reqJSON<{
      story: { id: string; timeline: unknown[]; signal_ids: string[] };
    }>(core, 'GET', `/api/v1/command/stories/${firstStoryId}`);
    expect(storyDetail.status).toBe(200);
    expect(storyDetail.data.story.timeline.length).toBeGreaterThan(0);
    expect(storyDetail.data.story.signal_ids.length).toBeGreaterThan(0);

    // 5. Overview & Explorer SiQL Queries
    const overviewRes = await reqJSON<{
      tenant_id: string;
      hot_events: number;
      open_cases: number;
      active_services: number;
      service_edges: number;
      signals_by_status: Record<string, number>;
      streams: Array<{ signal: string; total_rows: number }>;
      services: Array<{ service: string; requests: number; errors: number }>;
      top_entities: unknown[];
    }>(core, 'GET', '/api/v1/overview');
    expect(overviewRes.status).toBe(200);
    expect(overviewRes.data.tenant_id).toBe('demo');
    const streamRows = new Map(overviewRes.data.streams.map((s) => [s.signal, s.total_rows]));
    expect(streamRows.get('logs')).toBeGreaterThan(0);
    expect(streamRows.get('spans')).toBeGreaterThan(0);
    expect(streamRows.get('metrics')).toBeGreaterThan(0);
    expect(
      (overviewRes.data.signals_by_status.open ?? 0) +
        (overviewRes.data.signals_by_status.triaging ?? 0) +
        (overviewRes.data.signals_by_status.escalated ?? 0)
    ).toBeGreaterThan(0);
    expect(overviewRes.data.services.length).toBeGreaterThanOrEqual(5);
    expect(overviewRes.data.services.some((s) => s.errors > 0)).toBe(true);
    expect(overviewRes.data.open_cases).toBeGreaterThanOrEqual(2);
    expect(overviewRes.data.top_entities.length).toBeGreaterThanOrEqual(6);
    expect(overviewRes.data.service_edges).toBeGreaterThan(0);

    for (const q of [
      'logs | where severity == "ERROR" | limit 50',
      'spans | limit 20',
      'metrics | limit 20',
      'signals | limit 20',
      'findings | limit 20',
      'stories | limit 20',
      'audit | limit 20',
    ]) {
      const qRes = await reqJSON<{ rows?: unknown[] }>(core, 'POST', '/api/v1/query', {
        body: { query: q },
      });
      expect(qRes.status, `SiQL ${q}`).toBe(200);
      expect((qRes.data.rows ?? []).length, `SiQL rows for ${q}`).toBeGreaterThan(0);
    }

    // 6. Traces Waterfall & Topology
    const tracesRes = await reqJSON<{ traces: Array<{ trace_id: string }> }>(
      core,
      'GET',
      '/api/v1/traces'
    );
    expect(tracesRes.status).toBe(200);
    expect(tracesRes.data.traces.length).toBeGreaterThanOrEqual(4);

    const traceId = tracesRes.data.traces[0].trace_id;
    const waterfallRes = await reqJSON<{ spans: unknown[]; logs: unknown[] }>(
      core,
      'GET',
      `/api/v1/traces/${traceId}`
    );
    expect(waterfallRes.status).toBe(200);
    expect(waterfallRes.data.spans.length).toBeGreaterThan(0);

    const topoRes = await reqJSON<{ nodes: unknown[]; edges: unknown[] }>(
      core,
      'GET',
      '/api/v1/topology'
    );
    expect(topoRes.status).toBe(200);
    expect(topoRes.data.nodes.length).toBeGreaterThanOrEqual(5);
    expect(topoRes.data.edges.length).toBeGreaterThan(0);

    // 7. Metrics (default 1h window + trace exemplars)
    const metricNamesRes = await reqJSON<{ names: string[] }>(core, 'GET', '/api/v1/metrics/names');
    expect(metricNamesRes.status).toBe(200);
    expect(metricNamesRes.data.names).toContain('http.server.duration_ms');
    expect(metricNamesRes.data.names).toContain('system.cpu.utilization');
    expect(metricNamesRes.data.names).toContain('siem.waf.blocked_requests');

    const metricSeriesRes = await reqJSON<{
      series: Array<{
        service: string;
        points: Array<{ timestamp: number; value: number; exemplar_trace_id?: string }>;
      }>;
    }>(core, 'GET', '/api/v1/metrics/series?name=http.server.duration_ms');
    expect(metricSeriesRes.status).toBe(200);
    expect(metricSeriesRes.data.series.length).toBeGreaterThan(0);
    expect(
      metricSeriesRes.data.series.some((s) => s.points.some((p) => Boolean(p.exemplar_trace_id)))
    ).toBe(true);

    // 8. SIEM (Signals, MITRE, Entities, Rules, Cases + Comments)
    const signalsRes = await reqJSON<{ signals: Array<{ id: string }> }>(
      core,
      'GET',
      '/api/v1/siem/signals'
    );
    expect(signalsRes.status).toBe(200);
    expect(signalsRes.data.signals.length).toBeGreaterThanOrEqual(7);

    const mitreRes = await reqJSON<{
      tactics: Array<{
        name: string;
        techniques: Array<{ id: string; active_signals: number }>;
      }>;
    }>(core, 'GET', '/api/v1/siem/mitre');
    expect(mitreRes.status).toBe(200);
    expect(
      mitreRes.data.tactics.some((t) => t.techniques.some((tech) => tech.active_signals > 0))
    ).toBe(true);

    const entitiesRes = await reqJSON<{
      entities: Array<{ entity_type: string; entity_id: string; score: number }>;
    }>(core, 'GET', '/api/v1/siem/entities');
    expect(entitiesRes.status).toBe(200);
    expect(entitiesRes.data.entities.length).toBeGreaterThanOrEqual(6);
    expect(entitiesRes.data.entities[0].score).toBeGreaterThan(0);

    const rulesRes = await reqJSON<{ rules: Array<{ id: string }> }>(core, 'GET', '/api/v1/siem/rules');
    expect(rulesRes.status).toBe(200);
    expect(rulesRes.data.rules.some((r) => r.id === 'rule-sqli-shell')).toBe(true);
    expect(rulesRes.data.rules.length).toBeGreaterThanOrEqual(6);

    const casesRes = await reqJSON<{ cases: Array<{ id: string }> }>(core, 'GET', '/api/v1/siem/cases');
    expect(casesRes.status).toBe(200);
    expect(casesRes.data.cases.length).toBeGreaterThanOrEqual(2);

    const caseDetailRes = await reqJSON<{ case: { id: string }; comments: unknown[] }>(
      core,
      'GET',
      `/api/v1/siem/cases/${casesRes.data.cases[0].id}`
    );
    expect(caseDetailRes.status).toBe(200);
    expect(caseDetailRes.data.comments.length).toBeGreaterThan(0);

    // 9. Scans Summary, Runs, Findings (including Checkov/Semgrep LoC snippets & resolved finding)
    const scanSummary = await reqJSON<{
      open_findings: number;
      resolved_total: number;
      by_category: Record<string, number>;
      recent_runs: unknown[];
    }>(core, 'GET', '/api/v1/scans/summary');
    expect(scanSummary.status).toBe(200);
    expect(scanSummary.data.recent_runs.length).toBeGreaterThanOrEqual(11);
    expect(scanSummary.data.open_findings).toBeGreaterThan(0);
    expect(scanSummary.data.resolved_total).toBeGreaterThanOrEqual(1);
    for (const cat of ['sast', 'dast', 'sca', 'secret', 'iac', 'misconfig', 'container']) {
      expect(scanSummary.data.by_category[cat], `scan category ${cat}`).toBeGreaterThan(0);
    }

    const scanRuns = await reqJSON<{ runs: Array<{ scanner: string }> }>(core, 'GET', '/api/v1/scans/runs');
    expect(scanRuns.status).toBe(200);
    expect(scanRuns.data.runs.length).toBeGreaterThanOrEqual(11);

    const scanFindings = await reqJSON<{
      findings: Array<{ scanner: string; status: string; code_snippet?: string }>;
    }>(core, 'GET', '/api/v1/scans/findings?limit=100');
    expect(scanFindings.status).toBe(200);
    expect(scanFindings.data.findings.some((f) => f.status === 'resolved')).toBe(true);
    expect(
      scanFindings.data.findings.some(
        (f) => f.scanner === 'checkov' && (f.code_snippet ?? '').includes('cidr_blocks')
      )
    ).toBe(true);
    expect(
      scanFindings.data.findings.some(
        (f) => f.scanner === 'semgrep' && (f.code_snippet ?? '').includes('$queryRawUnsafe')
      )
    ).toBe(true);

    // 10. Settings, Integrations, Users (non-loginable), Hash-Chained Audit Verify
    const intRes = await reqJSON<{ integrations: Array<{ provider: string; discovered: unknown[] }> }>(
      core,
      'GET',
      '/api/v1/integrations'
    );
    expect(intRes.status).toBe(200);
    expect(intRes.data.integrations.length).toBe(3);

    const settingsRes = await reqJSON<{
      tenant_settings: { onboarding_completed: boolean; k2_stream_id: string };
    }>(core, 'GET', '/api/v1/settings');
    expect(settingsRes.status).toBe(200);
    expect(settingsRes.data.tenant_settings.onboarding_completed).toBe(true);
    expect(settingsRes.data.tenant_settings.k2_stream_id).toBe('k2-commerce-edge-logs');

    const usersRes = await reqJSON<{ users: Array<{ email: string; role: string }> }>(
      core,
      'GET',
      '/api/v1/admin/users'
    );
    expect(usersRes.status).toBe(200);
    expect(usersRes.data.users.length).toBe(5);
    expect(new Set(usersRes.data.users.map((u) => u.role))).toEqual(
      new Set(['owner', 'admin', 'analyst', 'operator', 'viewer'])
    );

    const demoLoginDefaultRes = await reqJSON(core, 'POST', '/api/v1/auth/login', {
      body: { email: 'elena.vance@acme-shop.example', password: 'demo' },
    });
    expect(demoLoginDefaultRes.status).toBe(401);

    const demoLoginSlugRes = await reqJSON(core, 'POST', '/api/v1/auth/login', {
      body: { email: 'elena.vance@acme-shop.example', password: 'demo', tenant_slug: 'demo' },
    });
    expect(demoLoginSlugRes.status).toBe(401);

    const demoLoginMarkerRes = await reqJSON(core, 'POST', '/api/v1/auth/login', {
      body: {
        email: 'elena.vance@acme-shop.example',
        password: '$disabled$demo-showcase-user',
        tenant_slug: 'demo',
      },
    });
    expect(demoLoginMarkerRes.status).toBe(401);

    const auditListRes = await reqJSON<{ entries: Array<{ id: string }> }>(
      core,
      'GET',
      '/api/v1/admin/audit'
    );
    expect(auditListRes.status).toBe(200);
    expect(auditListRes.data.entries.length).toBe(6);

    const auditVerifyRes = await reqJSON<{
      valid: boolean;
      checked_entries: number;
      broken_at_seq: number;
    }>(core, 'GET', '/api/v1/admin/audit/verify');
    expect(auditVerifyRes.status).toBe(200);
    expect(auditVerifyRes.data).toMatchObject({
      valid: true,
      checked_entries: 6,
      broken_at_seq: 0,
    });

    // 11. Zero private work references anywhere in demo SQLite tables or API responses
    const allStrings: string[] = [];
    for (const payload of [
      sitrep24,
      graphRes.data,
      checkoutDossier.data,
      storefrontDossier.data,
      ordersDossier.data,
      storiesRes.data,
      overviewRes.data,
      signalsRes.data,
      entitiesRes.data,
      rulesRes.data,
      casesRes.data,
      scanFindings.data,
      intRes.data,
      usersRes.data,
      auditListRes.data,
    ]) {
      collectAllStrings(payload, allStrings);
    }
    collectAllStrings(sql.exec(`SELECT * FROM tenants WHERE id = ?`, DEMO_TENANT_ID), allStrings);
    for (const tbl of [
      'tenant_settings',
      'logs',
      'spans',
      'metrics',
      'security_signals',
      'entity_risks',
      'siem_rules',
      'cases',
      'case_comments',
      'runtime_assets',
      'tenant_baselines',
      'attack_stories',
      'waf_hourly_stats',
      'scan_runs',
      'scan_findings',
      'audit_logs',
      'users',
      'integrations',
      'asset_mappings',
    ]) {
      const rows = sql.exec(`SELECT * FROM ${tbl} WHERE tenant_id = ?`, DEMO_TENANT_ID);
      collectAllStrings(rows, allStrings);
    }
    const offending = allStrings.filter((s) => LEGACY_REFERENCE_RE.test(s));
    expect(offending).toEqual([]);
    expect(allStrings).toContain('acme/commerce-mono');
    expect(allStrings).toContain('checkout-api');
  });

  it('enforces read-only 403 on all mutating endpoints for unauthenticated & demo API key callers', async () => {
    const { core } = createTestWorkspace({
      env: { SIEMBOX_DEMO_MODE: 'true' },
    });

    const apiMutatingEndpoints: Array<[string, string, Record<string, unknown>?]> = [
      ['POST', '/api/v1/siem/cases', { title: 'x' }],
      ['PATCH', '/api/v1/siem/signals/demo-sig-cf-waf', { status: 'benign' }],
      ['POST', '/api/v1/siem/rules', { title: 'r', yaml_body: 'id: r\ntitle: r' }],
      ['PATCH', '/api/v1/scans/findings/fnd-demo-01', { status: 'resolved' }],
      ['POST', '/api/v1/command/stories/demo-story-checkout-compromise/promote', {}],
      ['PATCH', '/api/v1/command/stories/demo-story-checkout-compromise', { status: 'contained' }],
      [
        'POST',
        '/api/v1/command/mappings',
        { match_kind: 'repo', pattern: 'a/b', target_asset_type: 'service', target_asset_id: 's' },
      ],
      [
        'POST',
        '/api/v1/command/baselines/trust',
        { scope_key: 'checkout-api', kind: 'egress_dest', value: '45.155.205.42' },
      ],
      ['PATCH', '/api/v1/settings', { retention_logs_days: 7 }],
      ['POST', '/api/v1/settings/cleanup', { dry_run: true }],
      ['POST', '/api/v1/integrations', { provider: 'github', name: 'x' }],
      ['POST', '/api/v1/admin/keys', { name: 'new', scope: 'ingest' }],
      ['POST', '/api/v1/admin/users', { email: 'x@example.com', password: 'password123', role: 'viewer' }],
      ['POST', '/api/v1/admin/webhooks', { name: 'hook', url: 'https://example.com' }],
    ];

    for (const [method, path, body] of apiMutatingEndpoints) {
      const unauthRes = await reqJSON(core, method, path, { body });
      expect(unauthRes.status, `unauth ${method} ${path}`).toBe(403);

      const demoKeyRes = await reqJSON(core, method, path, {
        token: DEMO_PUBLIC_API_KEY,
        body,
      });
      expect(demoKeyRes.status, `demo key ${method} ${path}`).toBe(403);
    }

    // Ingest and /mcp require bearer token (401 unauthenticated) and block demo key (403)
    const tokenProtectedMutating: Array<[string, string, unknown]> = [
      ['POST', '/v1/logs', { resourceLogs: [] }],
      ['POST', '/v1/traces', { resourceSpans: [] }],
      ['POST', '/v1/metrics', { resourceMetrics: [] }],
      ['POST', '/api/v1/ingest/ndjson', '{}'],
      ['POST', '/api/v1/ingest/syslog', '<14>test'],
      ['POST', '/api/v1/ingest/scan', '{}'],
      ['POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }],
    ];

    for (const [method, path, body] of tokenProtectedMutating) {
      const unauthRes = await reqJSON(core, method, path, { body });
      expect(unauthRes.status, `unauth ${method} ${path}`).toBe(401);

      const demoKeyRes = await reqJSON(core, method, path, {
        token: DEMO_PUBLIC_API_KEY,
        body,
      });
      expect(demoKeyRes.status, `demo key ${method} ${path}`).toBe(403);
    }
  });

  it('upgrades a minimal pre-existing demo tenant idempotently while keeping default tenant completely isolated', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const { bucket } = createMockR2Bucket();
    const baseEnv = {
      SIEMBOX_ENCRYPTION_KEY: 'test-encryption-key-material-32bytes',
      SIEMBOX_OWNER_EMAIL: 'owner@siembox.test',
      SIEMBOX_OWNER_PASSWORD: 'OwnerPassword123!',
      R2_BUCKET: bucket,
    };

    // Step A: Boot once with SIEMBOX_DEMO_MODE=false and populate default tenant data
    const prodCore = new WorkspaceCore({
      sql,
      env: { ...baseEnv, SIEMBOX_DEMO_MODE: 'false' },
      doId: 'test-do-id-001',
    });
    const ownerToken = await loginAsOwner(prodCore);

    const ingestRes = await reqJSON(prodCore, 'POST', '/v1/logs', {
      token: ownerToken,
      body: {
        resourceLogs: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'priv-svc' } }] },
            scopeLogs: [
              {
                logRecords: [
                  {
                    timeUnixNano: String(nowNs()),
                    severityText: 'ERROR',
                    body: { stringValue: 'private tenant sentinel log' },
                  },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(ingestRes.status).toBe(200);

    // Step B: Simulate legacy pre-existing minimal demo tenant WITHOUT demo_seed_meta
    sql.exec(
      `INSERT INTO tenants (id, slug, name, quota_bytes, is_demo, created_at)
       VALUES ('demo', 'demo', 'Siembox Live Demo', 1000000, 1, 1000)`
    );
    sql.exec(
      `INSERT INTO tenant_settings (tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days, onboarding_completed, updated_at)
       VALUES ('demo', 30, 30, 90, 1, 1000)`
    );

    const beforeDefaultLogs = sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM logs WHERE tenant_id = 'default'`
    )[0].c;
    const beforeDefaultUsers = sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM users WHERE tenant_id = 'default'`
    )[0].c;
    const beforeDefaultAudit = sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM audit_logs WHERE tenant_id = 'default'`
    )[0].c;

    // Step C: Boot new worker instance with SIEMBOX_DEMO_MODE=true -> triggers upgrade
    const demoBootCore = new WorkspaceCore({
      sql,
      env: { ...baseEnv, SIEMBOX_DEMO_MODE: 'true' },
      doId: 'test-do-id-001',
    });

    const sitrep = await reqJSON<{ summary: { active_stories: number } }>(
      demoBootCore,
      'GET',
      '/api/v1/command/sitrep?range=24h'
    );
    expect(sitrep.status).toBe(200);
    expect(sitrep.data.summary.active_stories).toBeGreaterThanOrEqual(3);

    const meta = sql.exec<{ seed_version: string }>(
      `SELECT seed_version FROM demo_seed_meta WHERE tenant_id = 'demo'`
    );
    expect(meta[0]?.seed_version).toBe(DEMO_SEED_VERSION);

    // Step D: Re-run seeder at same timestamp -> strict no-op without duplicates
    const blobs = new BlobStorage(sql, bucket);
    const secondRun = await ensureDemoWorkspaceSeeded(sql, blobs, nowNs());
    expect(secondRun).toEqual({ seeded: false, refreshed: false });

    // Force version upgrade re-seed -> replaces mutable rows without breaking immutable audit_logs
    sql.exec(`UPDATE demo_seed_meta SET seed_version = 'v0.0.0-old' WHERE tenant_id = 'demo'`);
    const upgradeRun = await ensureDemoWorkspaceSeeded(sql, blobs, nowNs());
    expect(upgradeRun).toEqual({ seeded: true, refreshed: false });

    const auditCountDemo = sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM audit_logs WHERE tenant_id = 'demo'`
    )[0].c;
    expect(auditCountDemo).toBe(6);

    const auditVerify = await reqJSON<{ valid: boolean; checked_entries: number }>(
      demoBootCore,
      'GET',
      '/api/v1/admin/audit/verify'
    );
    expect(auditVerify.data).toMatchObject({ valid: true, checked_entries: 6 });

    // Step E: Default tenant completely untouched; authenticated owner stays in default even with X-Siembox-Demo header,
    // while unauthenticated / demo-key callers land on demo workspace
    expect(
      sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM logs WHERE tenant_id = 'default'`)[0].c
    ).toBe(beforeDefaultLogs);
    expect(
      sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM users WHERE tenant_id = 'default'`)[0].c
    ).toBe(beforeDefaultUsers);
    expect(
      sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM audit_logs WHERE tenant_id = 'default'`)[0].c
    ).toBe(beforeDefaultAudit);

    const ownerOverview = await reqJSON<{ tenant_id: string; services: Array<{ service: string }> }>(
      demoBootCore,
      'GET',
      '/api/v1/overview',
      { token: ownerToken }
    );
    expect(ownerOverview.status).toBe(200);
    expect(ownerOverview.data.tenant_id).toBe('default');
    expect(ownerOverview.data.services.map((s) => s.service)).toEqual(['priv-svc']);

    const ownerWithDemoHeader = await reqJSON<{
      tenant_id: string;
      services: Array<{ service: string }>;
    }>(demoBootCore, 'GET', '/api/v1/overview', {
      token: ownerToken,
      headers: { 'X-Siembox-Demo': '1' },
    });
    expect(ownerWithDemoHeader.status).toBe(200);
    expect(ownerWithDemoHeader.data.tenant_id).toBe('default');
    expect(ownerWithDemoHeader.data.services.map((s) => s.service)).toEqual(['priv-svc']);

    const demoHeaderOverview = await reqJSON<{
      tenant_id: string;
      services: Array<{ service: string }>;
    }>(demoBootCore, 'GET', '/api/v1/overview', { headers: { 'X-Siembox-Demo': '1' } });
    expect(demoHeaderOverview.status).toBe(200);
    expect(demoHeaderOverview.data.tenant_id).toBe('demo');
    expect(demoHeaderOverview.data.services.map((s) => s.service)).toContain('checkout-api');
  });

  it('slides stale demo telemetry timestamps forward while keeping immutable audit_logs valid', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const { bucket } = createMockR2Bucket();
    const t0 = nowNs() - 48 * 3600 * 1e9;

    const core = new WorkspaceCore({
      sql,
      env: {
        SIEMBOX_ENCRYPTION_KEY: 'test-encryption-key-material-32bytes',
        SIEMBOX_OWNER_EMAIL: 'owner@siembox.test',
        SIEMBOX_OWNER_PASSWORD: 'OwnerPassword123!',
        SIEMBOX_DEMO_MODE: 'true',
        R2_BUCKET: bucket,
      },
      doId: 'test-do-id-001',
    });

    // Boot schema cleanly, then wipe & re-seed at t0 = now - 48h
    await reqJSON(core, 'GET', '/healthz');
    const blobs = new BlobStorage(sql, bucket);
    sql.exec(`DELETE FROM demo_seed_meta WHERE tenant_id = 'demo'`);
    const seededAtT0 = await ensureDemoWorkspaceSeeded(sql, blobs, t0);
    expect(seededAtT0.seeded).toBe(true);

    // Confirm metrics 1h window is empty when stale
    const staleMetrics = await reqJSON<{ series: unknown[] }>(
      core,
      'GET',
      '/api/v1/metrics/series?name=http.server.duration_ms'
    );
    expect(staleMetrics.data.series.length).toBe(0);

    // Snapshot audit_logs hashes before refresh
    const auditBefore = sql.exec<{ id: string; timestamp: number; entry_hash: string }>(
      `SELECT id, timestamp, entry_hash FROM audit_logs WHERE tenant_id = 'demo' ORDER BY seq ASC`
    );

    const tNow = t0 + 48 * 3600 * 1e9;
    expect(tNow - t0).toBeGreaterThanOrEqual(DEMO_REFRESH_INTERVAL_NS);
    const refreshed = await ensureDemoWorkspaceSeeded(sql, blobs, tNow);
    expect(refreshed).toEqual({ seeded: false, refreshed: true });

    // Within interval should no-op
    expect(refreshDemoTimestamps(sql, tNow + 60 * 1e9)).toBe(false);

    // Fresh telemetry + 1h metrics restored
    const freshMetrics = await reqJSON<{ series: Array<{ points: unknown[] }> }>(
      core,
      'GET',
      '/api/v1/metrics/series?name=http.server.duration_ms'
    );
    expect(freshMetrics.data.series.length).toBeGreaterThan(0);

    const freshSitrep1h = await reqJSON<{
      summary: { active_stories: number; posture: { waf_blocks: number; waf_allows: number } };
    }>(core, 'GET', '/api/v1/command/sitrep?range=1h');
    expect(freshSitrep1h.data.summary.posture.waf_blocks).toBeGreaterThan(0);
    expect(freshSitrep1h.data.summary.posture.waf_allows).toBeGreaterThan(0);
    expect(freshSitrep1h.data.summary.active_stories).toBeGreaterThanOrEqual(3);

    // audit_logs untouched & chain verification passes
    const auditAfter = sql.exec<{ id: string; timestamp: number; entry_hash: string }>(
      `SELECT id, timestamp, entry_hash FROM audit_logs WHERE tenant_id = 'demo' ORDER BY seq ASC`
    );
    expect(auditAfter).toEqual(auditBefore);

    const verifyRes = await reqJSON<{ valid: boolean; checked_entries: number }>(
      core,
      'GET',
      '/api/v1/admin/audit/verify'
    );
    expect(verifyRes.data).toMatchObject({ valid: true, checked_entries: 6 });
  });

  it('ingests Nuclei DAST JSONL, Prowler native/OCSF cloud checks, and Checkov code_block snippets', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // 1. Nuclei JSONL (2 records)
    const nucleiPayload = [
      JSON.stringify({
        'template-id': 'http-missing-csp',
        host: 'https://app.example.test',
        'matched-at': 'https://app.example.test/checkout',
        'matcher-name': 'csp-absent',
        info: {
          name: 'Missing Content-Security-Policy Header',
          severity: 'medium',
          classification: { 'cwe-id': ['CWE-693'] },
        },
      }),
      JSON.stringify({
        'template-id': 'CVE-2025-29927-bypass',
        host: 'https://app.example.test',
        'matched-at': 'https://app.example.test/admin',
        info: {
          name: 'Next.js Middleware Subrequest Bypass',
          severity: 'critical',
          classification: { 'cve-id': ['CVE-2025-29927'], 'cvss-score': 9.1 },
        },
      }),
    ].join('\n');

    const nucleiRes = await reqJSON<{
      run: { format: string; total_findings: number };
      ingested_findings: number;
    }>(core, 'POST', '/api/v1/ingest/scan?environment=prod&service=storefront-web', {
      token: ownerToken,
      body: nucleiPayload,
    });
    expect(nucleiRes.status).toBe(200);
    expect(nucleiRes.data.run.format).toBe('nuclei');
    expect(nucleiRes.data.run.total_findings).toBe(2);
    expect(nucleiRes.data.ingested_findings).toBe(2);

    // 2. Prowler OCSF FAIL then Native PASS resolving it
    const prowlerFail = JSON.stringify([
      {
        finding_info: { uid: 'rds_public', title: 'RDS instance publicly accessible' },
        unmapped: { check_id: 'rds_instance_no_public_access' },
        severity: 'Critical',
        status_code: 'FAIL',
        cloud: { account: { uid: '111122223333' }, region: 'us-east-1' },
        resources: [{ uid: 'arn:aws:rds:us-east-1:111122223333:db:orders-prod' }],
      },
    ]);
    const prowlerFailRes = await reqJSON<{
      run: { format: string; total_findings: number };
      ingested_findings: number;
    }>(core, 'POST', '/api/v1/ingest/scan?environment=prod', {
      token: ownerToken,
      body: prowlerFail,
    });
    expect(prowlerFailRes.status).toBe(200);
    expect(prowlerFailRes.data.run.format).toBe('prowler');
    expect(prowlerFailRes.data.run.total_findings).toBe(1);
    expect(prowlerFailRes.data.ingested_findings).toBe(1);

    const prowlerPass = JSON.stringify([
      {
        CheckID: 'rds_instance_no_public_access',
        CheckTitle: 'RDS instance publicly accessible',
        Severity: 'critical',
        Status: 'PASS',
        Region: 'us-east-1',
        AccountId: '111122223333',
        ResourceArn: 'arn:aws:rds:us-east-1:111122223333:db:orders-prod',
      },
    ]);
    const prowlerPassRes = await reqJSON<{
      run: { format: string };
      resolved_findings: number;
    }>(core, 'POST', '/api/v1/ingest/scan?environment=prod', {
      token: ownerToken,
      body: prowlerPass,
    });
    expect(prowlerPassRes.status).toBe(200);
    expect(prowlerPassRes.data.run.format).toBe('prowler');
    expect(prowlerPassRes.data.resolved_findings).toBe(1);

    const prowlerFindingsAfterPass = await reqJSON<{
      findings: Array<{ rule_id: string; status: string }>;
    }>(core, 'GET', '/api/v1/scans/findings?scanner=prowler', { token: ownerToken });
    expect(prowlerFindingsAfterPass.status).toBe(200);
    expect(prowlerFindingsAfterPass.data.findings[0]?.status).toBe('resolved');

    // 3. Checkov JSON with code_block array
    const checkovPayload = JSON.stringify({
      check_type: 'terraform',
      results: {
        failed_checks: [
          {
            check_id: 'CKV_AWS_24',
            check_name: 'Ensure no security groups allow ingress from 0.0.0.0:0 to port 22',
            severity: 'HIGH',
            file_path: '/infra/sg.tf',
            file_line_range: [10, 14],
            resource: 'aws_security_group.ssh',
            code_block: [
              [10, 'resource "aws_security_group" "ssh" {'],
              [11, '  ingress {'],
              [12, '    from_port   = 22'],
              [13, '    cidr_blocks = ["0.0.0.0/0"]'],
              [14, '  }'],
            ],
          },
        ],
      },
    });
    const checkovRes = await reqJSON<{
      run: { format: string; total_findings: number };
      ingested_findings: number;
    }>(core, 'POST', '/api/v1/ingest/scan?service=checkout-api&environment=prod', {
      token: ownerToken,
      body: checkovPayload,
    });
    expect(checkovRes.status).toBe(200);
    expect(checkovRes.data.run.format).toBe('checkov');
    expect(checkovRes.data.run.total_findings).toBe(1);
    expect(checkovRes.data.ingested_findings).toBe(1);

    const findings = await reqJSON<{
      findings: Array<{ scanner: string; code_snippet?: string; status: string }>;
    }>(core, 'GET', '/api/v1/scans/findings?limit=50', { token: ownerToken });
    expect(findings.status).toBe(200);
    const checkovFinding = findings.data.findings.find((f) => f.scanner === 'checkov');
    expect(checkovFinding).toBeDefined();
    expect(checkovFinding?.code_snippet ?? '').toContain('cidr_blocks = ["0.0.0.0/0"]');
  });

  it('produces clean Threat Map topology, multi-service WAF math, populated waf/egress/actor dossiers, 14/14 runtime_exposed, and 1h window resilience at +14m pre-refresh', async () => {
    const { core } = createTestWorkspace({ env: { SIEMBOX_DEMO_MODE: 'true' } });

    const sit1h = await reqJSON<{
      summary: {
        active_stories: number;
        drifted_services: number;
        unscanned_services: number;
        verified_services: number;
      };
    }>(core, 'GET', '/api/v1/command/sitrep?range=1h');
    expect(sit1h.status).toBe(200);
    expect(sit1h.data.summary.verified_services).toBe(1);
    expect(sit1h.data.summary.drifted_services).toBe(1);
    expect(sit1h.data.summary.unscanned_services).toBe(3);

    const graph1h = await reqJSON<{
      nodes: Array<{
        id: string;
        calls: number;
        errors: number;
        error_rate: number;
        waf_blocks?: number;
      }>;
      edges: Array<{ id: string; source: string; target: string; kind: string }>;
    }>(core, 'GET', '/api/v1/command/graph?range=1h');
    expect(graph1h.status).toBe(200);
    const nodeIds = new Set(graph1h.data.nodes.map((n) => n.id));
    expect(nodeIds.has('service:cloudflare-edge')).toBe(false);
    expect(nodeIds.has('service:aws-waf')).toBe(false);
    expect(nodeIds.has('service:sshd')).toBe(false);
    expect(nodeIds.has('repo:acme/storefront-web')).toBe(false);
    expect(nodeIds.has('service:auth-service')).toBe(true);
    expect(nodeIds.has('service:billing-worker')).toBe(true);

    // Multi-service WAF (prod-api-waf protects checkout-api + storefront-web) accumulates errors & error_rate accurately
    const prodWafNode = graph1h.data.nodes.find((n) => n.id === 'waf:prod-api-waf');
    expect(prodWafNode?.calls).toBe(545);
    expect(prodWafNode?.errors).toBe(23);
    expect(prodWafNode?.waf_blocks).toBe(23);
    expect(prodWafNode?.error_rate).toBeCloseTo((23 * 100) / 545, 2);

    // payments-db datastore must NOT emit an outbound service_call edge to billing-worker
    expect(
      graph1h.data.edges.some(
        (e) => e.source === 'datastore:payments-db' && e.target === 'service:billing-worker'
      )
    ).toBe(false);
    expect(
      graph1h.data.edges.some(
        (e) => e.source === 'service:api-gateway' && e.target === 'service:billing-worker'
      )
    ).toBe(true);

    // Dossiers for waf, egress, and actor nodes must be richly populated
    for (const actorId of ['ip:198.51.100.140', 'ip:198.51.100.42', 'ip:198.51.100.88']) {
      const act = await reqJSON<{ stories: unknown[]; recent_signals: unknown[] }>(
        core,
        'GET',
        `/api/v1/command/assets/actor/${encodeURIComponent(actorId)}`
      );
      expect(act.status).toBe(200);
      expect(act.data.stories.length).toBeGreaterThanOrEqual(1);
      expect(act.data.recent_signals.length).toBeGreaterThanOrEqual(1);
    }

    const egressC2 = await reqJSON<{
      red: { calls: number };
      observed_egress: Array<{ host: string; state?: string; scope_key?: string }>;
      stories: unknown[];
      recent_signals: unknown[];
    }>(core, 'GET', '/api/v1/command/assets/egress/45.155.205.42');
    expect(egressC2.status).toBe(200);
    expect(egressC2.data.red.calls).toBe(4);
    expect(egressC2.data.observed_egress.some((e) => e.host === '45.155.205.42' && e.state === 'anomalous')).toBe(
      true
    );
    expect(egressC2.data.stories.length).toBeGreaterThanOrEqual(1);
    expect(egressC2.data.recent_signals.length).toBeGreaterThanOrEqual(1);

    const egressStripe = await reqJSON<{
      observed_tls_issuers: Array<{ upstream_host: string; issuer: string }>;
      stories: unknown[];
      recent_signals: unknown[];
    }>(core, 'GET', '/api/v1/command/assets/egress/api.stripe.com');
    expect(egressStripe.status).toBe(200);
    expect(egressStripe.data.observed_tls_issuers.length).toBe(2);
    expect(egressStripe.data.stories.length).toBeGreaterThanOrEqual(1);
    expect(egressStripe.data.recent_signals.length).toBeGreaterThanOrEqual(1);

    const wafDossier = await reqJSON<{
      red: { calls: number; errors: number };
      waf: { blocked_count: number; allowed_count: number };
      stories: unknown[];
      recent_signals: unknown[];
    }>(core, 'GET', '/api/v1/command/assets/waf/prod-api-waf');
    expect(wafDossier.status).toBe(200);
    expect(wafDossier.data.red.calls).toBe(545);
    expect(wafDossier.data.red.errors).toBe(23);
    expect(wafDossier.data.waf.blocked_count).toBe(23);
    expect(wafDossier.data.stories.length).toBe(2);
    expect(wafDossier.data.recent_signals.length).toBeGreaterThanOrEqual(1);

    // All 14 open demo findings (including Nuclei DAST & Prowler RDS) resolve as runtime_exposed=true
    const sum = await reqJSON<{ open_findings: number; runtime_exposed_count: number; repos_monitored: number }>(
      core,
      'GET',
      '/api/v1/scans/summary'
    );
    expect(sum.data.open_findings).toBe(14);
    expect(sum.data.runtime_exposed_count).toBe(14);
    expect(sum.data.repos_monitored).toBe(2);

    const findingsList = await reqJSON<{
      findings: Array<{ rule_id: string; status: string; runtime_exposed?: boolean }>;
    }>(core, 'GET', '/api/v1/scans/findings?status=open');
    expect(findingsList.data.findings.length).toBe(14);
    expect(findingsList.data.findings.every((f) => f.runtime_exposed === true)).toBe(true);

    const siqlExposed = await reqJSON<{ rows: Array<{ rule_id: string; runtime_exposed: boolean }> }>(
      core,
      'POST',
      '/api/v1/query',
      { body: { query: 'findings | where status == "open" and runtime_exposed == true' } }
    );
    expect(siqlExposed.status).toBe(200);
    expect(siqlExposed.data.rows.length).toBe(14);

    // Pre-refresh 1h resilience: even when demo data was seeded 14m earlier (worst-case lag before 10m+5m refresh),
    // all 5 services, 3 datastores, and all 12 metric points per series stay inside the 1h window!
    const { core: agedCore, sql: agedSql } = createTestWorkspace({ env: { SIEMBOX_DEMO_MODE: 'true' } });
    const agedNow = Date.now() * 1_000_000;
    const agedBlobs = agedCore.blobs;
    await agedSql.exec(`DELETE FROM demo_seed_meta WHERE tenant_id = 'demo'`);
    await ensureDemoWorkspaceSeeded(agedSql, agedBlobs, agedNow - 14 * 60 * 1e9);

    const agedGraph1h = await reqJSON<{ nodes: Array<{ id: string }> }>(
      agedCore,
      'GET',
      '/api/v1/command/graph?range=1h'
    );
    const agedNodeIds = new Set(agedGraph1h.data.nodes.map((n) => n.id));
    for (const want of [
      'service:api-gateway',
      'service:auth-service',
      'service:billing-worker',
      'service:checkout-api',
      'service:storefront-web',
      'datastore:orders-db',
      'datastore:payments-db',
      'datastore:session-cache',
    ]) {
      expect(agedNodeIds.has(want)).toBe(true);
    }
    const agedMetrics = await reqJSON<{
      series: Array<{ service: string; points: unknown[] }>;
    }>(agedCore, 'GET', '/api/v1/metrics/series?name=http.server.duration_ms');
    expect(agedMetrics.data.series.length).toBe(3);
    for (const s of agedMetrics.data.series) {
      expect(s.points.length).toBe(12);
    }
  });

  it('upgrades prior demo_seed_meta version cleanly without corrupting audit chain or default tenant', async () => {
    const { core, sql } = createTestWorkspace({ env: { SIEMBOX_DEMO_MODE: 'true' } });
    const ownerToken = await loginAsOwner(core);

    // Put a case + blob into default tenant to confirm upgrade never touches default rows or blobs
    const cRes = await reqJSON<{ case: { id: string } }>(core, 'POST', '/api/v1/siem/cases', {
      token: ownerToken,
      body: { title: 'Default Keep Case', severity: 'medium' },
    });
    expect(cRes.status).toBe(201);
    const keepCaseId = cRes.data.case.id;
    await core.blobs.putCompressedBlob('default', 'scans', 'keep-default-blob', '{"keep":true}');

    const auditBefore = sql.exec<{ entry_hash: string }>(
      `SELECT entry_hash FROM audit_logs WHERE tenant_id = 'demo' ORDER BY seq ASC`
    );
    expect(auditBefore.length).toBe(6);

    // Simulate older seed_version marker ('v2.1.0-commerce-1') and re-seed on upgrade
    sql.exec(`UPDATE demo_seed_meta SET seed_version = 'v2.1.0-commerce-1' WHERE tenant_id = 'demo'`);
    const up = await ensureDemoWorkspaceSeeded(sql, core.blobs, Date.now() * 1_000_000);
    expect(up.seeded).toBe(true);

    const verify = await reqJSON<{ valid: boolean; checked_entries: number }>(
      core,
      'GET',
      '/api/v1/admin/audit/verify'
    );
    expect(verify.data).toEqual({ valid: true, checked_entries: 6, broken_at_seq: 0 });

    const defaultCases = sql.exec<{ id: string }>(
      `SELECT id FROM cases WHERE tenant_id = 'default' AND id = ?`,
      keepCaseId
    );
    expect(defaultCases.length).toBe(1);
    expect(await core.blobs.getBlobText('default', 'scans', 'keep-default-blob')).toBe(
      '{"keep":true}'
    );
  });
});
