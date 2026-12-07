import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { App } from '../App';
import type { AlertWebhook } from '../types';

function createDeferred<T>() {
  let resolve!: (val: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

interface CommandMockOptions {
  isAdmin?: boolean;
  sitrepGate?: Promise<void>;
  graphGate?: Promise<void>;
}

function createCommandMock(opts: CommandMockOptions = {}) {
  const calls: Array<{ method: string; path: string; search: string; body?: unknown }> = [];
  const isAdmin = Boolean(opts.isAdmin);

  let mappings = [
    {
      id: 'map-rds-1',
      tenant_id: isAdmin ? 'acme' : 'demo',
      match_kind: 'cloud_arn_prefix',
      pattern: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
      target_asset_type: 'datastore',
      target_asset_id: 'rds-postgres',
      created_at: 1764350000000000000,
    },
  ];

  let webhooks: AlertWebhook[] = [
    {
      id: 'wh-slack-1',
      tenant_id: 'acme',
      name: 'SOC Slack',
      provider: 'slack',
      url: 'https://hooks.slack.com/services/T12345/B67890/***',
      has_secret: false,
      min_severity: 'high',
      events: ['attack_story', 'behavioral_anomaly', 'ci_gate_failed'],
      enabled: true,
      last_status_code: 200,
      last_sent_ts: 1764350000000000000,
      created_at: 1764340000000000000,
    },
  ];

  let egressState = 'anomalous';
  let storyStatus = 'open';
  let storyCaseId = '';

  const buildStory = () => ({
    id: 'story-sqli-1',
    tenant_id: isAdmin ? 'acme' : 'demo',
    cluster_key: 'actor:198.51.100.77',
    title: 'SQLi Bypass & Rogue Egress on checkout-api',
    severity: 'critical',
    status: storyStatus,
    primary_actor: '198.51.100.77',
    affected_services: ['storefront-web', 'checkout-api'],
    affected_assets: ['service:checkout-api', 'datastore:rds-postgres'],
    mitre_tactics: ['TA0001', 'TA0010'],
    mitre_techniques: ['T1190', 'T1041'],
    signal_ids: ['sig-waf-1', 'sig-egress-1'],
    trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
    finding_ids: ['fnd-sast-142'],
    signal_count: 3,
    first_seen_ts: 1764349900000000000,
    last_seen_ts: 1764350040000000000,
    ...(storyCaseId ? { case_id: storyCaseId } : {}),
    timeline: [
      {
        timestamp: 1764349900000000000,
        kind: 'waf',
        label: 'AWS WAF blocked 42 SQLi attempts before bypass',
        detail: 'POST /api/v1/orders from 198.51.100.77',
        service: 'storefront-web',
        entity: '198.51.100.77',
      },
      {
        timestamp: 1764349960000000000,
        kind: 'trace',
        label: 'HTTP 500 error span on orders query',
        detail: 'POST /api/v1/orders -> SELECT * FROM orders',
        service: 'checkout-api',
        trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
        span_id: 'span-ord-1',
      },
      {
        timestamp: 1764350000000000000,
        kind: 'finding',
        label: 'Linked Semgrep SAST raw SQL interpolation',
        detail: 'apps/checkout-api/src/orders/orders.controller.ts:142',
        service: 'checkout-api',
        finding_id: 'fnd-sast-142',
        file_path: 'apps/checkout-api/src/orders/orders.controller.ts',
        start_line: 142,
      },
      {
        timestamp: 1764350040000000000,
        kind: 'anomaly',
        label: 'First-seen egress to 45.155.205.42',
        detail: 'Container ecs-task-9f2a4c opened outbound connection',
        service: 'checkout-api',
        entity: '45.155.205.42',
      },
    ],
  });

  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, 'http://localhost');
    const path = url.pathname;
    const method = (init?.method ?? 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path, search: url.search, body });

    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (path === '/api/v1/auth/status') {
      return json({
        demo_enabled: !isAdmin,
        demo_api_key: isAdmin ? undefined : 'sbx_dem_public',
        single_org: true,
        principal: isAdmin
          ? {
              tenant_id: 'acme',
              scope: 'admin',
              email: 'commander@acme.io',
              role: 'admin',
              is_demo: false,
            }
          : {
              tenant_id: 'demo',
              scope: 'readonly_demo',
              email: 'demo@siembox.com',
              role: 'viewer',
              is_demo: true,
            },
      });
    }

    if (path === '/api/v1/command/sitrep') {
      if (opts.sitrepGate) await opts.sitrepGate;
      return json({
        range: url.searchParams.get('range') ?? '24h',
        generated_at: 1764350050000000000,
        summary: {
          active_stories: 2,
          critical_stories: 1,
          high_stories: 1,
          toxic_count: 3,
          top_toxic_service: 'checkout-api',
          top_toxic_score: 100,
          drifted_services: 1,
          unscanned_services: 0,
          verified_services: 2,
          anomalies_24h: 3,
          posture: {
            sast: 2,
            dast: 1,
            sca: 3,
            secret: 1,
            iac: 2,
            misconfig: 1,
            container: 1,
            waf_blocks: 42,
            waf_allows: 1840,
          },
        },
        stories: [buildStory()],
        toxic_combinations: [
          {
            service: 'checkout-api',
            environment: 'prod',
            score: 100,
            severity: 'critical',
            internet_facing: true,
            drift_status: 'drifted',
            open_findings: 5,
            critical_findings: 3,
            high_findings: 2,
            active_stories: 1,
            anomaly_count: 2,
            datastores: ['rds-postgres'],
            factors: [
              { kind: 'internet_facing', label: 'Internet-Facing', points: 25, detail: 'Exposed via aws-waf' },
              { kind: 'active_story', label: 'Active Story', points: 25, detail: '1 critical active story' },
              { kind: 'critical_finding', label: 'Critical Findings', points: 20, detail: '3 critical findings' },
              { kind: 'drift_or_anomaly', label: 'Image Drift + Anomaly', points: 15, detail: 'Running drifted digest' },
              { kind: 'datastore_path', label: 'Reaches rds-postgres', points: 15, detail: 'Direct DB access' },
            ],
            top_finding_id: 'fnd-sast-142',
            top_story_id: 'story-sqli-1',
          },
          {
            service: 'storefront-web',
            environment: 'prod',
            score: 60,
            severity: 'high',
            internet_facing: true,
            drift_status: 'verified',
            open_findings: 2,
            critical_findings: 1,
            high_findings: 1,
            active_stories: 0,
            anomaly_count: 0,
            datastores: ['rds-postgres'],
            factors: [
              { kind: 'internet_facing', label: 'Internet-Facing', points: 25 },
              { kind: 'critical_finding', label: 'Critical Findings', points: 20 },
              { kind: 'datastore_path', label: 'Reaches rds-postgres via checkout-api', points: 15 },
            ],
          },
        ],
      });
    }

    if (path === '/api/v1/command/graph') {
      if (opts.graphGate) await opts.graphGate;
      return json({
        range: url.searchParams.get('range') ?? '24h',
        nodes: [
          {
            id: 'actor:198.51.100.77',
            asset_type: 'actor',
            asset_id: '198.51.100.77',
            label: '198.51.100.77',
            layer: 0,
            status: 'critical',
            internet_facing: true,
            calls: 0,
            errors: 0,
            error_rate: 0,
            p95_ms: 0,
            p99_ms: 0,
            active_stories: 1,
            anomaly_count: 0,
            toxic_score: 0,
          },
          {
            id: 'waf:aws-waf',
            asset_type: 'waf',
            asset_id: 'aws-waf',
            label: 'aws-waf',
            layer: 1,
            status: 'warn',
            internet_facing: true,
            calls: 1882,
            errors: 0,
            error_rate: 0,
            p95_ms: 0,
            p99_ms: 0,
            active_stories: 0,
            anomaly_count: 0,
            toxic_score: 0,
            waf_blocks: 42,
          },
          {
            id: 'service:storefront-web',
            asset_type: 'service',
            asset_id: 'storefront-web',
            label: 'storefront-web',
            layer: 2,
            environment: 'prod',
            status: 'warn',
            drift_status: 'verified',
            internet_facing: true,
            calls: 940,
            errors: 4,
            error_rate: 0.4,
            p95_ms: 38,
            p99_ms: 74,
            posture_counts: { sca: 1 },
            active_stories: 0,
            anomaly_count: 0,
            toxic_score: 60,
            running_containers: 2,
          },
          {
            id: 'service:checkout-api',
            asset_type: 'service',
            asset_id: 'checkout-api',
            label: 'checkout-api',
            layer: 2,
            environment: 'prod',
            status: 'critical',
            drift_status: 'drifted',
            internet_facing: true,
            calls: 1210,
            errors: 58,
            error_rate: 4.8,
            p95_ms: 142,
            p99_ms: 310,
            posture_counts: { sast: 2, dast: 1, secret: 1 },
            active_stories: 1,
            anomaly_count: 2,
            toxic_score: 100,
            image_digest: 'sha256:deadbeef0011223344',
            running_containers: 1,
          },
          {
            id: 'datastore:rds-postgres',
            asset_type: 'datastore',
            asset_id: 'rds-postgres',
            label: 'rds-postgres',
            layer: 3,
            environment: 'prod',
            status: 'ok',
            internet_facing: false,
            calls: 880,
            errors: 12,
            error_rate: 1.4,
            p95_ms: 21,
            p99_ms: 48,
            active_stories: 0,
            anomaly_count: 0,
            toxic_score: 0,
          },
          {
            id: 'egress:45.155.205.42',
            asset_type: 'egress',
            asset_id: '45.155.205.42',
            label: '45.155.205.42',
            layer: 3,
            status: 'critical',
            internet_facing: false,
            calls: 6,
            errors: 0,
            error_rate: 0,
            p95_ms: 0,
            p99_ms: 0,
            active_stories: 0,
            anomaly_count: 1,
            toxic_score: 0,
          },
        ],
        edges: [
          {
            id: 'actor:198.51.100.77->waf:aws-waf',
            source: 'actor:198.51.100.77',
            target: 'waf:aws-waf',
            kind: 'waf_attack',
            anomalous: true,
            badge: 'CRITICAL',
          },
          {
            id: 'waf:aws-waf->service:storefront-web',
            source: 'waf:aws-waf',
            target: 'service:storefront-web',
            kind: 'waf_attack',
            calls: 1882,
            blocked_count: 42,
            badge: '42 blocked',
          },
          {
            id: 'service:storefront-web->service:checkout-api',
            source: 'service:storefront-web',
            target: 'service:checkout-api',
            kind: 'service_call',
            calls: 940,
            errors: 4,
            p95_ms: 142,
            p99_ms: 310,
          },
          {
            id: 'service:checkout-api->datastore:rds-postgres',
            source: 'service:checkout-api',
            target: 'datastore:rds-postgres',
            kind: 'datastore_access',
            calls: 880,
            errors: 12,
            p95_ms: 21,
          },
          {
            id: 'service:checkout-api->egress:45.155.205.42',
            source: 'service:checkout-api',
            target: 'egress:45.155.205.42',
            kind: 'egress',
            calls: 6,
            anomalous: true,
            badge: 'NEW EGRESS',
          },
        ],
      });
    }

    if (path.startsWith('/api/v1/command/assets/service/checkout-api')) {
      return json({
        asset_type: 'service',
        asset_id: 'checkout-api',
        asset: {
          tenant_id: isAdmin ? 'acme' : 'demo',
          asset_type: 'service',
          asset_id: 'checkout-api',
          service: 'checkout-api',
          environment: 'prod',
          image_digest: 'sha256:deadbeef0011223344',
          commit_sha: '9f31d88a22b1',
          internet_facing: true,
          first_seen_ts: 1764300000000000000,
          last_seen_ts: 1764350040000000000,
        },
        drift: {
          service: 'checkout-api',
          status: 'drifted',
          running_digest: 'sha256:deadbeef0011223344',
          expected_digest: 'sha256:7f31a92c401988aa',
          reason: 'Running image digest does not match latest passing main scan',
          active_containers: 1,
          drifted_containers: 1,
          unscanned_containers: 0,
        },
        toxic: {
          service: 'checkout-api',
          environment: 'prod',
          score: 100,
          severity: 'critical',
          internet_facing: true,
          drift_status: 'drifted',
          open_findings: 2,
          critical_findings: 2,
          high_findings: 0,
          active_stories: 1,
          anomaly_count: 2,
          datastores: ['rds-postgres'],
          factors: [
            { kind: 'internet_facing', label: 'Internet-Facing', points: 25 },
            { kind: 'active_story', label: 'Active Story', points: 25 },
            { kind: 'critical_finding', label: 'Critical Findings', points: 20 },
            { kind: 'drift_or_anomaly', label: 'Image Drift + Anomaly', points: 15 },
            { kind: 'datastore_path', label: 'Reaches rds-postgres', points: 15 },
          ],
        },
        red: { calls: 1210, errors: 58, error_rate: 4.8, p95_ms: 142, p99_ms: 310 },
        waf: { blocked_count: 42, allowed_count: 1840, range: '24h' },
        containers: [
          {
            tenant_id: isAdmin ? 'acme' : 'demo',
            asset_type: 'container',
            asset_id: 'ecs-task-9f2a4c',
            service: 'checkout-api',
            container_id: 'ecs-task-9f2a4c',
            image_digest: 'sha256:deadbeef0011223344',
            internet_facing: false,
            first_seen_ts: 1764340000000000000,
            last_seen_ts: 1764350040000000000,
          },
        ],
        observed_egress: [
          {
            host: '45.155.205.42',
            first_seen_ts: 1764350000000000000,
            last_seen_ts: 1764350040000000000,
            hit_count: 6,
            state: egressState,
          },
          {
            host: 'api.stripe.com',
            first_seen_ts: 1764300000000000000,
            last_seen_ts: 1764350040000000000,
            hit_count: 420,
            state: 'baseline',
          },
        ],
        observed_tls_issuers: [
          {
            upstream_host: 'partner-bank.example.com',
            issuer: 'CN=Rogue-Intermediate-CA',
            first_seen_ts: 1764350010000000000,
            last_seen_ts: 1764350040000000000,
            hit_count: 2,
            state: 'anomalous',
          },
        ],
        findings: [
          {
            id: 'fnd-sast-142',
            tenant_id: isAdmin ? 'acme' : 'demo',
            fingerprint: 'fp-sast-142',
            scanner: 'semgrep',
            category: 'sast',
            rule_id: 'ts.sqli.raw-query',
            cwe: 'CWE-89',
            title: 'Raw SQL string interpolation in orders controller',
            severity: 'critical',
            status: 'open',
            file_path: 'apps/checkout-api/src/orders/orders.controller.ts',
            start_line: 142,
            snippet_start_line: 140,
            code_snippet:
              "async findOrders(req: Request) {\n  const filter = req.query.status;\n  return this.db.query(`SELECT * FROM orders WHERE status = '${filter}'`);\n}",
            remediation: 'Use parameterized query bindings ($1) instead of string interpolation.',
            commit_sha: '9f31d88a22b1',
            service: 'checkout-api',
            occurrences: 1,
            first_seen_ts: 1764340000000000000,
            last_seen_ts: 1764350040000000000,
          },
          {
            id: 'fnd-dast-1',
            tenant_id: isAdmin ? 'acme' : 'demo',
            fingerprint: 'fp-dast-1',
            scanner: 'nuclei',
            category: 'dast',
            rule_id: 'sqli-error-based',
            title: 'Active SQLi error-based injection verified by Nuclei',
            severity: 'critical',
            status: 'open',
            endpoint_url: 'POST https://app.acme-shop.internal/api/v1/orders',
            remediation: 'Sanitize and bind query parameters at the controller layer.',
            service: 'checkout-api',
            occurrences: 1,
            first_seen_ts: 1764345000000000000,
            last_seen_ts: 1764350040000000000,
          },
        ],
        findings_by_category: {
          sast: [
            {
              id: 'fnd-sast-142',
              tenant_id: isAdmin ? 'acme' : 'demo',
              fingerprint: 'fp-sast-142',
              scanner: 'semgrep',
              category: 'sast',
              rule_id: 'ts.sqli.raw-query',
              cwe: 'CWE-89',
              title: 'Raw SQL string interpolation in orders controller',
              severity: 'critical',
              status: 'open',
              file_path: 'apps/checkout-api/src/orders/orders.controller.ts',
              start_line: 142,
              snippet_start_line: 140,
              code_snippet:
                "async findOrders(req: Request) {\n  const filter = req.query.status;\n  return this.db.query(`SELECT * FROM orders WHERE status = '${filter}'`);\n}",
              remediation: 'Use parameterized query bindings ($1) instead of string interpolation.',
              commit_sha: '9f31d88a22b1',
              service: 'checkout-api',
              occurrences: 1,
              first_seen_ts: 1764340000000000000,
              last_seen_ts: 1764350040000000000,
            },
          ],
          dast: [
            {
              id: 'fnd-dast-1',
              tenant_id: isAdmin ? 'acme' : 'demo',
              fingerprint: 'fp-dast-1',
              scanner: 'nuclei',
              category: 'dast',
              rule_id: 'sqli-error-based',
              title: 'Active SQLi error-based injection verified by Nuclei',
              severity: 'critical',
              status: 'open',
              endpoint_url: 'POST https://app.acme-shop.internal/api/v1/orders',
              remediation: 'Sanitize and bind query parameters at the controller layer.',
              service: 'checkout-api',
              occurrences: 1,
              first_seen_ts: 1764345000000000000,
              last_seen_ts: 1764350040000000000,
            },
          ],
        },
        stories: [buildStory()],
        recent_signals: [],
        recent_traces: [
          {
            trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
            span_id: 'span-ord-1',
            operation: 'POST /api/v1/orders',
            status_code: 'ERROR',
            duration_ms: 218.4,
            timestamp: 1764350020000000000,
          },
        ],
        mappings: [],
      });
    }

    if (
      path.startsWith('/api/v1/command/assets/datastore/arn:aws:rds:eu-west-1:123456789012:db:orders-prod') ||
      path.startsWith('/api/v1/command/assets/datastore/arn%3Aaws%3Ards%3Aeu-west-1%3A123456789012%3Adb%3Aacme-prod')
    ) {
      return json({
        asset_type: 'datastore',
        asset_id: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
        resolved_target: 'datastore:rds-postgres',
        asset: {
          tenant_id: isAdmin ? 'acme' : 'demo',
          asset_type: 'datastore',
          asset_id: 'rds-postgres',
          environment: 'prod',
          internet_facing: false,
          first_seen_ts: 1764300000000000000,
          last_seen_ts: 1764350040000000000,
        },
        red: { calls: 880, errors: 12, error_rate: 1.4, p95_ms: 21, p99_ms: 48 },
        waf: { blocked_count: 0, allowed_count: 0, range: '24h' },
        containers: [],
        observed_egress: [],
        observed_tls_issuers: [],
        findings: [
          {
            id: 'fnd-prowler-rds',
            tenant_id: isAdmin ? 'acme' : 'demo',
            fingerprint: 'fp-prowler-rds',
            scanner: 'prowler',
            category: 'misconfig',
            rule_id: 'rds_instance_public_access',
            title: 'RDS PostgreSQL instance allows public snapshot access',
            severity: 'critical',
            status: 'open',
            resource_id: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
            remediation: 'Disable PubliclyAccessible and restrict VPC security group ingress.',
            occurrences: 1,
            first_seen_ts: 1764340000000000000,
            last_seen_ts: 1764350040000000000,
          },
        ],
        findings_by_category: {
          misconfig: [
            {
              id: 'fnd-prowler-rds',
              tenant_id: isAdmin ? 'acme' : 'demo',
              fingerprint: 'fp-prowler-rds',
              scanner: 'prowler',
              category: 'misconfig',
              rule_id: 'rds_instance_public_access',
              title: 'RDS PostgreSQL instance allows public snapshot access',
              severity: 'critical',
              status: 'open',
              resource_id: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
              remediation: 'Disable PubliclyAccessible and restrict VPC security group ingress.',
              occurrences: 1,
              first_seen_ts: 1764340000000000000,
              last_seen_ts: 1764350040000000000,
            },
          ],
        },
        stories: [buildStory()],
        recent_signals: [],
        recent_traces: [],
        mappings,
      });
    }

    if (path === '/api/v1/command/stories/story-sqli-1' && method === 'GET') {
      return json({ story: buildStory() });
    }

    if (path === '/api/v1/command/stories/story-sqli-1' && method === 'PATCH') {
      if (!isAdmin) return json({ error: 'read-only demo mode' }, 403);
      storyStatus = (body as { status?: string })?.status ?? storyStatus;
      return json({ story: buildStory() });
    }

    if (path === '/api/v1/command/stories/story-sqli-1/promote' && method === 'POST') {
      if (!isAdmin) return json({ error: 'read-only demo mode' }, 403);
      storyCaseId = 'case-promoted-77';
      return json({
        case: {
          id: 'case-promoted-77',
          tenant_id: 'acme',
          title: 'SQLi Bypass & Rogue Egress on checkout-api',
          severity: 'critical',
          status: 'open',
          created_at: 1764350050000000000,
          updated_at: 1764350050000000000,
        },
        story: buildStory(),
      });
    }

    if (path === '/api/v1/command/baselines/trust' && method === 'POST') {
      if (!isAdmin) return json({ error: 'read-only demo mode' }, 403);
      egressState = 'trusted';
      const b = body as { scope_key: string; kind: string; value: string };
      return json({
        baseline: {
          tenant_id: 'acme',
          scope_key: b.scope_key,
          kind: b.kind,
          value: b.value,
          state: 'trusted',
          first_seen_ts: 1764350000000000000,
          last_seen_ts: 1764350050000000000,
          last_alert_ts: 0,
          hit_count: 6,
        },
      });
    }

    if (path === '/api/v1/command/mappings' && method === 'GET') {
      return json({ mappings });
    }

    if (path === '/api/v1/command/mappings' && method === 'POST') {
      if (!isAdmin) return json({ error: 'read-only demo mode' }, 403);
      const b = body as {
        match_kind: string;
        pattern: string;
        target_asset_type: string;
        target_asset_id: string;
      };
      const created = {
        id: 'map-new-2',
        tenant_id: 'acme',
        match_kind: b.match_kind,
        pattern: b.pattern,
        target_asset_type: b.target_asset_type,
        target_asset_id: b.target_asset_id,
        created_at: 1764350060000000000,
      };
      mappings = [...mappings, created];
      return json({ mapping: created }, 201);
    }

    if (path.startsWith('/api/v1/command/mappings/') && method === 'DELETE') {
      if (!isAdmin) return json({ error: 'read-only demo mode' }, 403);
      const id = path.replace('/api/v1/command/mappings/', '');
      mappings = mappings.filter((m) => m.id !== id);
      return json({ ok: true });
    }

    // SIEM endpoints + Admin Webhooks
    if (path === '/api/v1/siem/signals') return json({ signals: [] });
    if (path === '/api/v1/siem/entities') return json({ entities: [] });
    if (path === '/api/v1/siem/cases') return json({ cases: [] });
    if (path === '/api/v1/siem/mitre') return json({ tactics: [] });
    if (path === '/api/v1/siem/rules') return json({ rules: [] });

    if (path === '/api/v1/admin/webhooks' && method === 'GET') {
      if (!isAdmin) return json({ error: 'admin scope required' }, 403);
      return json({ webhooks });
    }

    if (path === '/api/v1/admin/webhooks' && method === 'POST') {
      if (!isAdmin) return json({ error: 'admin scope required' }, 403);
      const b = body as {
        name: string;
        provider: string;
        url: string;
        min_severity?: string;
        events?: string[];
      };
      const created = {
        id: 'wh-discord-2',
        tenant_id: 'acme',
        name: b.name,
        provider: b.provider,
        url: 'https://discord.com/api/webhooks/999/***',
        has_secret: false,
        min_severity: b.min_severity ?? 'high',
        events: b.events ?? ['attack_story'],
        enabled: true,
        created_at: 1764350070000000000,
      };
      webhooks = [created, ...webhooks];
      return json({ webhook: created }, 201);
    }

    if (path.endsWith('/test') && path.startsWith('/api/v1/admin/webhooks/') && method === 'POST') {
      if (!isAdmin) return json({ error: 'admin scope required' }, 403);
      return json({ ok: true, status_code: 200 });
    }

    if (path.startsWith('/api/v1/admin/webhooks/') && method === 'DELETE') {
      if (!isAdmin) return json({ error: 'admin scope required' }, 403);
      const id = path.replace('/api/v1/admin/webhooks/', '');
      webhooks = webhooks.filter((w) => w.id !== id);
      return json({ ok: true });
    }

    return json({});
  });

  return { calls, fetchImpl };
}

describe('Virtual Commander Command Center UI & SIEM Webhooks (Task 9)', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders Command Center progressively with skeletons, 7-pillar posture, Toxic Combinations, and opens Tactical Dossier with highlighted LoC snippet on node click', async () => {
    const sitrepGate = createDeferred<void>();
    const graphGate = createDeferred<void>();
    const mock = createCommandMock({
      sitrepGate: sitrepGate.promise,
      graphGate: graphGate.promise,
    });
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/command');
    render(<App />);

    // Progressive skeletons render before API resolves (no fake-zero flash)
    await waitFor(() => {
      expect(document.querySelectorAll('.sbx-skeleton').length).toBeGreaterThan(0);
    });

    sitrepGate.resolve();
    graphGate.resolve();

    // 4-cell Sitrep Strip renders Active Attack Stories hero, Toxic Combinations, Runtime Integrity, and 7-Pillar Posture
    const sitrep = await screen.findByTestId('command-sitrep-strip');
    expect(within(sitrep).getByTestId('command-stories-hero')).toHaveTextContent('2');
    expect(within(sitrep).getByText(/1 drifted/i)).toBeInTheDocument();
    expect(within(sitrep).getByText(/3 anomalies/i)).toBeInTheDocument();
    expect(within(sitrep).getByText(/SAST/i)).toBeInTheDocument();
    expect(within(sitrep).getByText(/DAST/i)).toBeInTheDocument();
    expect(within(sitrep).getByText(/Misconfig/i)).toBeInTheDocument();

    // Tactical Graph renders nodes and anomalous pills cleanly without collisions
    const svg = await screen.findByTestId('tactical-graph-svg');
    expect(within(svg).getByText('NEW EGRESS')).toBeInTheDocument();
    expect(within(svg).getByText('42 blocked')).toBeInTheDocument();

    // Verify 0 pill-to-node and 0 pill-to-pill collisions on Tactical Graph
    const nodeBoxes = Array.from(svg.querySelectorAll<SVGGElement>('.sbx-tactical-node')).map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const x = Number(m?.[1] ?? 0);
      const y = Number(m?.[2] ?? 0);
      return { x, y, right: x + 204, bottom: y + 82 };
    });
    const pillBoxes = Array.from(svg.querySelectorAll<SVGGElement>('.sbx-topo-edge-pill')).map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const cx = Number(m?.[1] ?? 0);
      const cy = Number(m?.[2] ?? 0);
      const r = el.querySelector('rect');
      const w = Number(r?.getAttribute('width') ?? 70);
      const h = Number(r?.getAttribute('height') ?? 20);
      return { left: cx - w / 2, right: cx + w / 2, top: cy - h / 2, bottom: cy + h / 2 };
    });
    for (const p of pillBoxes) {
      for (const n of nodeBoxes) {
        expect(p.right > n.x && p.left < n.right && p.bottom > n.y && p.top < n.bottom).toBe(false);
      }
    }
    for (let i = 0; i < pillBoxes.length; i++) {
      for (let j = i + 1; j < pillBoxes.length; j++) {
        const a = pillBoxes[i];
        const b = pillBoxes[j];
        expect(a.right > b.left && a.left < b.right && a.bottom > b.top && a.top < b.bottom).toBe(false);
      }
    }

    // 1:1 pointer drag + Reset layout
    const apiNode = screen.getByTestId('tactical-node-service:checkout-api');
    const origTransform = apiNode.getAttribute('transform');
    fireEvent.pointerDown(apiNode, { pointerId: 3, button: 0, clientX: 200, clientY: 200 });
    fireEvent.pointerMove(apiNode, { pointerId: 3, clientX: 310, clientY: 260 });
    fireEvent.pointerUp(apiNode, { pointerId: 3, clientX: 310, clientY: 260 });
    expect(apiNode.getAttribute('transform')).not.toBe(origTransform);
    fireEvent.click(screen.getByRole('button', { name: 'Reset layout' }));
    expect(apiNode.getAttribute('transform')).toBe(origTransform);

    fireEvent.click(apiNode);

    // URL syncs to ?asset=service:checkout-api and Tactical Dossier loads LoC snippet + DAST endpoint + Drift
    await waitFor(() => {
      expect(window.location.search).toContain('asset=service%3Acheckout-api');
    });

    const dossier = await screen.findByTestId('command-tactical-dossier');
    expect(within(dossier).getByText('DRIFT')).toBeInTheDocument();
    expect(within(dossier).getByText(/Internet-Facing \+25/i)).toBeInTheDocument();
    expect(
      within(dossier).getByText(/Raw SQL string interpolation in orders controller/i)
    ).toBeInTheDocument();

    // Expand SAST finding -> renders highlighted LoC block with line 142 highlighted
    const locBlock = await within(dossier).findByTestId('dossier-loc-fnd-sast-142');
    expect(locBlock).toHaveTextContent('SELECT * FROM orders');
    expect(within(locBlock).getByTestId('loc-line-142')).toHaveAttribute('data-highlighted', 'true');
    expect(
      within(dossier).getByText('POST https://app.acme-shop.internal/api/v1/orders')
    ).toBeInTheDocument();
  });

  it('deep-links directly to /command?asset=datastore:arn:aws:rds:eu-west-1:123456789012:db:orders-prod and /command?story=... and restores selection on Browser Back', async () => {
    const mock = createCommandMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    const arn = 'datastore:arn:aws:rds:eu-west-1:123456789012:db:orders-prod';
    window.history.replaceState(null, '', `/command?asset=${encodeURIComponent(arn)}`);
    render(<App />);

    // Deep-linked ARN dossier fetches wildcard asset route and renders Prowler misconfig
    const dossier = await screen.findByTestId('command-tactical-dossier');
    expect(
      await within(dossier).findByText(/RDS PostgreSQL instance allows public snapshot access/i)
    ).toBeInTheDocument();
    expect(
      mock.calls.some((c) =>
        c.path.includes('/api/v1/command/assets/datastore/arn:aws:rds:eu-west-1:123456789012:db:orders-prod')
      )
    ).toBe(true);

    // Clicking an Attack Story in Band 3 opens the Kill-Chain Story Inspector and updates URL
    const storiesPanel = await screen.findByTestId('command-stories-panel');
    const storyBtn = await within(storiesPanel).findByRole('button', {
      name: /SQLi Bypass & Rogue Egress on checkout-api/i,
    });
    fireEvent.click(storyBtn);

    await waitFor(() => {
      expect(window.location.search).toContain('story=story-sqli-1');
    });
    const storyInspector = await screen.findByTestId('command-story-inspector');
    expect(within(storyInspector).getByText(/TA0001/i)).toBeInTheDocument();
    expect(within(storyInspector).getByText(/First-seen egress to 45\.155\.205\.42/i)).toBeInTheDocument();

    // Browser Back restores the ARN datastore dossier
    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    expect(
      await screen.findByText(/RDS PostgreSQL instance allows public snapshot access/i)
    ).toBeInTheDocument();
  });

  it('clicks Trust in Baseline, updates Attack Story status, promotes Story to Case, and manages Asset Mappings', async () => {
    const mock = createCommandMock({ isAdmin: true });
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/command?asset=service%3Acheckout-api');
    render(<App />);

    const dossier = await screen.findByTestId('command-tactical-dossier');
    const trustBtn = await within(dossier).findByRole('button', {
      name: /Trust in Baseline — 45\.155\.205\.42/i,
    });
    fireEvent.click(trustBtn);

    await waitFor(() => {
      expect(
        mock.calls.some(
          (c) =>
            c.method === 'POST' &&
            c.path === '/api/v1/command/baselines/trust' &&
            (c.body as { value?: string })?.value === '45.155.205.42'
        )
      ).toBe(true);
    });

    // Verify Linked Attack Stories section is rendered inside Tactical Dossier too
    const linkedStoriesSection = await within(dossier).findByTestId('dossier-linked-stories');
    expect(
      within(linkedStoriesSection).getByRole('button', {
        name: /SQLi Bypass & Rogue Egress on checkout-api/i,
      })
    ).toBeInTheDocument();

    // Open Attack Story inspector -> update status to Contained + Promote to Case
    const storiesPanel = await screen.findByTestId('command-stories-panel');
    fireEvent.click(
      await within(storiesPanel).findByRole('button', {
        name: /SQLi Bypass & Rogue Egress on checkout-api/i,
      })
    );
    const storyInspector = await screen.findByTestId('command-story-inspector');
    const sitrepCountBeforeStatus = mock.calls.filter((c) => c.path.startsWith('/api/v1/command/sitrep')).length;
    fireEvent.click(within(storyInspector).getByRole('button', { name: 'Contained' }));
    await waitFor(() => {
      expect(
        mock.calls.some(
          (c) =>
            c.method === 'PATCH' &&
            c.path === '/api/v1/command/stories/story-sqli-1' &&
            (c.body as { status?: string })?.status === 'contained'
        )
      ).toBe(true);
      expect(
        mock.calls.filter((c) => c.path.startsWith('/api/v1/command/sitrep')).length
      ).toBeGreaterThan(sitrepCountBeforeStatus);
    });

    fireEvent.click(within(storyInspector).getByRole('button', { name: /Promote to Case/i }));
    await waitFor(() => {
      expect(
        mock.calls.some(
          (c) => c.method === 'POST' && c.path === '/api/v1/command/stories/story-sqli-1/promote'
        )
      ).toBe(true);
    });
    expect(await within(storyInspector).findByRole('button', { name: /Open Case/i })).toBeInTheDocument();

    // Asset Mappings modal CRUD
    fireEvent.click(screen.getByRole('button', { name: /Asset Mappings/i }));
    const modal = await screen.findByRole('dialog', { name: /Asset Mappings/i });
    expect(
      await within(modal).findByText('arn:aws:rds:eu-west-1:123456789012:db:orders-prod')
    ).toBeInTheDocument();

    fireEvent.change(within(modal).getByLabelText(/Match Pattern/i), {
      target: { value: 'api.acme.internal' },
    });
    fireEvent.change(within(modal).getByLabelText(/Target Asset ID/i), {
      target: { value: 'checkout-api' },
    });
    fireEvent.click(within(modal).getByRole('button', { name: /Add Mapping/i }));

    await waitFor(() => {
      expect(
        mock.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/command/mappings')
      ).toBe(true);
    });
    expect(await within(modal).findByText('api.acme.internal')).toBeInTheDocument();

    const delBtns = within(modal).getAllByRole('button', { name: /Delete mapping/i });
    fireEvent.click(delBtns[delBtns.length - 1]);
    await waitFor(() => {
      expect(
        mock.calls.some(
          (c) => c.method === 'DELETE' && c.path === '/api/v1/command/mappings/map-new-2'
        )
      ).toBe(true);
    });
  });

  it('redirects /siem/webhooks to Settings -> Alerts with masked URLs, test delivery, and read-only lock for demo sessions', async () => {
    // 1. Demo session -> clean read-only admin lock in Settings -> Alerts
    const demoMock = createCommandMock({ isAdmin: false });
    vi.stubGlobal('fetch', demoMock.fetchImpl);

    window.history.replaceState(null, '', '/siem/webhooks');
    const { unmount } = render(<App />);

    const demoDialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    expect(await within(demoDialog).findByTestId('settings-alerts-readonly')).toBeInTheDocument();
    expect(within(demoDialog).getByText(/Read-only demo\./i)).toBeInTheDocument();
    unmount();

    // 2. Admin session -> masked URLs, create webhook, send test sitrep
    const adminMock = createCommandMock({ isAdmin: true });
    vi.stubGlobal('fetch', adminMock.fetchImpl);

    window.history.replaceState(null, '', '/siem/webhooks');
    render(<App />);

    const adminDialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    expect(
      await within(adminDialog).findByText('https://hooks.slack.com/services/T12345/B67890/***')
    ).toBeInTheDocument();

    fireEvent.click(within(adminDialog).getByRole('button', { name: /Test webhook SOC Slack/i }));
    await waitFor(() => {
      expect(
        adminMock.calls.some(
          (c) => c.method === 'POST' && c.path === '/api/v1/admin/webhooks/wh-slack-1/test'
        )
      ).toBe(true);
    });

    fireEvent.change(within(adminDialog).getByLabelText('Settings Webhook Name'), {
      target: { value: 'SecOps Discord' },
    });
    fireEvent.change(within(adminDialog).getByLabelText('Settings Webhook URL'), {
      target: { value: 'https://discord.com/api/webhooks/999/test-token-placeholder' },
    });
    fireEvent.click(within(adminDialog).getByRole('button', { name: /Add Webhook/i }));

    await waitFor(() => {
      expect(
        adminMock.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/admin/webhooks')
      ).toBe(true);
    });
    expect(await within(adminDialog).findByText('SecOps Discord')).toBeInTheDocument();
  });

  it('redirects /command -> /posture seamlessly, renders Siembox SVG logo, supports Ctrl+wheel cursor-focal zoom, pan, pinch, toolbar controls, fullscreen, zoom-compensated drag, and equal-height expandable Asset Inspector cards', async () => {
    const mock = createCommandMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    // 1. Navigating to legacy /command bookmark canonicalizes cleanly to /posture preserving query params
    window.history.replaceState(null, '', '/command?range=7d');
    render(<App />);

    expect(window.location.pathname).toBe('/posture');
    expect(window.location.search).toContain('range=7d');
    expect(await screen.findByRole('heading', { name: 'Posture' })).toBeInTheDocument();
    expect(screen.getByText('Service & Threat Map')).toBeInTheDocument();
    expect(screen.getByText('Asset Inspector')).toBeInTheDocument();

    // Brand SVG logo rendered in sidebar
    const logos = document.querySelectorAll<HTMLImageElement>('img[src="/siembox-logo.svg"]');
    expect(logos.length).toBeGreaterThanOrEqual(1);

    const viewport = await screen.findByTestId('tactical-graph-viewport');
    const stage = await screen.findByTestId('tactical-graph-stage');
    const readout = screen.getByTestId('map-zoom-readout');
    expect(readout).toHaveTextContent('100%');

    vi.spyOn(viewport, 'getBoundingClientRect').mockReturnValue({
      left: 100,
      top: 100,
      right: 900,
      bottom: 500,
      width: 800,
      height: 400,
      x: 100,
      y: 100,
      toJSON: () => ({}),
    });

    // 2. Plain scrollwheel WITHOUT Ctrl/Meta MUST NOT preventDefault or change zoom
    const plainWheel = new WheelEvent('wheel', { deltaY: -100, cancelable: true, bubbles: true });
    fireEvent(viewport, plainWheel);
    expect(plainWheel.defaultPrevented).toBe(false);
    expect(readout).toHaveTextContent('100%');

    // 3. Ctrl + scrollwheel zooms around cursor and prevents default browser zoom
    const ctrlWheelIn = new WheelEvent('wheel', {
      deltaY: -120,
      ctrlKey: true,
      clientX: 300,
      clientY: 220,
      cancelable: true,
      bubbles: true,
    });
    fireEvent(viewport, ctrlWheelIn);
    expect(ctrlWheelIn.defaultPrevented).toBe(true);
    const zoomedVal = Number(stage.getAttribute('data-zoom'));
    expect(zoomedVal).toBeGreaterThan(1.1);
    expect(Number(stage.getAttribute('data-pan-x'))).toBeLessThan(0);

    // 3b. 2-finger pinch gesture scales zoom smoothly
    fireEvent.pointerDown(viewport, { pointerId: 31, pointerType: 'touch', clientX: 250, clientY: 200 });
    fireEvent.pointerDown(viewport, { pointerId: 32, pointerType: 'touch', clientX: 350, clientY: 200 });
    fireEvent.pointerMove(viewport, { pointerId: 32, pointerType: 'touch', clientX: 400, clientY: 200 });
    expect(Number(stage.getAttribute('data-zoom'))).toBeGreaterThan(zoomedVal);
    fireEvent.pointerUp(viewport, { pointerId: 31, pointerType: 'touch', clientX: 250, clientY: 200 });
    fireEvent.pointerUp(viewport, { pointerId: 32, pointerType: 'touch', clientX: 400, clientY: 200 });

    // 4. Canvas drag pan updates pan-x / pan-y
    const panXBefore = Number(stage.getAttribute('data-pan-x'));
    const panYBefore = Number(stage.getAttribute('data-pan-y'));
    fireEvent.pointerDown(viewport, { pointerId: 11, pointerType: 'mouse', button: 0, clientX: 250, clientY: 200 });
    fireEvent.pointerMove(viewport, { pointerId: 11, pointerType: 'mouse', clientX: 330, clientY: 245 });
    fireEvent.pointerUp(viewport, { pointerId: 11, pointerType: 'mouse', clientX: 330, clientY: 245 });
    expect(Number(stage.getAttribute('data-pan-x'))).toBe(panXBefore + 80);
    expect(Number(stage.getAttribute('data-pan-y'))).toBe(panYBefore + 45);

    // 5. Toolbar +, -, 100%, Fit, Reset, and Fullscreen (+ Escape exit)
    fireEvent.click(screen.getByRole('button', { name: /Reset zoom to 100%/i }));
    expect(readout).toHaveTextContent('100%');

    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    expect(readout).toHaveTextContent('120%');
    fireEvent.click(screen.getByRole('button', { name: 'Zoom out' }));
    expect(readout).toHaveTextContent('100%');

    // Zoom in to ~2.0x via + clicks and verify zoom-compensated 1:1 node drag
    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    fireEvent.click(screen.getByRole('button', { name: 'Zoom in' }));
    const activeZoom = Number(stage.getAttribute('data-zoom'));
    expect(activeZoom).toBeGreaterThan(1.9);

    const apiNode = screen.getByTestId('tactical-node-service:checkout-api');
    const parseNodeXY = (el: Element) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      return { x: Number(m?.[1] ?? 0), y: Number(m?.[2] ?? 0) };
    };
    const beforeDrag = parseNodeXY(apiNode);
    fireEvent.pointerDown(apiNode, { pointerId: 21, button: 0, clientX: 300, clientY: 200 });
    fireEvent.pointerMove(apiNode, { pointerId: 21, clientX: 400, clientY: 260 });
    fireEvent.pointerUp(apiNode, { pointerId: 21, clientX: 400, clientY: 260 });
    const afterDrag = parseNodeXY(apiNode);
    const expectedDx = Math.round(100 / activeZoom);
    const expectedDy = Math.round(60 / activeZoom);
    expect(Math.abs(afterDrag.x - beforeDrag.x - expectedDx)).toBeLessThanOrEqual(1);
    expect(Math.abs(afterDrag.y - beforeDrag.y - expectedDy)).toBeLessThanOrEqual(1);

    // Fit & Reset buttons
    fireEvent.click(screen.getByRole('button', { name: 'Fit map' }));
    expect(Number(stage.getAttribute('data-zoom'))).toBeGreaterThanOrEqual(0.4);
    expect(Number(stage.getAttribute('data-zoom'))).toBeLessThanOrEqual(2.2);

    fireEvent.click(screen.getByRole('button', { name: 'Reset layout' }));
    expect(readout).toHaveTextContent('100%');
    expect(parseNodeXY(apiNode)).toEqual(beforeDrag);

    // Fullscreen toggle (CSS fallback when requestFullscreen unavailable in jsdom) + Escape exit
    const frame = screen.getByTestId('tactical-graph-frame');
    fireEvent.click(screen.getByRole('button', { name: 'Fullscreen' }));
    expect(frame).toHaveAttribute('data-fullscreen', 'true');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(frame).toHaveAttribute('data-fullscreen', 'false');

    // 6. Asset Inspector equal-height cards & Expand/Collapse toggles (overview + selected asset)
    const overviewCards = screen.getByTestId('asset-inspector-cards');
    const leadExpandBtn = within(overviewCards).getByRole('button', { name: /Expand Lead Attack Story/i });
    expect(leadExpandBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(leadExpandBtn);
    expect(
      within(overviewCards).getByRole('button', { name: /Collapse Lead Attack Story/i })
    ).toHaveAttribute('aria-expanded', 'true');
    expect(within(overviewCards).getByTestId('inspector-card-lead-story')).toHaveAttribute(
      'data-expanded',
      'true'
    );

    // Click checkout-api -> opens selected Asset Inspector with equal-height expandable metadata cards
    fireEvent.click(apiNode);
    const dossier = await screen.findByTestId('command-tactical-dossier');
    const assetCards = within(dossier).getByTestId('asset-inspector-cards');
    const imgExpandBtn = within(assetCards).getByRole('button', { name: /Expand Image & Integrity/i });
    expect(imgExpandBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(imgExpandBtn);
    expect(
      within(assetCards).getByRole('button', { name: /Collapse Image & Integrity/i })
    ).toHaveAttribute('aria-expanded', 'true');
    expect(within(assetCards).getByText(/sha256:7f31a92c401988aa/i)).toBeInTheDocument();
  });

  it('cancels active node drag when a second touch arrives, recovers from touchCancel, and keeps fullscreen open when Escape closes a stacked modal', async () => {
    const mock = createCommandMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/posture');
    render(<App />);

    const viewport = await screen.findByTestId('tactical-graph-viewport');
    const stage = await screen.findByTestId('tactical-graph-stage');
    const frame = screen.getByTestId('tactical-graph-frame');
    const apiNode = screen.getByTestId('tactical-node-service:checkout-api');

    vi.spyOn(viewport, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      right: 800,
      bottom: 400,
      width: 800,
      height: 400,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    const origTransform = apiNode.getAttribute('transform');

    // Start node drag, then immediately place 2 fingers on viewport -> drag cancelled & pinch zooms
    fireEvent.pointerDown(apiNode, { pointerId: 40, pointerType: 'touch', button: 0, clientX: 200, clientY: 200 });
    fireEvent.touchStart(viewport, {
      touches: [
        { identifier: 1, clientX: 200, clientY: 200 },
        { identifier: 2, clientX: 300, clientY: 200 },
      ],
    });
    // Pointer move on the cancelled drag should NOT move the node
    fireEvent.pointerMove(apiNode, { pointerId: 40, pointerType: 'touch', clientX: 350, clientY: 320 });
    expect(apiNode.getAttribute('transform')).toBe(origTransform);

    // Pinch outward zooms stage, then touchCancel cleans up cleanly
    fireEvent.touchMove(viewport, {
      touches: [
        { identifier: 1, clientX: 150, clientY: 200 },
        { identifier: 2, clientX: 350, clientY: 200 },
      ],
    });
    const zoomed = Number(stage.getAttribute('data-zoom'));
    expect(zoomed).toBeGreaterThan(1.5);
    fireEvent.touchCancel(viewport, { touches: [] });

    // Enter fallback fullscreen, open SettingsModal over it, press Escape -> closes modal ONLY
    fireEvent.click(screen.getByRole('button', { name: 'Fullscreen' }));
    expect(frame).toHaveAttribute('data-fullscreen', 'true');

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    expect(await screen.findByRole('dialog', { name: /Workspace Settings/i })).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /Workspace Settings/i })).not.toBeInTheDocument();
    });
    expect(frame).toHaveAttribute('data-fullscreen', 'true');

    // Second Escape exits fullscreen cleanly
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(frame).toHaveAttribute('data-fullscreen', 'false');
  });

  it('bounds Asset Inspector findings pagination when an asset has 116 scan findings', async () => {
    const manyFindings = Array.from({ length: 116 }, (_, idx) => ({
      id: `fnd-bulk-${idx + 1}`,
      tenant_id: 'acme',
      fingerprint: `fp-${idx + 1}`,
      scanner: 'semgrep',
      category: 'sast' as const,
      rule_id: `rule.sql.${idx + 1}`,
      title: `Bulk Finding #${idx + 1}`,
      severity: 'high' as const,
      status: 'open' as const,
      file_path: `services/api/file_${idx + 1}.go`,
      start_line: 10 + idx,
      code_snippet: `const q${idx + 1} = "SELECT *";`,
      service: 'checkout-api',
      occurrences: 1,
      first_seen_ts: 1764345000000000000,
      last_seen_ts: 1764350040000000000,
    }));

    const baseMock = createCommandMock();
    const wrappedFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(raw, 'http://localhost');
      if (url.pathname.includes('/api/v1/command/assets/service/checkout-api')) {
        const res = await baseMock.fetchImpl(input, init);
        const body = await res.json();
        body.findings = manyFindings;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return baseMock.fetchImpl(input, init);
    });
    vi.stubGlobal('fetch', wrappedFetch);

    window.history.replaceState(null, '', '/posture?asset=service:checkout-api');
    render(<App />);

    const dossier = await screen.findByTestId('command-tactical-dossier');
    const findingHeadings = await within(dossier).findAllByText('Findings (116)');
    expect(findingHeadings.length).toBeGreaterThanOrEqual(1);
    expect(within(dossier).getAllByText(/Bulk Finding #/)).toHaveLength(12);
    expect(within(dossier).getByText('Showing 12 of 116 findings')).toBeInTheDocument();

    fireEvent.click(within(dossier).getByRole('button', { name: 'Show 25 more' }));
    expect(within(dossier).getByText('Showing 37 of 116 findings')).toBeInTheDocument();
    expect(within(dossier).getAllByText(/Bulk Finding #/)).toHaveLength(37);
  });
});
