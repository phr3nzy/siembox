import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { App } from '../App';

interface MockFetchCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

function createApiMock() {
  const calls: MockFetchCall[] = [];

  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, 'http://localhost');
    const path = url.pathname;
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
    }
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url: path + url.search, method, headers, body });

    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (path === '/api/v1/auth/status') {
      return json({
        demo_enabled: true,
        demo_api_key: 'sbx_dem_public_demo_key',
        single_org: true,
        principal: {
          tenant_id: 'demo',
          scope: 'readonly_demo',
          email: 'demo@siembox.com',
          role: 'viewer',
          is_demo: true,
        },
      });
    }

    if (path === '/api/v1/auth/login' && method === 'POST') {
      return json({
        token: 'sbx_ses_operator_token_99',
        principal: {
          tenant_id: 'acme-sec',
          scope: 'admin',
          email: 'soc@acme.io',
          role: 'admin',
          is_demo: false,
        },
      });
    }

    if (path === '/api/v1/overview') {
      return json({
        tenant_id: 'demo',
        ingest_eps: 1420.5,
        ingest_bytes_per_sec: 524288,
        storage_bytes: 184549376,
        quota_bytes: 10737418240,
        hot_ring_bytes: 4194304,
        segment_count: 14,
        signals_by_severity: { critical: 2, high: 5, medium: 11, low: 4 },
        open_cases: 3,
        top_entities: [
          {
            tenant_id: 'demo',
            entity_type: 'ip',
            entity_id: '198.51.100.7',
            score: 88.4,
            signal_count: 6,
            last_seen_ts: 1764350000000000000,
            recent_rules: ['SSH Brute Force to Shell', 'SQLi 500 to Egress'],
            updated_at: 1764350000000000000,
          },
        ],
        services: [
          {
            service: 'api-gateway',
            requests: 12400,
            errors: 42,
            error_rate: 0.0033,
            p95_ms: 48.2,
          },
          {
            service: 'payments-db',
            requests: 4100,
            errors: 19,
            error_rate: 0.0046,
            p95_ms: 91.7,
          },
        ],
      });
    }

    if (path === '/api/v1/query' && method === 'POST') {
      return json({
        signal: 'logs',
        columns: ['timestamp', 'severity', 'service', 'host', 'trace_id', 'body', 'attrs'],
        rows: [
          {
            timestamp: 1764350000000000000,
            severity: 'ERROR',
            service: 'auth-service',
            host: 'prod-1',
            trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
            body: 'SQL syntax error near UNION SELECT password_hash FROM users',
            attrs: { src_ip: '198.51.100.7', http_route: '/v1/login' },
          },
          {
            timestamp: 1764350005000000000,
            severity: 'WARN',
            service: 'api-gateway',
            host: 'edge-2',
            trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
            body: 'Upstream auth-service returned HTTP 500',
            attrs: { src_ip: '198.51.100.7', status: '500' },
          },
        ],
        stats: {
          segments_evaluated: 2,
          segments_pruned: 8,
          rows_scanned: 1450,
          hot_rows_scanned: 120,
          duration_ms: 3.4,
        },
      });
    }

    if (path === '/api/v1/traces') {
      return json({
        traces: [
          {
            trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
            root_service: 'api-gateway',
            root_operation: 'POST /checkout',
            start_ts: 1764350000000000000,
            duration_ms: 142.6,
            span_count: 3,
            error_count: 1,
            services: ['api-gateway', 'auth-service', 'payments-db'],
          },
        ],
      });
    }

    if (path.startsWith('/api/v1/traces/')) {
      const traceId = path.replace('/api/v1/traces/', '');
      return json({
        trace_id: traceId,
        start_ts: 1764350000000000000,
        duration_ns: 142600000,
        critical_path_span_ids: ['span-root-001', 'span-db-003'],
        spans: [
          {
            tenant_id: 'demo',
            seq: 10,
            timestamp: 1764350000000000000,
            end_timestamp: 1764350000142600000,
            duration_ns: 142600000,
            trace_id: traceId,
            span_id: 'span-root-001',
            service: 'api-gateway',
            operation: 'POST /checkout',
            kind: 'SERVER',
            status_code: 'ERROR',
            status_msg: 'downstream failure',
            host: 'edge-1',
            attrs: { 'http.method': 'POST', 'http.status_code': '500' },
          },
          {
            tenant_id: 'demo',
            seq: 11,
            timestamp: 1764350000010000000,
            end_timestamp: 1764350000040000000,
            duration_ns: 30000000,
            trace_id: traceId,
            span_id: 'span-auth-002',
            parent_span_id: 'span-root-001',
            service: 'auth-service',
            operation: 'VerifyToken',
            kind: 'INTERNAL',
            status_code: 'OK',
            host: 'auth-1',
            attrs: { 'auth.scheme': 'bearer' },
          },
          {
            tenant_id: 'demo',
            seq: 12,
            timestamp: 1764350000045000000,
            end_timestamp: 1764350000140000000,
            duration_ns: 95000000,
            trace_id: traceId,
            span_id: 'span-db-003',
            parent_span_id: 'span-root-001',
            service: 'payments-db',
            operation: 'SELECT cards WHERE id = ?',
            kind: 'CLIENT',
            status_code: 'ERROR',
            status_msg: 'pq: syntax error at UNION',
            host: 'db-1',
            attrs: { 'db.system': 'postgresql' },
          },
        ],
        logs: [
          {
            tenant_id: 'demo',
            seq: 101,
            timestamp: 1764350000090000000,
            ingest_ts: 1764350000091000000,
            trace_id: traceId,
            span_id: 'span-db-003',
            severity: 'ERROR',
            severity_num: 17,
            service: 'payments-db',
            host: 'db-1',
            body: 'pq: syntax error at UNION SELECT',
            attrs: { src_ip: '198.51.100.7' },
          },
        ],
      });
    }

    if (path === '/api/v1/topology') {
      return json({
        nodes: [
          { service: 'api-gateway', calls: 420, errors: 5, p50_ms: 12.1, p95_ms: 48.2, p99_ms: 110.4 },
          { service: 'auth-service', calls: 410, errors: 1, p50_ms: 6.4, p95_ms: 19.0, p99_ms: 35.2 },
          { service: 'payments-db', calls: 260, errors: 5, p50_ms: 18.5, p95_ms: 91.7, p99_ms: 140.0 },
        ],
        edges: [
          { source: 'api-gateway', target: 'auth-service', calls: 410, errors: 1, p95_ms: 19.0 },
          { source: 'api-gateway', target: 'payments-db', calls: 260, errors: 5, p95_ms: 91.7 },
        ],
      });
    }

    if (path === '/api/v1/metrics/names') {
      return json({
        names: ['http.server.duration_ms', 'system.cpu.utilization', 'siembox.ingest.events'],
      });
    }

    if (path === '/api/v1/metrics/series') {
      return json({
        name: url.searchParams.get('name') ?? 'http.server.duration_ms',
        series: [
          {
            service: 'api-gateway',
            points: [
              {
                timestamp: 1764349940000000000,
                value: 28.4,
                p50: 12.1,
                p95: 41.2,
                p99: 72.0,
              },
              {
                timestamp: 1764350000000000000,
                value: 64.5,
                p50: 15.0,
                p95: 94.2,
                p99: 142.6,
                exemplar_trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
                exemplar_span_id: 'span-db-003',
              },
            ],
          },
        ],
      });
    }

    if (path === '/api/v1/siem/signals' && method === 'GET') {
      return json({
        signals: [
          {
            id: 'sig-001',
            tenant_id: 'demo',
            timestamp: 1764350000150000000,
            rule_id: 'rule-sqli-shell',
            rule_title: 'HTTP 500 SQLi Span Followed by Shell Egress',
            severity: 'critical',
            dedup_key: 'host:db-1',
            status: 'open',
            mitre_tactics: ['TA0001', 'TA0002'],
            mitre_techniques: ['T1190', 'T1059'],
            entity_type: 'ip',
            entity_id: '198.51.100.7',
            summary: 'SQL error span on trace 4bf92f... followed within 12s by /bin/sh curl egress',
            matched_log_seqs: [101, 102],
            matched_trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
          },
          {
            id: 'sig-002',
            tenant_id: 'demo',
            timestamp: 1764349900000000000,
            rule_id: 'rule-ssh-brute',
            rule_title: 'SSH Brute Force Burst',
            severity: 'high',
            dedup_key: 'ip:203.0.113.42',
            status: 'open',
            mitre_tactics: ['TA0006'],
            mitre_techniques: ['T1110'],
            entity_type: 'ip',
            entity_id: '203.0.113.42',
            summary: '14 failed SSH logins within 5m from 203.0.113.42',
          },
        ],
      });
    }

    if (path.startsWith('/api/v1/siem/signals/') && method === 'PATCH') {
      return json({ ok: true });
    }

    if (path === '/api/v1/siem/mitre') {
      return json({
        tactics: [
          {
            id: 'TA0001',
            name: 'Initial Access',
            techniques: [
              { id: 'T1190', name: 'Exploit Public-Facing Application', rule_count: 3, active_signals: 1 },
            ],
          },
          {
            id: 'TA0006',
            name: 'Credential Access',
            techniques: [
              { id: 'T1110', name: 'Brute Force', rule_count: 2, active_signals: 1 },
            ],
          },
        ],
      });
    }

    if (path === '/api/v1/siem/entities') {
      return json({
        entities: [
          {
            tenant_id: 'demo',
            entity_type: 'ip',
            entity_id: '198.51.100.7',
            score: 88.4,
            signal_count: 6,
            last_seen_ts: 1764350000000000000,
            recent_rules: ['HTTP 500 SQLi Span Followed by Shell Egress'],
            updated_at: 1764350000000000000,
          },
        ],
      });
    }

    if (path === '/api/v1/siem/rules' && method === 'GET') {
      return json({
        rules: [
          {
            id: 'rule-sqli-shell',
            title: 'HTTP 500 SQLi Span Followed by Shell Egress',
            level: 'critical',
            enabled: true,
            builtin: true,
            type: 'sequence',
            mitre_tactics: ['TA0001', 'TA0002'],
            mitre_techniques: ['T1190', 'T1059'],
            yaml_body:
              'title: HTTP 500 SQLi Span Followed by Shell Egress\nid: rule-sqli-shell\nlevel: critical\ncorrelation:\n  type: sequence\n  group_by: [trace_id]\n  window: 2m\n',
          },
        ],
      });
    }

    if (path === '/api/v1/siem/replay' && method === 'POST') {
      return json({
        valid: true,
        matched_count: 1,
        signals: [
          {
            id: 'replay-sig-1',
            tenant_id: 'demo',
            timestamp: 1764350000150000000,
            rule_id: 'rule-sqli-shell',
            rule_title: 'HTTP 500 SQLi Span Followed by Shell Egress',
            severity: 'critical',
            dedup_key: 'trace:4bf92f3577b34da6a3ce929d0e0e4736',
            status: 'open',
            summary: 'Replay matched cross-signal span + log sequence within 12s',
            mitre_techniques: ['T1190'],
          },
        ],
        diagnostics: [
          'Step 1 matched span span-db-003 (status_code=ERROR, db.system=postgresql)',
          'Step 2 matched log seq 2 within 120s on trace_id=4bf92f3577b34da6a3ce929d0e0e4736',
        ],
      });
    }

    if (path === '/api/v1/siem/cases' && method === 'GET') {
      return json({
        cases: [
          {
            id: 'case-101',
            tenant_id: 'demo',
            title: 'Active SQLi Intrusion on payments-db',
            description: 'Investigating anomalous UNION query followed by outbound shell',
            severity: 'critical',
            status: 'investigating',
            assignee: 'soc-lead@siembox.com',
            signal_ids: ['sig-001'],
            trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
            ioc_tags: ['ip:198.51.100.7'],
            created_at: 1764350000000000000,
            updated_at: 1764350010000000000,
          },
        ],
      });
    }

    if (path === '/api/v1/siem/cases/case-101' && method === 'GET') {
      return json({
        case: {
          id: 'case-101',
          tenant_id: 'demo',
          title: 'Active SQLi Intrusion on payments-db',
          description: 'Investigating anomalous UNION query followed by outbound shell',
          severity: 'critical',
          status: 'investigating',
          assignee: 'soc-lead@siembox.com',
          signal_ids: ['sig-001'],
          trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
          ioc_tags: ['ip:198.51.100.7'],
          created_at: 1764350000000000000,
          updated_at: 1764350010000000000,
        },
        comments: [
          {
            id: 'cmt-1',
            case_id: 'case-101',
            tenant_id: 'demo',
            author: 'soc-lead@siembox.com',
            body: 'Isolated pod db-1 and captured memory image.',
            created_at: 1764350020000000000,
          },
        ],
      });
    }

    if (path === '/api/v1/admin/keys' && method === 'GET') {
      return json({
        keys: [
          {
            id: 'key-1',
            tenant_id: 'demo',
            name: 'prod-otel-collector',
            prefix: 'sbx_ing_98a1',
            scope: 'ingest',
            created_at: 1764340000000000000,
          },
        ],
      });
    }

    if (path === '/api/v1/admin/keys' && method === 'POST') {
      return json({
        plain_key: 'sbx_ing_live_secret_token_abcd1234',
        record: {
          id: 'key-2',
          tenant_id: 'demo',
          name: (body as { name?: string })?.name ?? 'new-key',
          prefix: 'sbx_ing_live',
          scope: (body as { scope?: string })?.scope ?? 'ingest',
          created_at: 1764350050000000000,
        },
      });
    }

    if (path === '/api/v1/scans/summary' && method === 'GET') {
      return json({
        tenant_id: 'demo',
        open_findings: 3,
        critical_open: 2,
        high_open: 1,
        medium_open: 0,
        low_open: 0,
        secrets_open: 1,
        fixable_open: 2,
        resolved_total: 1,
        repos_monitored: 1,
        runtime_exposed_count: 2,
        by_scanner: { trivy: 1, semgrep: 1, gitleaks: 1 },
        by_category: { sca: 1, sast: 1, secret: 1 },
        recent_runs: [],
      });
    }

    if (path === '/api/v1/scans/runs' && method === 'GET') {
      return json({
        runs: [
          {
            id: 'scan-run-1',
            tenant_id: 'demo',
            timestamp: 1764350040000000000,
            scanner: 'semgrep',
            format: 'semgrep',
            repo: 'acme/commerce-mono',
            branch: 'main',
            commit_sha: '9f31d88a22b1',
            service: 'api-gateway',
            total_findings: 1,
            new_findings: 0,
            resolved_findings: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            secret_count: 0,
            gate_failed: false,
          },
        ],
      });
    }

    if (path === '/api/v1/scans/findings' && method === 'GET') {
      return json({
        findings: [
          {
            id: 'fnd-trivy-1',
            tenant_id: 'demo',
            fingerprint: 'fp-1',
            scanner: 'trivy',
            category: 'sca',
            rule_id: 'CVE-2025-29927',
            cve: 'CVE-2025-29927',
            cwe: 'CWE-285',
            cvss_score: 9.1,
            title: 'Next.js Middleware Authorization Bypass via x-middleware-subrequest',
            description: 'Upgrade next from 15.1.0 to 15.2.3.',
            severity: 'critical',
            status: 'open',
            package: 'next',
            installed_version: '15.1.0',
            fixed_version: '15.2.3',
            file_path: 'pnpm-lock.yaml',
            repo: 'acme/commerce-mono',
            branch: 'main',
            commit_sha: '9f31d88a22b1',
            service: 'api-gateway',
            occurrences: 2,
            first_seen_ts: 1764349900000000000,
            last_seen_ts: 1764350040000000000,
            runtime_exposed: true,
            runtime_signal_count: 2,
          },
          {
            id: 'fnd-gitleaks-1',
            tenant_id: 'demo',
            fingerprint: 'fp-2',
            scanner: 'gitleaks',
            category: 'secret',
            rule_id: 'stripe-access-token',
            cwe: 'CWE-798',
            title: 'Detected Stripe Secret Token (secret redacted)',
            severity: 'critical',
            status: 'open',
            file_path: 'scripts/seed.ts',
            start_line: 14,
            repo: 'acme/commerce-mono',
            branch: 'main',
            commit_sha: '9f31d88a22b1',
            service: 'payments-db',
            occurrences: 1,
            first_seen_ts: 1764350040000000000,
            last_seen_ts: 1764350040000000000,
            runtime_exposed: false,
          },
        ],
      });
    }

    if (path.startsWith('/api/v1/scans/findings/') && method === 'PATCH') {
      return json({ ok: true });
    }

    return json({ error: `Unhandled mock route ${method} ${path}` }, 404);
  });

  return { calls, fetchImpl };
}

describe('Siembox Operator Web Console (Task 6)', () => {
  let apiMock: ReturnType<typeof createApiMock>;

  beforeEach(() => {
    window.localStorage.clear();
    apiMock = createApiMock();
    vi.stubGlobal('fetch', apiMock.fetchImpl);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('boots into read-only demo workspace with overview KPIs and demo banner', async () => {
    render(<App />);

    expect(await screen.findByText(/READ-ONLY DEMO/i)).toBeInTheDocument();
    expect(await screen.findByText(/1,420\.5/)).toBeInTheDocument();
    expect(screen.getByText('198.51.100.7')).toBeInTheDocument();
    expect(screen.getByText('api-gateway')).toBeInTheDocument();

    const overviewCall = apiMock.calls.find((c) => c.url.startsWith('/api/v1/overview'));
    expect(overviewCall).toBeDefined();
    expect(overviewCall?.headers['x-siembox-demo']).toBe('1');
  });

  it('executes SiQL queries in Explorer and inserts quick-filter predicates from the row inspector', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    fireEvent.click(screen.getByRole('button', { name: /Explorer/i }));

    const queryInput = await screen.findByLabelText(/SiQL Query/i);
    fireEvent.change(queryInput, {
      target: { value: 'logs | where severity == "ERROR" | limit 100' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Run Query/i }));

    expect(
      await screen.findByText(/SQL syntax error near UNION SELECT password_hash FROM users/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/8 pruned/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByText(/SQL syntax error near UNION SELECT password_hash FROM users/i)
    );

    const addFilterBtn = await screen.findByRole('button', {
      name: /Add attrs\.src_ip to SiQL filter/i,
    });
    fireEvent.click(addFilterBtn);

    await waitFor(() => {
      expect((queryInput as HTMLInputElement | HTMLTextAreaElement).value).toContain(
        'attrs.src_ip == "198.51.100.7"'
      );
    });
  });

  it('renders Trace Waterfall hierarchy, Critical Path badges, correlated logs, and Service Map', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    const nav = screen.getByLabelText(/Primary Navigation/i);
    fireEvent.click(within(nav).getByRole('button', { name: /Traces/i }));

    expect(await screen.findByText('POST /checkout')).toBeInTheDocument();
    expect(await screen.findByText('SELECT cards WHERE id = ?')).toBeInTheDocument();

    const critBadges = await screen.findAllByText(/CRITICAL PATH/i);
    expect(critBadges.length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole('tab', { name: /Correlated Logs/i }));
    expect(await screen.findByText(/pq: syntax error at UNION SELECT/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Service Map/i }));
    const topologySvg = await screen.findByTestId('service-topology-svg');
    expect(within(topologySvg).getByText('api-gateway')).toBeInTheDocument();
    expect(within(topologySvg).getByText('payments-db')).toBeInTheDocument();
  });

  it('jumps straight from a Metrics Trace Exemplar diamond to that trace waterfall', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    fireEvent.click(screen.getByRole('button', { name: /Metrics/i }));

    const exemplarBtn = await screen.findByTestId(
      'exemplar-4bf92f3577b34da6a3ce929d0e0e4736'
    );
    fireEvent.click(exemplarBtn);

    expect(await screen.findByText('SELECT cards WHERE id = ?')).toBeInTheDocument();
    expect((await screen.findAllByText(/CRITICAL PATH/i)).length).toBeGreaterThanOrEqual(2);
  });

  it('filters SIEM signals via MITRE ATT&CK heatmap cell click and runs Live Replay Sandbox', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    fireEvent.click(screen.getByRole('button', { name: /SIEM/i }));

    expect(
      await screen.findByText('HTTP 500 SQLi Span Followed by Shell Egress')
    ).toBeInTheDocument();
    expect(screen.getByText('SSH Brute Force Burst')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /MITRE ATT&CK/i }));
    const mitreCell = await screen.findByTestId('mitre-cell-T1190');
    fireEvent.click(mitreCell);

    fireEvent.click(
      await screen.findByRole('button', { name: /Filter Signals Queue by T1190/i })
    );

    expect(
      await screen.findByText('HTTP 500 SQLi Span Followed by Shell Egress')
    ).toBeInTheDocument();
    expect(screen.queryByText('SSH Brute Force Burst')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Rule Studio & Replay/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Load Sample Attack/i }));
    fireEvent.click(screen.getByRole('button', { name: /Run Replay/i }));

    expect(
      await screen.findByText(/Step 1 matched span span-db-003/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Replay matched cross-signal span \+ log sequence within 12s/i)
    ).toBeInTheDocument();

    const replayCall = apiMock.calls.find((c) => c.url === '/api/v1/siem/replay');
    expect(replayCall?.method).toBe('POST');
  });

  it('opens Cmd+K / Ctrl+K command palette and navigates to Onboarding', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });

    const paletteInput = await screen.findByPlaceholderText(/Search commands, views, or SiQL/i);
    fireEvent.change(paletteInput, { target: { value: 'Onboarding' } });

    const option = await screen.findByRole('option', { name: /^Onboarding\b/i });
    fireEvent.click(option);

    const escapedOrigin = window.location.origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const ingestMentions = await screen.findAllByText(new RegExp(escapedOrigin, 'i'));
    expect(ingestMentions.length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByRole('button', { name: /Generate Scoped API Key/i })).toBeDisabled();
  });

  it('supports instant single-key (1-8), G+key chord navigation, and / SiQL focus', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Direct key '3' jumps to Explorer without animation delay (Nav 1 is Command, Nav 2 is Overview)
    fireEvent.keyDown(window, { key: '3' });
    const siqlInput = await screen.findByLabelText(/SiQL Query/i);
    expect(siqlInput).toBeInTheDocument();

    // '/' focuses SiQL input when not inside an input
    siqlInput.blur();
    fireEvent.keyDown(window, { key: '/' });
    await waitFor(() => expect(document.activeElement).toBe(siqlInput));

    // Blur input, then G -> P chord jumps straight to Posture (and G -> V alias still works)
    siqlInput.blur();
    fireEvent.keyDown(window, { key: 'g' });
    expect(await screen.findByText(/G …/i)).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'p' });
    expect(await screen.findByTestId('view-stage-posture')).toHaveAttribute('data-instant', 'true');
    expect(window.location.pathname).toBe('/posture');

    fireEvent.keyDown(window, { key: '2' });
    expect(await screen.findByTestId('view-stage-overview')).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'g' });
    fireEvent.keyDown(window, { key: 'v' });
    expect(await screen.findByTestId('view-stage-posture')).toHaveAttribute('data-instant', 'true');

    // G -> T chord jumps straight to Traces
    fireEvent.keyDown(window, { key: 'g' });
    fireEvent.keyDown(window, { key: 't' });
    expect(await screen.findByText('POST /checkout')).toBeInTheDocument();
  });

  it('operates custom Select and Switch controls across Explorer and Metrics without leaking global shortcuts', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Explorer custom Select (Time Range & Row Limit)
    fireEvent.keyDown(window, { key: '3' });
    const rangeCombo = await screen.findByRole('combobox', { name: /Time Range/i });
    fireEvent.click(rangeCombo);
    const rangeMenu = screen.getByRole('listbox', { name: /Time Range/i });
    fireEvent.click(within(rangeMenu).getByRole('option', { name: 'Last 1h' }));
    expect(rangeCombo).toHaveTextContent('Last 1h');

    // Opening a combobox via keyboard and pressing '6' type-ahead must NOT jump to SIEM view
    const limitCombo = screen.getByRole('combobox', { name: /Row Limit/i });
    fireEvent.keyDown(limitCombo, { key: 'ArrowDown' });
    fireEvent.keyDown(limitCombo, { key: '5' });
    fireEvent.keyDown(limitCombo, { key: 'Enter' });
    expect(limitCombo).toHaveTextContent('500 rows');
    expect(screen.getByLabelText(/SiQL Query/i)).toBeInTheDocument();

    // Metrics custom Switch (Overlay p95 / p99 Quantiles)
    fireEvent.keyDown(window, { key: '5' });
    const quantileSwitch = await screen.findByRole('switch', {
      name: /Overlay p95 \/ p99 Quantiles/i,
    });
    expect(quantileSwitch).toHaveAttribute('aria-checked', 'true');
    fireEvent.click(quantileSwitch);
    expect(quantileSwitch).toHaveAttribute('aria-checked', 'false');
  });

  it('submits Traces filter on Enter, supports keyboard Topology node activation, and blocks shortcuts while mobile drawer is open', async () => {
    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Open mobile navigation drawer; pressing '3' must NOT switch away from Overview
    fireEvent.click(screen.getByLabelText('Open navigation menu'));
    expect(await screen.findByRole('dialog', { name: 'Navigation Drawer' })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: '3' });
    expect(screen.queryByLabelText(/SiQL Query/i)).not.toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });

    // Switch to Traces, press Enter in Filter Service, and activate a Service Map node via keyboard
    fireEvent.keyDown(window, { key: '4' });
    const svcInput = await screen.findByLabelText(/Filter Service/i);
    fireEvent.change(svcInput, { target: { value: 'payments-db' } });
    fireEvent.keyDown(svcInput, { key: 'Enter' });

    await waitFor(() => {
      expect(
        apiMock.calls.some((c) => c.url.includes('/api/v1/traces') && c.url.includes('service=payments-db'))
      ).toBe(true);
    });

    fireEvent.click(screen.getByRole('tab', { name: /Service Map/i }));
    const nodeBtn = await screen.findByRole('button', { name: 'Filter traces for payments-db' });
    fireEvent.keyDown(nodeBtn, { key: 'Enter' });
    expect((await screen.findAllByText('POST /checkout')).length).toBeGreaterThanOrEqual(1);
  });

  it('renders Scans posture, filters findings with inline SiQL, triages findings optimistically, and pivots to live Traces or Explorer', async () => {
    const baseFetch = window.fetch;
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (new URL(url, 'http://localhost').pathname === '/api/v1/auth/status') {
        return new Response(
          JSON.stringify({
            demo_enabled: true,
            single_org: true,
            principal: {
              tenant_id: 'acme-sec',
              scope: 'admin',
              email: 'soc@acme.io',
              role: 'admin',
              is_demo: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return baseFetch(input, init);
    });
    render(<App />);
    await screen.findByRole('button', { name: 'Workspace acme-sec' });

    // Navigate to Scans via G -> C chord
    fireEvent.keyDown(window, { key: 'g' });
    fireEvent.keyDown(window, { key: 'c' });

    const hero = await screen.findByTestId('scans-open-hero');
    expect(hero).toHaveTextContent('3');
    expect(
      await screen.findByText(/Next\.js Middleware Authorization Bypass/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Detected Stripe Secret Token/i)).toBeInTheDocument();

    // Filter inline using the SiqlEditor filter box
    const siqlFilter = screen.getByLabelText('Filter Findings SiQL');
    fireEvent.change(siqlFilter, { target: { value: 'scanner == "trivy"' } });

    expect(screen.getByText(/Next\.js Middleware Authorization Bypass/i)).toBeInTheDocument();
    expect(screen.queryByText(/Detected Stripe Secret Token/i)).not.toBeInTheDocument();

    // Optimistic triage PATCH
    const resolveBtn = screen.getByRole('button', { name: /^Resolve finding/i });
    fireEvent.click(resolveBtn);
    await waitFor(() => {
      expect(
        apiMock.calls.some(
          (c) => c.url === '/api/v1/scans/findings/fnd-trivy-1' && c.method === 'PATCH'
        )
      ).toBe(true);
    });

    // Switch to Scan runs and CI integration tabs
    fireEvent.click(screen.getByRole('tab', { name: /Scan runs/i }));
    expect(await screen.findByText(/-1 fixed/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /CI integration/i }));
    fireEvent.click(screen.getByRole('tab', { name: /GitLab CI/i }));
    expect(await screen.findByText(/\.gitlab-ci\.yml security posture gate/i)).toBeInTheDocument();

    // Switch back to Findings and click LIVE runtime correlation badge -> jumps to Traces
    fireEvent.click(screen.getByRole('tab', { name: /^Findings/i }));
    const liveBadge = await screen.findByRole('button', { name: /Inspect runtime traces for api-gateway/i });
    fireEvent.click(liveBadge);
    expect(await screen.findByText('POST /checkout')).toBeInTheDocument();

    // Jump back via key '7', test '/' focus on Scans SiQL input + runtimeOnly Explorer pivot
    fireEvent.keyDown(window, { key: '7' });
    await screen.findByTestId('scans-open-hero');
    const scansSiqlInput = screen.getByLabelText('Filter Findings SiQL') as HTMLInputElement;
    scansSiqlInput.blur();
    fireEvent.keyDown(window, { key: '/' });
    await waitFor(() => expect(document.activeElement).toBe(scansSiqlInput));
    scansSiqlInput.blur();

    fireEvent.click(screen.getByRole('button', { name: /Filter live services/i }));
    fireEvent.click(screen.getByRole('button', { name: /Open in Explorer/i }));
    const explorerInput = (await screen.findByLabelText(/SiQL Query/i)) as HTMLInputElement;
    expect(explorerInput.value).toContain('findings | where');
    expect(explorerInput.value).toContain('runtime_exposed == true');
  });
});
