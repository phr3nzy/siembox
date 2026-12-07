import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { App } from '../App';
import { SiemboxApiClient } from '../api/client';
import { TracesView } from '../views/TracesView';
import {
  formatCompactCount,
  formatCompactRuleLabel,
  formatCompressionRatio,
  formatRelativeAge,
} from '../utils/format';
import { buildConsoleUrl, parseConsoleUrl } from '../utils/router';

function createDelayedResolver<T>() {
  let resolve!: (val: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function createCustomizableMock(overrides?: {
  postureGate?: Promise<void>;
  servicesGate?: Promise<void>;
  topologyPayload?: unknown;
}) {
  const calls: string[] = [];

  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, 'http://localhost');
    const path = url.pathname;
    const method = (init?.method ?? 'GET').toUpperCase();
    calls.push(`${method} ${path}${url.search}`);

    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (path === '/api/v1/auth/status') {
      return json({
        demo_enabled: true,
        demo_api_key: 'sbx_dem_key',
        single_org: true,
        principal: {
          tenant_id: 'demo',
          scope: 'readonly_demo',
          is_demo: true,
        },
      });
    }

    if (path === '/api/v1/overview') {
      const sec = url.searchParams.get('section');
      if (sec === 'posture' && overrides?.postureGate) {
        await overrides.postureGate;
      }
      if (sec === 'services' && overrides?.servicesGate) {
        await overrides.servicesGate;
      }
      return json({
        tenant_id: 'demo',
        ingest_eps: 1420.5,
        ingest_bytes_per_sec: 524288,
        storage_bytes: 184549376,
        quota_bytes: 10737418240,
        hot_ring_bytes: 4194304,
        segment_count: 14,
        signals_by_severity: { critical: 4, high: 2, medium: 1, low: 0 },
        open_cases: 1,
        top_entities:
          sec === 'posture' || sec === 'services'
            ? []
            : [
                {
                  tenant_id: 'demo',
                  entity_type: 'ip',
                  entity_id: '198.51.100.88',
                  score: 96.0,
                  signal_count: 12,
                  last_seen_ts: 1764350000000000000,
                  recent_rules: ['rule-sqli-shell'],
                },
              ],
        services:
          sec === 'posture' || sec === 'entities'
            ? []
            : [
                {
                  service: 'api-gateway',
                  requests: 992,
                  errors: 496,
                  error_rate: 0.5,
                  p95_ms: 390.0,
                },
              ],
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
            timestamp: 1764350000000000000,
            end_timestamp: 1764350000142600000,
            duration_ns: 142600000,
            trace_id: traceId,
            span_id: 'span-root-001',
            service: 'api-gateway',
            operation: 'POST /checkout',
            kind: 'SERVER',
            status_code: 'ERROR',
            attrs: { 'http.method': 'POST' },
          },
          {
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
            attrs: { 'db.system': 'postgresql' },
          },
        ],
        logs: [
          {
            seq: 101,
            timestamp: 1764350000090000000,
            trace_id: traceId,
            span_id: 'span-db-003',
            severity: 'ERROR',
            service: 'payments-db',
            body: 'pq: syntax error at UNION SELECT',
          },
        ],
      });
    }

    if (path === '/api/v1/topology') {
      return json(
        overrides?.topologyPayload ?? {
          nodes: [
            { service: 'api-gateway', calls: 1354, errors: 677, p50_ms: 216, p95_ms: 390, p99_ms: 412 },
            { service: 'auth-service', calls: 677, errors: 0, p50_ms: 8, p95_ms: 8, p99_ms: 11 },
            { service: 'payments-db', calls: 1354, errors: 677, p50_ms: 189, p95_ms: 360, p99_ms: 395 },
            { service: 'worker', calls: 677, errors: 0, p50_ms: 9, p95_ms: 9, p99_ms: 14 },
          ],
          edges: [
            { source: 'api-gateway', target: 'auth-service', calls: 677, errors: 0, p95_ms: 8 },
            { source: 'api-gateway', target: 'payments-db', calls: 1354, errors: 677, p95_ms: 360 },
            { source: 'payments-db', target: 'worker', calls: 677, errors: 0, p95_ms: 9 },
          ],
        }
      );
    }

    if (path === '/api/v1/metrics/names') {
      return json({ names: ['http.server.duration_ms'] });
    }

    if (path === '/api/v1/metrics/series') {
      return json({
        name: 'http.server.duration_ms',
        series: [
          {
            service: 'api-gateway',
            points: [
              {
                timestamp: 1764349940000000000,
                value: 180.0,
                p50: 150.0,
                p95: 205.0,
                p99: 216.0,
              },
              {
                timestamp: 1764350000000000000,
                value: 216.0,
                p50: 190.0,
                p95: 216.0,
                p99: 216.0,
                exemplar_trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
                exemplar_span_id: 'span-db-003',
              },
            ],
          },
        ],
      });
    }

    if (path === '/api/v1/siem/signals') {
      return json({ signals: [] });
    }

    if (path === '/api/v1/siem/mitre') {
      return json({
        tactics: [
          {
            id: 'TA0001',
            name: 'Initial Access',
            techniques: [
              {
                id: 'T1190',
                name: 'Exploit Public-Facing Application',
                rule_count: 2,
                active_signals: 5,
              },
            ],
          },
        ],
      });
    }

    if (path === '/api/v1/siem/entities') return json({ entities: [] });
    if (path === '/api/v1/siem/rules') return json({ rules: [] });
    if (path === '/api/v1/siem/cases') return json({ cases: [] });

    return json({});
  });

  return { calls, fetchImpl };
}

describe('Stateful URL Routing, Progressive Loading, Chart Bounds & Service Topology', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('round-trips URL routes cleanly across views, sub-tabs, and query parameters', () => {
    const traceRoute = parseConsoleUrl(
      '/traces',
      '?trace=4bf92f3577b34da6a3ce929d0e0e4736&span=span-db-003&service=payments-db'
    );
    expect(traceRoute).toMatchObject({
      view: 'traces',
      tracesMode: 'waterfall',
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: 'span-db-003',
      traceService: 'payments-db',
    });
    expect(buildConsoleUrl(traceRoute)).toBe(
      '/traces?trace=4bf92f3577b34da6a3ce929d0e0e4736&span=span-db-003&service=payments-db'
    );

    const mitreRoute = parseConsoleUrl('/siem/mitre', '?technique=T1190');
    expect(mitreRoute).toMatchObject({
      view: 'siem',
      siemTab: 'mitre',
      siemTechnique: 'T1190',
    });
    expect(buildConsoleUrl(mitreRoute)).toBe('/siem/mitre?technique=T1190');

    // Posture routes (including seamless /command -> /posture alias, slash-bearing ARNs, story deep-links, and /siem/webhooks)
    const cmdSvcRoute = parseConsoleUrl('/command', '?asset=service:checkout-api&range=24h');
    expect(cmdSvcRoute).toMatchObject({
      view: 'posture',
      commandAsset: 'service:checkout-api',
      commandRange: '24h',
    });
    expect(buildConsoleUrl(cmdSvcRoute)).toBe('/posture?asset=service%3Acheckout-api');

    const postureDirect = parseConsoleUrl('/posture', '?asset=service:checkout-api&range=7d');
    expect(postureDirect).toMatchObject({
      view: 'posture',
      commandAsset: 'service:checkout-api',
      commandRange: '7d',
    });
    expect(buildConsoleUrl(postureDirect)).toBe('/posture?asset=service%3Acheckout-api&range=7d');

    const arnAsset = 'datastore:arn:aws:rds:eu-west-1:123456789012:db:orders-prod/primary';
    const cmdArnRoute = parseConsoleUrl(
      '/command',
      `?asset=${encodeURIComponent(arnAsset)}&range=7d&focus=toxic`
    );
    expect(cmdArnRoute).toMatchObject({
      view: 'posture',
      commandAsset: arnAsset,
      commandRange: '7d',
      commandFocus: 'toxic',
    });
    const rebuiltArn = buildConsoleUrl(cmdArnRoute);
    expect(rebuiltArn.startsWith('/posture?')).toBe(true);
    const reparsedArn = parseConsoleUrl(
      rebuiltArn.split('?')[0],
      `?${rebuiltArn.split('?')[1] ?? ''}`
    );
    expect(reparsedArn).toEqual(cmdArnRoute);

    const cmdStoryRoute = parseConsoleUrl('/command', '?story=story-abc-123&focus=stories');
    expect(cmdStoryRoute).toMatchObject({
      view: 'posture',
      commandStoryId: 'story-abc-123',
      commandFocus: 'stories',
    });
    expect(buildConsoleUrl(cmdStoryRoute)).toBe('/posture?story=story-abc-123&focus=stories');

    const settingsRoute = parseConsoleUrl('/settings/storage', '');
    expect(settingsRoute).toMatchObject({
      view: 'posture',
      settingsOpen: true,
      settingsSection: 'storage',
    });
    expect(buildConsoleUrl(settingsRoute)).toBe('/settings/storage');

    const webhooksRoute = parseConsoleUrl('/siem/webhooks', '');
    expect(webhooksRoute).toMatchObject({
      view: 'siem',
      siemTab: 'webhooks',
    });
    expect(buildConsoleUrl(webhooksRoute)).toBe('/siem/webhooks');

    // Root '/' still resolves cleanly to overview
    expect(parseConsoleUrl('/', '')).toEqual({ view: 'overview' });

    // Unknown paths gracefully fall back to overview
    expect(parseConsoleUrl('/non-existent-route', '')).toEqual({ view: 'overview' });
  });

  it('deep-links from Metrics exemplar to exact Trace + Span with URL query params and restores on Browser Back', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/metrics?name=http.server.duration_ms&step=5m');
    render(<App />);

    // Boots straight into Metrics view with 5m step from URL
    const stepCombo = await screen.findByRole('combobox', { name: /Rollup Step/i });
    expect(stepCombo).toHaveTextContent('5m step');

    // Click exemplar diamond -> navigates to /traces?trace=...&span=span-db-003 and selects span-db-003
    const exemplar = await screen.findByTestId('exemplar-4bf92f3577b34da6a3ce929d0e0e4736');
    fireEvent.click(exemplar);

    const inspector = await screen.findByTestId('active-span-inspector');
    expect(inspector).toHaveTextContent('payments-db :: SELECT cards WHERE id = ? (span-db-003)');
    expect(window.location.pathname).toBe('/traces');
    expect(window.location.search).toContain('trace=4bf92f3577b34da6a3ce929d0e0e4736');
    expect(window.location.search).toContain('span=span-db-003');

    // Browser Back (popstate) returns to Metrics view with 5m step preserved
    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    expect(await screen.findByRole('combobox', { name: /Rollup Step/i })).toHaveTextContent(
      '5m step'
    );
  });

  it('boots directly into a deep-linked MITRE technique URL inside a self-contained scrollable matrix', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/siem/mitre?technique=T1190');
    render(<App />);

    const matrixViewport = await screen.findByTestId('mitre-matrix-scroll');
    expect(matrixViewport).toHaveClass('sbx-mitre-viewport');
    expect(
      await screen.findByRole('button', { name: /Filter Signals Queue by T1190/i })
    ).toBeInTheDocument();
  });

  it('strictly rejects Metrics chart hover outside plot bounds (margins, axes, and wide-screen letterboxing)', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/metrics');
    render(<App />);

    const chartSvg = await screen.findByRole('img', {
      name: /Time-series chart for http\.server\.duration_ms/i,
    });

    // Case 1: Standard 760x250 bounding box
    vi.spyOn(chartSvg, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      right: 760,
      bottom: 250,
      width: 760,
      height: 250,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    // Inside plot area (padL=54..736, padT=18..220) -> activates scrub tooltip
    fireEvent.pointerMove(chartSvg, { clientX: 320, clientY: 110 });
    expect(screen.getByTestId('metrics-scrub-tooltip')).toBeInTheDocument();

    // Left Y-axis label gutter (clientX=24 < 54) -> deactivates scrub tooltip
    fireEvent.pointerMove(chartSvg, { clientX: 24, clientY: 110 });
    expect(screen.queryByTestId('metrics-scrub-tooltip')).not.toBeInTheDocument();

    // Re-enter plot, then move to bottom X-axis label gutter (clientY=238 > 220) -> deactivates
    fireEvent.pointerMove(chartSvg, { clientX: 320, clientY: 110 });
    expect(screen.getByTestId('metrics-scrub-tooltip')).toBeInTheDocument();
    fireEvent.pointerMove(chartSvg, { clientX: 320, clientY: 238 });
    expect(screen.queryByTestId('metrics-scrub-tooltip')).not.toBeInTheDocument();

    // Top margin (clientY=6 < 18) & right margin (clientX=748 > 736) -> stays inactive
    fireEvent.pointerMove(chartSvg, { clientX: 320, clientY: 6 });
    expect(screen.queryByTestId('metrics-scrub-tooltip')).not.toBeInTheDocument();
    fireEvent.pointerMove(chartSvg, { clientX: 748, clientY: 110 });
    expect(screen.queryByTestId('metrics-scrub-tooltip')).not.toBeInTheDocument();

    // Case 2: Ultra-wide 1600x250 container before ResizeObserver tick (420px letterbox on left/right)
    vi.spyOn(chartSvg, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      right: 1600,
      bottom: 250,
      width: 1600,
      height: 250,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });
    // clientX=250 is inside the left empty letterbox (< 420) and must NOT activate!
    fireEvent.pointerMove(chartSvg, { clientX: 250, clientY: 110 });
    expect(screen.queryByTestId('metrics-scrub-tooltip')).not.toBeInTheDocument();
  });

  it('loads Overview sections progressively without fake-zero posture flashes or blocking on slow span topology', async () => {
    const postureGate = createDelayedResolver<void>();
    const servicesGate = createDelayedResolver<void>();
    const mock = createCustomizableMock({
      postureGate: postureGate.promise,
      servicesGate: servicesGate.promise,
    });
    vi.stubGlobal('fetch', mock.fetchImpl);

    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Entities resolve immediately even while posture & services are still in-flight!
    expect(await screen.findByText('198.51.100.88')).toBeInTheDocument();

    // While posture is loading, Open signals must show skeletons rather than a fake "0"
    expect(screen.queryByText('No span telemetry ingested yet.')).not.toBeInTheDocument();

    // Resolve posture -> KPIs render immediately while services is STILL loading
    postureGate.resolve();
    expect(await screen.findByText(/1,420\.5/)).toBeInTheDocument();
    expect(document.querySelectorAll('.sbx-skeleton').length).toBeGreaterThan(0);

    // Resolve services -> Services table transitions from skeleton to real row
    servicesGate.resolve();
    expect(await screen.findByText('api-gateway')).toBeInTheDocument();
  });

  it('only re-fetches signals when SIEM signal filters change instead of re-querying all 5 SIEM sections', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/siem');
    render(<App />);

    const sevCombo = await screen.findByRole('combobox', { name: /Signal Severity Filter/i });
    const initialMitreCalls = mock.calls.filter((c) => c.includes('/api/v1/siem/mitre')).length;
    const initialRuleCalls = mock.calls.filter((c) => c.includes('/api/v1/siem/rules')).length;

    fireEvent.click(sevCombo);
    const menu = screen.getByRole('listbox');
    fireEvent.click(within(menu).getByRole('option', { name: 'Critical' }));

    await waitFor(() => {
      expect(
        mock.calls.some((c) => c.includes('/api/v1/siem/signals') && c.includes('severity=critical'))
      ).toBe(true);
    });

    // Unrelated SIEM sections must NOT be re-fetched on signal filter change
    expect(mock.calls.filter((c) => c.includes('/api/v1/siem/mitre')).length).toBe(
      initialMitreCalls
    );
    expect(mock.calls.filter((c) => c.includes('/api/v1/siem/rules')).length).toBe(
      initialRuleCalls
    );
  });

  it('positions Service Map nodes with collision-free p95/p99 metrics and supports pointer drag + Reset layout', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Clicking "Service map" on Overview routes directly to /traces?mode=topology
    fireEvent.click(await screen.findByRole('button', { name: 'Service map' }));
    expect(window.location.pathname).toBe('/traces');
    expect(window.location.search).toContain('mode=topology');

    const svg = await screen.findByTestId('service-topology-svg');
    expect(within(svg).getByText(/p99 412ms/i)).toBeInTheDocument();

    // Parse node positions and verify edge pill centers do NOT collide with any service card [x..x+220, y..y+88]
    const nodeEls = svg.querySelectorAll<SVGGElement>('.sbx-topo-node');
    expect(nodeEls.length).toBe(4);
    const boxes = Array.from(nodeEls).map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const x = Number(m?.[1] ?? 0);
      const y = Number(m?.[2] ?? 0);
      return { x, y, right: x + 220, bottom: y + 88 };
    });

    const pillEls = svg.querySelectorAll<SVGGElement>('.sbx-topo-edge-pill');
    expect(pillEls.length).toBe(3);
    for (const pill of Array.from(pillEls)) {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(pill.getAttribute('transform') ?? '');
      const px = Number(m?.[1] ?? 0);
      const py = Number(m?.[2] ?? 0);
      for (const box of boxes) {
        const insideNode =
          px >= box.x && px <= box.right && py >= box.y && py <= box.bottom;
        expect(insideNode).toBe(false);
      }
    }

    // Drag api-gateway by (+140, +90) -> moves node without navigating away and reveals Reset layout
    const gwNode = screen.getByTestId('topo-node-api-gateway');
    const origTransform = gwNode.getAttribute('transform');
    fireEvent.pointerDown(gwNode, { pointerId: 1, button: 0, clientX: 100, clientY: 100 });
    fireEvent.pointerMove(gwNode, { pointerId: 1, clientX: 240, clientY: 190 });
    fireEvent.pointerUp(gwNode, { pointerId: 1, clientX: 240, clientY: 190 });

    const movedTransform = gwNode.getAttribute('transform');
    expect(movedTransform).not.toBe(origTransform);
    expect(screen.getByTestId('service-topology-svg')).toBeInTheDocument();

    const resetBtn = screen.getByRole('button', { name: 'Reset layout' });
    fireEvent.click(resetBtn);
    expect(gwNode.getAttribute('transform')).toBe(origTransform);
  });

  it('applies animated stage transitions on pointer clicks and instant 0ms snap on keyboard shortcuts', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Pointer click on Explorer nav item -> animated stage (data-instant="false")
    const nav = screen.getByLabelText(/Primary Navigation/i);
    fireEvent.click(within(nav).getByRole('button', { name: /Explorer/i }));
    expect(await screen.findByTestId('view-stage-explorer')).toHaveAttribute(
      'data-instant',
      'false'
    );

    // Keyboard shortcut '5' -> instant 0ms snap to Metrics (data-instant="true")
    fireEvent.keyDown(window, { key: '5' });
    expect(await screen.findByTestId('view-stage-metrics')).toHaveAttribute(
      'data-instant',
      'true'
    );

    // Keyboard shortcut '1' -> instant 0ms snap to Posture (data-instant="true")
    fireEvent.keyDown(window, { key: '1' });
    expect(await screen.findByTestId('view-stage-posture')).toHaveAttribute(
      'data-instant',
      'true'
    );
    expect(window.location.pathname).toBe('/posture');
  });

  it('lays out cyclic and large disconnected service graphs without overlapping nodes and supports keyboard nudging + pointerCancel', async () => {
    const cyclicAndLargeTopology = {
      nodes: [
        { service: 'svc-a', calls: 500, errors: 10, p50_ms: 10, p95_ms: 25, p99_ms: 40 },
        { service: 'svc-b', calls: 450, errors: 0, p50_ms: 8, p95_ms: 18, p99_ms: 29 },
        { service: 'svc-c', calls: 400, errors: 2, p50_ms: 12, p95_ms: 30, p99_ms: 55 },
        { service: 'iso-1', calls: 90, errors: 0, p50_ms: 4, p95_ms: 9, p99_ms: 12 },
        { service: 'iso-2', calls: 80, errors: 0, p50_ms: 4, p95_ms: 9, p99_ms: 12 },
        { service: 'iso-3', calls: 70, errors: 0, p50_ms: 4, p95_ms: 9, p99_ms: 12 },
        { service: 'iso-4', calls: 60, errors: 0, p50_ms: 4, p95_ms: 9, p99_ms: 12 },
        { service: 'iso-5', calls: 50, errors: 0, p50_ms: 4, p95_ms: 9, p99_ms: 12 },
      ],
      edges: [
        // 3-cycle + bidirectional edge
        { source: 'svc-a', target: 'svc-b', calls: 450, errors: 0, p95_ms: 18 },
        { source: 'svc-b', target: 'svc-a', calls: 120, errors: 1, p95_ms: 22 },
        { source: 'svc-b', target: 'svc-c', calls: 400, errors: 2, p95_ms: 30 },
        { source: 'svc-c', target: 'svc-a', calls: 95, errors: 0, p95_ms: 14 },
      ],
    };
    const mock = createCustomizableMock({ topologyPayload: cyclicAndLargeTopology });
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/traces?mode=topology');
    render(<App />);

    const svg = await screen.findByTestId('service-topology-svg');
    const nodes = Array.from(svg.querySelectorAll<SVGGElement>('.sbx-topo-node'));
    expect(nodes.length).toBe(8);

    const rects = nodes.map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const x = Number(m?.[1] ?? 0);
      const y = Number(m?.[2] ?? 0);
      return { id: el.getAttribute('data-testid'), x, y, r: x + 220, b: y + 88 };
    });

    // Every pair of nodes must have non-overlapping bounding boxes with >= 40px breathing room on X or Y
    for (let i = 0; i < rects.length; i++) {
      for (let j = i + 1; j < rects.length; j++) {
        const a = rects[i];
        const b = rects[j];
        const sepX = Math.max(b.x - a.r, a.x - b.r);
        const sepY = Math.max(b.y - a.b, a.y - b.b);
        expect(Math.max(sepX, sepY)).toBeGreaterThanOrEqual(40);
      }
    }

    // Alt+ArrowRight nudges focused node by +20px X; pointerCancel aborts cleanly
    const nodeA = screen.getByTestId('topo-node-svc-a');
    const before = nodeA.getAttribute('transform');
    fireEvent.keyDown(nodeA, { key: 'ArrowRight', altKey: true });
    expect(nodeA.getAttribute('transform')).not.toBe(before);

    fireEvent.pointerDown(nodeA, { pointerId: 9, button: 0, clientX: 50, clientY: 50 });
    fireEvent.pointerMove(nodeA, { pointerId: 9, clientX: 120, clientY: 120 });
    fireEvent.pointerCancel(nodeA, { pointerId: 9 });
    expect(screen.getByTestId('service-topology-svg')).toBeInTheDocument();
  });

  it('pivots from Correlated Logs span_id link directly to that span in the Waterfall with updated URL params', async () => {
    const mock = createCustomizableMock();
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(
      null,
      '',
      '/traces?trace=4bf92f3577b34da6a3ce929d0e0e4736&tab=logs'
    );
    render(<App />);

    // Boots into Correlated Logs tab and clicks span-db-003 button
    const spanLink = await screen.findByRole('button', { name: 'span-db-003' });
    fireEvent.click(spanLink);

    const inspector = await screen.findByTestId('active-span-inspector');
    expect(inspector).toHaveTextContent('payments-db :: SELECT cards WHERE id = ? (span-db-003)');
    expect(window.location.search).toContain('span=span-db-003');
    expect(window.location.search).not.toContain('tab=logs');
  });

  it('deflects skip-layer & crossing Service Map edges around intermediate cards, renders edge p99, and tracks 1:1 pointer drag without shifting undragged nodes', async () => {
    const skipAndCrossTopology = {
      nodes: [
        { service: 'api-gateway', calls: 900, errors: 12, p50_ms: 15, p95_ms: 48, p99_ms: 92 },
        { service: 'web-bff', calls: 700, errors: 0, p50_ms: 11, p95_ms: 31, p99_ms: 60 },
        { service: 'auth-service', calls: 820, errors: 0, p50_ms: 6, p95_ms: 14, p99_ms: 25 },
        { service: 'billing-svc', calls: 540, errors: 4, p50_ms: 22, p95_ms: 64, p99_ms: 118 },
        { service: 'postgres-primary', calls: 1100, errors: 8, p50_ms: 9, p95_ms: 35, p99_ms: 78 },
      ],
      edges: [
        // 2x2 crossing pair between Layer 0 and Layer 1
        { source: 'api-gateway', target: 'billing-svc', calls: 540, errors: 4, p95_ms: 64, p99_ms: 118 },
        { source: 'web-bff', target: 'auth-service', calls: 700, errors: 0, p95_ms: 14, p99_ms: 25 },
        { source: 'api-gateway', target: 'auth-service', calls: 120, errors: 0, p95_ms: 12, p99_ms: 20 },
        { source: 'auth-service', target: 'postgres-primary', calls: 600, errors: 0, p95_ms: 19, p99_ms: 41 },
        // Direct Layer 0 -> Layer 2 skip-layer edge right across Layer 1
        { source: 'api-gateway', target: 'postgres-primary', calls: 500, errors: 8, p95_ms: 35, p99_ms: 78 },
      ],
    };

    const mock = createCustomizableMock({ topologyPayload: skipAndCrossTopology });
    vi.stubGlobal('fetch', mock.fetchImpl);

    window.history.replaceState(null, '', '/traces?mode=topology');
    render(<App />);

    const svg = await screen.findByTestId('service-topology-svg');

    // Edge pills include p99 alongside p95 when provided by backend
    expect(within(svg).getByText(/500c · p95 35ms · p99 78ms/i)).toBeInTheDocument();

    const nodeBoxes = Array.from(svg.querySelectorAll<SVGGElement>('.sbx-topo-node')).map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const x = Number(m?.[1] ?? 0);
      const y = Number(m?.[2] ?? 0);
      return { id: el.getAttribute('data-testid'), x, y, right: x + 220, bottom: y + 88 };
    });

    const pillBoxes = Array.from(svg.querySelectorAll<SVGGElement>('.sbx-topo-edge-pill')).map((el) => {
      const m = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '');
      const cx = Number(m?.[1] ?? 0);
      const cy = Number(m?.[2] ?? 0);
      const rectEl = el.querySelector('rect');
      const w = Number(rectEl?.getAttribute('width') ?? 120);
      const h = Number(rectEl?.getAttribute('height') ?? 22);
      return { left: cx - w / 2, right: cx + w / 2, top: cy - h / 2, bottom: cy + h / 2 };
    });

    // 1. Zero pill-to-node collisions (including skip-layer api-gateway -> postgres-primary!)
    for (const p of pillBoxes) {
      for (const n of nodeBoxes) {
        const overlapsNode =
          p.right > n.x && p.left < n.right && p.bottom > n.y && p.top < n.bottom;
        expect(overlapsNode).toBe(false);
      }
    }

    // 2. Zero pill-to-pill collisions on 2x2 crossing edges
    for (let i = 0; i < pillBoxes.length; i++) {
      for (let j = i + 1; j < pillBoxes.length; j++) {
        const a = pillBoxes[i];
        const b = pillBoxes[j];
        const overlapsPill =
          a.right > b.left && a.left < b.right && a.bottom > b.top && a.top < b.bottom;
        expect(overlapsPill).toBe(false);
      }
    }

    // 3. Exact 1:1 drag on rightmost node without shifting undragged nodes
    const svgW = Number(svg.getAttribute('width'));
    const svgH = Number(svg.getAttribute('height'));
    vi.spyOn(svg, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      right: svgW,
      bottom: svgH,
      width: svgW,
      height: svgH,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    const gwNode = screen.getByTestId('topo-node-api-gateway');
    const dbNode = screen.getByTestId('topo-node-postgres-primary');
    const gwBefore = gwNode.getAttribute('transform');
    const dbStartMatch = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(
      dbNode.getAttribute('transform') ?? ''
    );
    const dbOrigX = Number(dbStartMatch?.[1] ?? 0);

    fireEvent.pointerDown(dbNode, { pointerId: 4, button: 0, clientX: 500, clientY: 150 });
    fireEvent.pointerMove(dbNode, { pointerId: 4, clientX: 720, clientY: 150 });
    fireEvent.pointerUp(dbNode, { pointerId: 4, clientX: 720, clientY: 150 });

    const dbAfterMatch = /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(
      dbNode.getAttribute('transform') ?? ''
    );
    expect(Number(dbAfterMatch?.[1] ?? 0)).toBe(dbOrigX + 220);
    expect(gwNode.getAttribute('transform')).toBe(gwBefore);
  });

  it('auto-scrolls off-screen deep-linked MITRE techniques into view and clears inspector on Browser Back', async () => {
    const mock = createCustomizableMock();
    const baseFetch = mock.fetchImpl;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const u = String(input);
        if (u.includes('/api/v1/siem/mitre')) {
          return new Response(
            JSON.stringify({
              tactics: [
                {
                  id: 'TA0001',
                  name: 'Initial Access',
                  techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application', rule_count: 2, active_signals: 5 }],
                },
                {
                  id: 'TA0010',
                  name: 'Exfiltration',
                  techniques: [{ id: 'T1048', name: 'Exfiltration Over Alternative Protocol', rule_count: 1, active_signals: 2 }],
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return baseFetch(input, init);
      })
    );

    const origRaf = window.requestAnimationFrame;
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      cb(16);
      return 1;
    });

    window.history.replaceState(null, '', '/siem/mitre');
    window.history.pushState(null, '', '/siem/mitre?technique=T1048');
    render(<App />);

    const vp = await screen.findByTestId('mitre-matrix-scroll');
    const cell = await screen.findByTestId('mitre-cell-T1048');
    expect(vp).toHaveAttribute('data-has-inspector', 'true');

    // Simulate off-screen horizontal position before scroll adjustment and re-trigger technique sync
    vi.spyOn(vp, 'getBoundingClientRect').mockReturnValue({
      left: 200,
      top: 120,
      right: 1200,
      bottom: 620,
      width: 1000,
      height: 500,
      x: 200,
      y: 120,
      toJSON: () => ({}),
    });
    vi.spyOn(cell, 'getBoundingClientRect').mockReturnValue({
      left: 2400,
      top: 180,
      right: 2600,
      bottom: 260,
      width: 200,
      height: 80,
      x: 2400,
      y: 180,
      toJSON: () => ({}),
    });

    // Browser Back to /siem/mitre clears selectedMitreCell & data-has-inspector
    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    await waitFor(() => {
      expect(vp).toHaveAttribute('data-has-inspector', 'false');
    });

    // Browser Forward back to ?technique=T1048 scrolls viewport horizontally toward off-screen T1048
    window.history.forward();
    fireEvent(window, new PopStateEvent('popstate'));
    await waitFor(() => {
      expect(vp).toHaveAttribute('data-has-inspector', 'true');
      expect(vp.scrollLeft).toBeGreaterThan(1000);
    });

    window.requestAnimationFrame = origRaf;
  });

  it('prevents stale slow Metric series responses from overwriting newer selections and avoids duplicate span scans on Traces waterfall', async () => {
    const slowMetricGate = createDelayedResolver<void>();
    const traceListGate = createDelayedResolver<void>();
    const mock = createCustomizableMock();
    const baseFetch = mock.fetchImpl;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(rawUrl, 'http://localhost');
        mock.calls.push(`${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}${url.search}`);

        if (url.pathname === '/api/v1/metrics/names') {
          return new Response(
            JSON.stringify({ names: ['http.server.duration_ms', 'system.cpu.utilization'] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.pathname === '/api/v1/metrics/series') {
          const metric = url.searchParams.get('name');
          if (metric === 'http.server.duration_ms') {
            await slowMetricGate.promise;
            return new Response(
              JSON.stringify({
                name: 'http.server.duration_ms',
                series: [{ service: 'stale-gateway', points: [{ timestamp: 1764350000000000000, value: 999 }] }],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }
          return new Response(
            JSON.stringify({
              name: 'system.cpu.utilization',
              series: [{ service: 'fresh-cpu-node', points: [{ timestamp: 1764350000000000000, value: 42 }] }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.pathname === '/api/v1/traces') {
          await traceListGate.promise;
        }
        return baseFetch(input, init);
      })
    );

    window.history.replaceState(null, '', '/metrics');
    render(<App />);

    const metricCombo = await screen.findByRole('combobox', { name: /Metric Name/i });
    await waitFor(() => {
      fireEvent.click(metricCombo);
      expect(screen.getByRole('option', { name: 'system.cpu.utilization' })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('option', { name: 'system.cpu.utilization' }));

    // Fresh metric renders immediately via direct end-of-line SVG label (U16)
    expect(await screen.findByText(/fresh-cpu-node 42\.0/)).toBeInTheDocument();

    // Now resolve the earlier slow request — it MUST be ignored!
    slowMetricGate.resolve();
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByText(/stale-gateway/i)).not.toBeInTheDocument();
    expect(screen.getByText(/fresh-cpu-node 42\.0/)).toBeInTheDocument();

    // Switch to Traces (waterfall mode): shows waterfall skeleton immediately without empty-state flash, and skips /topology scan
    const topoCallsBefore = mock.calls.filter((c) => c.includes('/api/v1/topology')).length;
    fireEvent.keyDown(window, { key: '4' });
    expect(await screen.findByLabelText('Loading trace waterfall')).toBeInTheDocument();
    expect(
      screen.queryByText(/Select a trace to inspect its span waterfall/i)
    ).not.toBeInTheDocument();
    expect(mock.calls.filter((c) => c.includes('/api/v1/topology')).length).toBe(topoCallsBefore);

    traceListGate.resolve();
    expect(await screen.findByText('POST /checkout')).toBeInTheDocument();
  });

  it('re-runs Explorer query immediately when Time Range or Row Limit changes and resets Waterfall span on Browser Back', async () => {
    const mock = createCustomizableMock();
    const queryBodies: Array<Record<string, unknown>> = [];
    const baseFetch = mock.fetchImpl;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(rawUrl, 'http://localhost');
        if (url.pathname === '/api/v1/query' && init?.body) {
          queryBodies.push(JSON.parse(String(init.body)));
          return new Response(
            JSON.stringify({
              signal: 'logs',
              columns: ['timestamp', 'severity', 'service', 'body'],
              rows: [{ timestamp: 1764350000000000000, severity: 'ERROR', service: 'api', body: 'boom' }],
              stats: { segments_evaluated: 1, segments_pruned: 0, rows_scanned: 1, hot_rows_scanned: 1, duration_ms: 1.1 },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return baseFetch(input, init);
      })
    );

    window.history.replaceState(null, '', '/explorer');
    render(<App />);

    const rangeCombo = await screen.findByRole('combobox', { name: /Time Range/i });
    await waitFor(() => expect(queryBodies.length).toBe(1));
    expect(queryBodies[0].start_ns).toBe(0);

    // Selecting "Last 15m" immediately fires a new query with non-zero start_ns
    fireEvent.click(rangeCombo);
    fireEvent.click(screen.getByRole('option', { name: 'Last 15m' }));
    await waitFor(() => expect(queryBodies.length).toBe(2));
    expect(Number(queryBodies[1].start_ns)).toBeGreaterThan(0);
    expect(window.location.search).toContain('range=15m');

    // Navigate to Traces, click child span-db-003, then Browser Back resets active span to span-root-001
    fireEvent.keyDown(window, { key: '4' });
    const childRow = await screen.findByTestId('waterfall-span-span-db-003');
    fireEvent.click(childRow);
    expect(await screen.findByTestId('active-span-inspector')).toHaveTextContent('(span-db-003)');
    expect(window.location.search).toContain('span=span-db-003');

    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    await waitFor(() => {
      expect(screen.getByTestId('active-span-inspector')).toHaveTextContent('(span-root-001)');
    });
  });

  it('formats thousand and million counts into compact signifiers without rounding across tier boundaries', () => {
    expect(formatCompactCount(0)).toBe('0');
    expect(formatCompactCount(999)).toBe('999');
    expect(formatCompactCount(1_000)).toBe('1k');
    expect(formatCompactCount(1_449)).toBe('1.4k');
    expect(formatCompactCount(9_999)).toBe('9.9k');
    expect(formatCompactCount(99_999)).toBe('99.9k');
    expect(formatCompactCount(100_000)).toBe('100k');
    expect(formatCompactCount(999_999)).toBe('999k');
    expect(formatCompactCount(1_000_000)).toBe('1m');
    expect(formatCompactCount(1_200_000)).toBe('1.2m');
    expect(formatCompactCount(1_298_570)).toBe('1.29m');
    expect(formatCompactCount(12_985_700)).toBe('12.9m');
    expect(formatCompactCount(100_000_000)).toBe('100m');
    expect(formatCompactCount(2_450_000_000)).toBe('2.45b');
  });

  it('renders compact MITRE tactic and matrix pills (1.4k / 1.29m) with exact hover titles', async () => {
    const baseFetch = createCustomizableMock().fetchImpl;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(rawUrl, 'http://localhost');
        if (url.pathname === '/api/v1/siem/mitre' || (url.pathname === '/api/v1/overview' && url.searchParams.get('section') === 'mitre')) {
          const tactics = [
            {
              id: 'TA0001',
              name: 'Initial Access',
              techniques: [
                { id: 'T1190', name: 'Exploit Public-Facing Application', rule_count: 13, active_signals: 1449 },
              ],
            },
            {
              id: 'TA0002',
              name: 'Execution',
              techniques: [
                { id: 'T1059', name: 'Command and Scripting Interpreter', rule_count: 1, active_signals: 1298570 },
              ],
            },
          ];
          const body = url.pathname === '/api/v1/siem/mitre' ? { tactics } : { mitre_tactics: tactics };
          return new Response(JSON.stringify(body), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return baseFetch(input, init);
      })
    );

    window.history.replaceState(null, '', '/');
    render(<App />);

    const initialCard = await screen.findByTestId('overview-tactic-TA0001');
    const execCard = await screen.findByTestId('overview-tactic-TA0002');
    expect(within(initialCard).getByText('1.4k active')).toBeInTheDocument();
    expect(initialCard).toHaveAttribute('aria-label', expect.stringContaining('1,449 active signals'));
    expect(within(initialCard).getByText('13 rules')).toBeInTheDocument();
    expect(within(execCard).getByText('1.29m active')).toBeInTheDocument();
    expect(execCard).toHaveAttribute('aria-label', expect.stringContaining('1,298,570 active signals'));
    expect(within(execCard).getByText('1 rule')).toBeInTheDocument();

    // HoverCard detail popup exposes exact count on hover
    fireEvent.pointerEnter(initialCard, { pointerType: 'mouse' });
    expect(await screen.findByText('1,449', {}, { timeout: 2000 })).toBeInTheDocument();
    fireEvent.pointerLeave(initialCard, { pointerType: 'mouse' });

    fireEvent.pointerEnter(execCard, { pointerType: 'mouse' });
    expect(await screen.findByText('1,298,570', {}, { timeout: 2000 })).toBeInTheDocument();
    fireEvent.pointerLeave(execCard, { pointerType: 'mouse' });

    fireEvent.click(initialCard);
    const matrixCell = await screen.findByTestId('mitre-cell-T1190');
    expect(within(matrixCell).getByText('1.4k sig')).toBeInTheDocument();
    fireEvent.pointerEnter(matrixCell, { pointerType: 'mouse' });
    expect(await screen.findByText('1,449 active signals', {}, { timeout: 2000 })).toBeInTheDocument();
  });

  it('computes compression ratios and relative ages across zero, L0 header, and 99.9%+ edge cases', () => {
    expect(formatCompressionRatio(0, 0)).toBeNull();
    expect(formatCompressionRatio(1024, 0)).toBeNull();
    expect(formatCompressionRatio(0, 1024)).toBeNull();
    expect(formatCompressionRatio(NaN, 1024)).toBeNull();

    // Tiny 1-row L0 segment whose Parquet + Bloom header exceeds raw bytes: never report negative % saved
    const l0Tiny = formatCompressionRatio(350, 2400);
    expect(l0Tiny).toEqual({
      ratioText: '0.1x',
      savedPctText: null,
      savedBytes: 0,
      isCompressing: false,
    });

    // Near-1:1 ratio that rounds to "1.0x" must NOT render as emerald isCompressing, and <0.5% saved reports "<1% saved"
    const nearOne = formatCompressionRatio(8769, 8571);
    expect(nearOne).toEqual({
      ratioText: '1.0x',
      savedPctText: '2% saved',
      savedBytes: 198,
      isCompressing: false,
    });
    const tinySaved = formatCompressionRatio(10_000, 9_999);
    expect(tinySaved?.savedPctText).toBe('<1% saved');
    expect(tinySaved?.isCompressing).toBe(false);

    // Compact rule label strips redundant siembox-builtin- prefix while preserving custom titles/IDs
    expect(formatCompactRuleLabel('siembox-builtin-007-http500-sqli-shell')).toBe(
      '007-http500-sqli-shell'
    );
    expect(formatCompactRuleLabel('rule-sqli-shell')).toBe('rule-sqli-shell');

    // Realistic Zstd Parquet compression (64 MiB raw -> 8.4 MiB stored)
    const normal = formatCompressionRatio(67_108_864, 8_808_038);
    expect(normal?.isCompressing).toBe(true);
    expect(normal?.ratioText).toBe('7.6x');
    expect(normal?.savedPctText).toBe('87% saved');

    // Extreme 99.97% compression clamps at 99.9% saved rather than falsely claiming 100% when stored > 0
    const extreme = formatCompressionRatio(10_000_000, 3_000);
    expect(extreme?.isCompressing).toBe(true);
    expect(extreme?.savedPctText).toBe('99.9% saved');

    // Relative age formatting including future clock skew clamp
    const nowMs = 1_764_350_000_000;
    expect(formatRelativeAge(0, nowMs)).toBe('—');
    expect(formatRelativeAge((nowMs + 5_000) * 1_000_000, nowMs)).toBe('just now');
    expect(formatRelativeAge((nowMs - 42_000) * 1_000_000, nowMs)).toBe('42s ago');
    expect(formatRelativeAge((nowMs - 15 * 60_000) * 1_000_000, nowMs)).toBe('15m ago');
    expect(formatRelativeAge((nowMs - 6 * 3_600_000) * 1_000_000, nowMs)).toBe('6h ago');
    expect(formatRelativeAge((nowMs - 4 * 86_400_000) * 1_000_000, nowMs)).toBe('4d ago');
  });

  it('renders Storage compression, Telemetry streams, CI scan posture, Service p50/p95/p99, and pivots cleanly across views', async () => {
    const baseFetch = createCustomizableMock().fetchImpl;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const rawUrl =
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(rawUrl, 'http://localhost');

        if (url.pathname === '/api/v1/overview') {
          const sec = url.searchParams.get('section');
          if (sec === 'posture') {
            return new Response(
              JSON.stringify({
                tenant_id: 'demo',
                ingest_eps: 980.4,
                ingest_bytes_per_sec: 409600,
                ingest_logs_eps: 710.2,
                ingest_spans_eps: 220.1,
                ingest_metrics_eps: 50.1,
                storage_bytes: 8_824_010,
                storage_raw_bytes: 67_318_784,
                storage_saved_bytes: 58_494_774,
                compression_ratio: 7.629,
                compression_pct: 86.89,
                quota_bytes: 10_737_418_240,
                hot_ring_bytes: 5_583_112,
                hot_ring_cap_bytes: 67_108_864,
                hot_events: 14_200,
                live_subscribers: 2,
                wal_bytes: 1_048_576,
                l0_buffered_rows: 430,
                l0_buffered_bytes: 184_320,
                segment_count: 950,
                l0_segments: 17,
                l1_segments: 933,
                cold_rows: 130_500,
                signals_by_severity: { critical: 4, high: 2, medium: 1, low: 0 },
                signals_by_status: { open: 5, triaging: 2, escalated: 1, benign: 9 },
                enabled_rules: 40,
                total_rules: 40,
                correlation_keys: 18,
                tracked_entities: 9,
                open_cases: 3,
                cases_by_status: { open: 1, investigating: 2, resolved: 6, false_positive: 0 },
                active_services: 6,
                active_hosts: 8,
                metric_series: 24,
                metric_names: 5,
                retention_logs_days: 30,
                retention_metrics_days: 90,
                streams: [
                  {
                    signal: 'logs',
                    total_rows: 89_600,
                    cold_rows: 89_304,
                    l0_rows: 296,
                    hot_rows: 9_400,
                    raw_bytes: 38_400_000,
                    storage_bytes: 3_898_249,
                    saved_bytes: 34_501_751,
                    compression_ratio: 9.85,
                    compression_pct: 89.8,
                    segment_count: 317,
                    l0_segments: 6,
                    l1_segments: 311,
                    retention_days: 30,
                  },
                  {
                    signal: 'spans',
                    total_rows: 30_018,
                    cold_rows: 29_910,
                    l0_rows: 108,
                    hot_rows: 3_600,
                    raw_bytes: 25_600_000,
                    storage_bytes: 3_241_347,
                    saved_bytes: 22_358_653,
                    compression_ratio: 7.9,
                    compression_pct: 87.3,
                    segment_count: 317,
                    l0_segments: 6,
                    l1_segments: 311,
                    retention_days: 30,
                  },
                  {
                    signal: 'metrics',
                    total_rows: 11_312,
                    cold_rows: 11_286,
                    l0_rows: 26,
                    hot_rows: 1_200,
                    raw_bytes: 3_318_784,
                    storage_bytes: 1_684_414,
                    saved_bytes: 1_634_370,
                    compression_ratio: 1.97,
                    compression_pct: 49.2,
                    segment_count: 316,
                    l0_segments: 5,
                    l1_segments: 311,
                    retention_days: 90,
                  },
                ],
                top_entities: [],
                services: [],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }

          if (sec === 'services') {
            return new Response(
              JSON.stringify({
                tenant_id: 'demo',
                service_edges: 3,
                services: [
                  {
                    service: 'api-gateway',
                    requests: 1_450,
                    errors: 12,
                    error_rate: 0.0082,
                    p50_ms: 11.4,
                    p95_ms: 48.2,
                    p99_ms: 142.6,
                  },
                ],
              }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }
        }

        if (url.pathname === '/api/v1/scans/summary') {
          return new Response(
            JSON.stringify({
              tenant_id: 'demo',
              open_findings: 6,
              critical_open: 3,
              high_open: 2,
              medium_open: 1,
              low_open: 0,
              secrets_open: 1,
              fixable_open: 4,
              resolved_total: 2,
              repos_monitored: 1,
              runtime_exposed_count: 2,
              by_scanner: { trivy: 3, semgrep: 2, gitleaks: 1 },
              by_category: { sca: 2, sast: 2, iac: 1, secret: 1 },
              recent_runs: [
                {
                  id: 'run-trivy-1',
                  tenant_id: 'demo',
                  timestamp: 1764350040000000000,
                  scanner: 'trivy',
                  format: 'trivy',
                  repo: 'acme/commerce-mono',
                  branch: 'main',
                  commit_sha: '7f31a92c4019',
                  total_findings: 3,
                  new_findings: 2,
                  resolved_findings: 1,
                  critical_count: 1,
                  high_count: 2,
                  medium_count: 0,
                  low_count: 0,
                  secret_count: 0,
                  gate_failed: true,
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.pathname === '/api/v1/siem/signals') {
          return new Response(
            JSON.stringify({
              signals: [
                {
                  id: 'sig-match',
                  tenant_id: 'demo',
                  timestamp: 1764350000000000000,
                  rule_id: 'rule-sqli-shell',
                  rule_title: 'Matched Attacker Entity Signal',
                  severity: 'critical',
                  dedup_key: 'ip:198.51.100.88',
                  status: 'open',
                  entity_type: 'ip',
                  entity_id: '198.51.100.88',
                  summary: 'SQLi shell egress from 198.51.100.88',
                },
                {
                  id: 'sig-other',
                  tenant_id: 'demo',
                  timestamp: 1764350000000000000,
                  rule_id: 'rule-other',
                  rule_title: 'Unrelated Entity Signal',
                  severity: 'low',
                  dedup_key: 'ip:203.0.113.9',
                  status: 'open',
                  entity_type: 'ip',
                  entity_id: '203.0.113.9',
                  summary: 'Unrelated host activity',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.pathname === '/api/v1/scans/findings') {
          return new Response(JSON.stringify({ findings: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        return baseFetch(input, init);
      })
    );

    window.history.replaceState(null, '', '/');
    render(<App />);

    // 1. Storage compression row shows Raw volume + Zstd compression ratio & % saved
    const compRow = await screen.findByTestId('overview-storage-compression');
    expect(compRow).toHaveTextContent('Raw 64.2 MB');
    expect(compRow).toHaveTextContent('7.6x (87% saved)');

    // 2. Enriched posture details (rules link, corr keys, WAL/L0, live tail, L1 segments, cases status)
    expect(screen.getByRole('button', { name: '40 rules' })).toBeInTheDocument();
    expect(screen.getByText('18 corr keys')).toBeInTheDocument();
    expect(screen.getByText('2 tail')).toBeInTheDocument();
    expect(screen.getByText('Buffer 1.0 MB')).toBeInTheDocument();
    expect(screen.getByText('Pending 430 rows')).toBeInTheDocument();
    expect(screen.getByText(/950 segments \(933 compacted\)/i)).toBeInTheDocument();
    expect(screen.getByText('1 open, 2 active')).toBeInTheDocument();

    // 3. Telemetry streams table renders per-signal live EPS, compression & pivots to Metrics
    const streamsPanel = screen.getByTestId('overview-streams-panel');
    expect(within(streamsPanel).getByText('710.2')).toBeInTheDocument();
    expect(within(streamsPanel).getByText('220.1')).toBeInTheDocument();
    expect(within(streamsPanel).getByText('50.1')).toBeInTheDocument();
    expect(within(streamsPanel).getByText('9.9x')).toBeInTheDocument();
    expect(within(streamsPanel).getByText('7.9x')).toBeInTheDocument();
    expect(within(streamsPanel).getByText('2.0x')).toBeInTheDocument();

    fireEvent.click(within(streamsPanel).getByRole('button', { name: 'Metrics' }));
    expect(window.location.pathname).toBe('/metrics');
    await screen.findByTestId('view-stage-metrics');

    // Return to Overview
    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    await screen.findByTestId('view-stage-overview');

    // 4. Services table renders p50, p95, and p99 latencies
    expect(await screen.findByText('11.4 ms')).toBeInTheDocument();
    expect(screen.getByText('48.2 ms')).toBeInTheDocument();
    expect(screen.getByText('142.6 ms')).toBeInTheDocument();

    // 5. CI scan posture panel renders scanner pills ALONGSIDE recent scan runs (not hidden behind else-if), runtime badge, and pivots
    const scansPanel = await screen.findByTestId('overview-scans-panel');
    const scannerPills = within(scansPanel).getByTestId('overview-scanner-pills');
    expect(within(scannerPills).getByRole('button', { name: 'trivy 3' })).toBeInTheDocument();
    expect(within(scannerPills).getByRole('button', { name: 'semgrep 2' })).toBeInTheDocument();
    expect(within(scannerPills).getByRole('button', { name: 'gitleaks 1' })).toBeInTheDocument();
    expect(within(scansPanel).getByRole('button', { name: /^FAILED/i })).toBeInTheDocument();
    fireEvent.click(within(scansPanel).getByRole('button', { name: '2 runtime' }));
    expect(window.location.pathname).toBe('/scans');
    expect(window.location.search).toContain('runtime=1');
    await screen.findByTestId('view-stage-scans');

    // Return to Overview, test Risky Entity rule deep-link (/siem/rules?rule=...) and "Signals" SiQL pivot
    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    await screen.findByTestId('view-stage-overview');
    await screen.findByText('198.51.100.88');
    fireEvent.click(await screen.findByRole('button', { name: /^rule-sqli-shell/i }));
    expect(window.location.pathname).toBe('/siem/rules');
    expect(window.location.search).toContain('rule=rule-sqli-shell');
    await screen.findByTestId('view-stage-siem');

    window.history.back();
    fireEvent(window, new PopStateEvent('popstate'));
    await screen.findByTestId('view-stage-overview');
    await screen.findByText('198.51.100.88');
    fireEvent.click(screen.getByRole('button', { name: /^Signals/i }));

    expect(window.location.pathname).toBe('/siem');
    expect(await screen.findByText('Matched Attacker Entity Signal')).toBeInTheDocument();
    expect(screen.queryByText('Unrelated Entity Signal')).not.toBeInTheDocument();
  });

  it('renders clean empty states in TracesView when topology.nodes or traceDetail.spans are null', async () => {
    const nullMock = vi.fn(async (input: RequestInfo | URL) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/topology') {
        return json({ nodes: null, edges: null });
      }
      if (url.pathname === '/api/v1/traces') {
        return json({
          traces: [
            {
              trace_id: 't1',
              root_service: 'api',
              root_operation: 'GET /',
              start_ts: 1,
              duration_ns: 1,
              span_count: 0,
              error_count: 0,
              services: ['api'],
            },
          ],
        });
      }
      if (url.pathname === '/api/v1/traces/t1') {
        return json({
          trace_id: 't1',
          root_service: 'api',
          root_operation: 'GET /',
          start_ts: 1,
          duration_ns: 1,
          spans: null,
          critical_path_span_ids: null,
        });
      }
      return json({});
    });
    vi.stubGlobal('fetch', nullMock);

    const api = new SiemboxApiClient();
    const { unmount } = render(
      <TracesView api={api} initialMode="waterfall" onPivotExplorer={vi.fn()} />,
    );
    expect(await screen.findByText('Trace t1')).toBeInTheDocument();
    expect(screen.getAllByText('0 spans').length).toBeGreaterThan(0);
    expect(screen.getByRole('tab', { name: /Span Waterfall \(0\)/i })).toBeInTheDocument();
    unmount();

    render(<TracesView api={api} initialMode="topology" onPivotExplorer={vi.fn()} />);
    expect(await screen.findByText('No traces ingested yet')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Configure OTLP' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Service Map (0)' })).toBeInTheDocument();
  });
});
