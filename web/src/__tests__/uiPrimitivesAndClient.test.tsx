import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import {
  Drawer,
  ExpandableSegment,
  SiqlEditor,
  TacticalGraph,
  ToastHost,
  evalCubicAt,
  toast,
} from '@siembox/ui/react';
import { App } from '../App';
import { ApiError, SiemboxApiClient } from '../api/client';
import { ScansView } from '../views/ScansView';
import {
  ApiKeysManager,
  CiSnippets,
  EmptyState,
  ErrorBoundary,
  FilterBar,
  FocalStrip,
  InspectorPanel,
  PromoteCaseModal,
  TimeRangePicker,
  TimeRangeProvider,
  ViewHeader,
  resolveTimeRange,
  useCopyFeedback,
  useTimeRange,
} from '../components/shared';
import { formatPlatformShortcut, pluralize } from '../utils/format';

function createClipboardMock(succeeds = true) {
  const writeText = succeeds
    ? vi.fn().mockResolvedValue(undefined)
    : vi.fn().mockRejectedValue(new Error('Clipboard blocked'));
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText },
  });
  return writeText;
}

describe('Wave 1 Shared UI Primitives, Formatters, and API Client Hardening', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    toast.dismiss();
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('format.ts helpers: formatPlatformShortcut and pluralize handle Mac/non-Mac and irregular plurals', () => {
    expect(formatPlatformShortcut('Ctrl+K', true)).toBe('⌘K');
    expect(formatPlatformShortcut('Ctrl+,', true)).toBe('⌘,');
    expect(formatPlatformShortcut('Mod+Enter', true)).toBe('⌘Enter');
    expect(formatPlatformShortcut('Ctrl+Shift+P', true)).toBe('⌘⇧P');
    expect(formatPlatformShortcut('Ctrl+K', false)).toBe('Ctrl+K');
    expect(formatPlatformShortcut('Ctrl+,', false)).toBe('Ctrl+,');
    expect(formatPlatformShortcut('Mod+Enter', false)).toBe('Ctrl+Enter');

    expect(pluralize(0, 'finding')).toBe('findings');
    expect(pluralize(1, 'finding')).toBe('finding');
    expect(pluralize(2, 'finding')).toBe('findings');
    expect(pluralize(1, 'story', 'stories')).toBe('story');
    expect(pluralize(3, 'story', 'stories')).toBe('stories');
  });

  it('ErrorBoundary catches render errors, supports Retry recovery and Copy error', async () => {
    const writeText = createClipboardMock(true);
    let shouldThrow = true;

    function Bomb() {
      if (shouldThrow) {
        throw new Error('Synthetic render explosion');
      }
      return <div>Recovered view content</div>;
    }

    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { container } = render(
      <>
        <ToastHost />
        <ErrorBoundary fallbackTitle="View crashed">
          <Bomb />
        </ErrorBoundary>
      </>,
    );

    const alert = within(container).getByRole('alert');
    expect(within(alert).getByText('View crashed')).toBeInTheDocument();
    expect(within(alert).getByText('Synthetic render explosion')).toBeInTheDocument();

    fireEvent.click(within(alert).getByRole('button', { name: /Copy error/i }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
    expect(writeText.mock.calls[0][0]).toContain('Synthetic render explosion');

    shouldThrow = false;
    fireEvent.click(within(alert).getByRole('button', { name: /Retry/i }));
    expect(screen.getByText('Recovered view content')).toBeInTheDocument();

    consoleErrorSpy.mockRestore();
  });

  it('TimeRangeContext & TimeRangePicker resolve presets to nanosecond bounds and CommandRange', () => {
    const nowMs = 1_700_000_000_000;
    const r15m = resolveTimeRange('15m', nowMs);
    expect(r15m.end_ns - r15m.start_ns).toBe(15 * 60 * 1_000_000_000);
    expect(r15m.commandRange).toBe('1h');

    const r6h = resolveTimeRange('6h', nowMs);
    expect(r6h.end_ns - r6h.start_ns).toBe(6 * 60 * 60 * 1_000_000_000);
    expect(r6h.commandRange).toBe('24h');

    const r7d = resolveTimeRange('7d', nowMs);
    expect(r7d.end_ns - r7d.start_ns).toBe(7 * 24 * 60 * 60 * 1_000_000_000);
    expect(r7d.commandRange).toBe('7d');

    const rAll = resolveTimeRange('all', nowMs);
    expect(rAll).toEqual({ start_ns: 0, end_ns: 0, commandRange: '7d' });

    function Probe() {
      const { range, getResolved } = useTimeRange();
      const resolved = getResolved(nowMs);
      return (
        <div>
          <TimeRangePicker />
          <span data-testid="active-range">{`${range}:${resolved.commandRange}`}</span>
        </div>
      );
    }

    render(
      <TimeRangeProvider initialRange="1h">
        <Probe />
      </TimeRangeProvider>,
    );

    expect(screen.getByTestId('active-range')).toHaveTextContent('1h:1h');
    fireEvent.click(screen.getByRole('combobox', { name: /Time range/i }));
    fireEvent.click(screen.getByRole('option', { name: 'Last 7d' }));
    expect(screen.getByTestId('active-range')).toHaveTextContent('7d:7d');
  });

  it('InspectorPanel auto-formats nanosecond timestamps in <dl>, toggles Raw JSON, and copies JSON', async () => {
    const writeText = createClipboardMock(true);
    const onClose = vi.fn();
    const ns = 1764350000000000000;

    const record = {
      id: 'sig-99',
      timestamp: ns,
      first_seen_ts: ns,
      created_at: ns,
      updated_at: ns,
      service: 'checkout-api',
      count: 42,
    };

    render(
      <InspectorPanel
        title="Signal sig-99"
        subtitle="checkout-api"
        data={record}
        onClose={onClose}
        testId="shared-inspector"
      />,
    );

    const panel = screen.getByTestId('shared-inspector');
    const dl = panel.querySelector('dl');
    expect(dl).not.toBeNull();

    // All nanosecond timestamp keys format into UTC strings
    const utcStrings = within(panel).getAllByText('2025-11-28 17:13:20.000 UTC');
    expect(utcStrings).toHaveLength(4);

    // Toggle Raw JSON
    const rawBtn = within(panel).getByRole('button', { name: /Raw JSON/i });
    expect(rawBtn).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(rawBtn);
    expect(rawBtn).toHaveAttribute('aria-pressed', 'true');
    expect(panel.querySelector('dl')).toBeNull();
    expect(panel.querySelector('pre')).toHaveTextContent('"id": "sig-99"');

    // Copy JSON
    fireEvent.click(within(panel).getByRole('button', { name: /Copy JSON/i }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(JSON.stringify(record, null, 2));
    });

    // Close button
    fireEvent.click(within(panel).getByRole('button', { name: 'Close inspector' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('useCopyFeedback awaits clipboard, surfaces error toast on failure, and cleans up timer on unmount', async () => {
    // 1. Success path + unmount cleanup
    vi.useFakeTimers();
    createClipboardMock(true);

    const { result, unmount } = renderHook(() => useCopyFeedback({ resetMs: 1500 }));
    let ok = false;
    await act(async () => {
      ok = await result.current.copy('hello-secret', 'key-1');
    });
    expect(ok).toBe(true);
    expect(result.current.isCopied('key-1')).toBe(true);

    const clearTimeoutSpy = vi.spyOn(window, 'clearTimeout');
    unmount();
    expect(clearTimeoutSpy).toHaveBeenCalled();

    // 2. Failure path shows error toast
    vi.useRealTimers();
    createClipboardMock(false);
    // Also ensure execCommand fallback returns false in jsdom
    document.execCommand = vi.fn(() => false);

    function Harness() {
      const { copy } = useCopyFeedback({ errorMessage: 'Clipboard copy denied' });
      return (
        <div>
          <ToastHost />
          <button type="button" onClick={() => void copy('secret')}>
            Copy Now
          </button>
        </div>
      );
    }

    render(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy Now' }));
    expect(await screen.findByText('Clipboard copy denied')).toBeInTheDocument();
  });

  it('ApiKeysManager handles list, mint, revoke, and demo read-only gating', async () => {
    const api = {
      listKeys: vi.fn().mockResolvedValue({
        keys: [
          {
            id: 'k-1',
            tenant_id: 'acme',
            name: 'ci-runner',
            prefix: 'sbx_ing_1111',
            scope: 'ingest',
            created_at: 1764350000000000000,
          },
        ],
      }),
      createKey: vi.fn().mockResolvedValue({
        plain_key: 'sbx_ing_secret_once_xyz',
        record: {
          id: 'k-2',
          tenant_id: 'acme',
          name: 'edge-collector',
          prefix: 'sbx_ing_2222',
          scope: 'ingest',
          created_at: 1764350000000000000,
        },
      }),
      revokeKey: vi.fn().mockResolvedValue({ ok: true }),
    } as unknown as SiemboxApiClient;

    const { unmount } = render(
      <>
        <ToastHost />
        <ApiKeysManager api={api} isDemo={false} />
      </>,
    );
    expect(await screen.findByText('ci-runner')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Key Name'), { target: { value: 'edge-collector' } });
    fireEvent.click(screen.getByRole('button', { name: /Generate Scoped API Key/i }));

    expect(await screen.findByText(/sbx_ing_secret_once_xyz/)).toBeInTheDocument();
    expect(screen.getByText('edge-collector')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Revoke API key ci-runner' }));
    const confirmBtn = await screen.findByRole('button', { name: 'Confirm Revoke' });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(api.revokeKey).toHaveBeenCalledWith('k-1');
    });
    await waitFor(() => {
      expect(screen.queryByText('ci-runner')).not.toBeInTheDocument();
    });
    unmount();

    // Demo mode disables minting & revoking
    render(
      <>
        <ToastHost />
        <ApiKeysManager api={api} isDemo={true} />
      </>,
    );
    expect(await screen.findByRole('button', { name: /Generate Scoped API Key/i })).toBeDisabled();
    expect(screen.getByLabelText('Key Name')).toBeDisabled();
  });

  it('CiSnippets derives ingest URL dynamically from window.location.origin and never hardcodes ingest.siembox.com', async () => {
    createClipboardMock(true);
    render(<CiSnippets serviceName="billing-api" />);

    const pre = document.querySelector('.sbx-pre') as HTMLElement;
    expect(pre.textContent).toContain(window.location.origin);
    expect(pre.textContent).toContain('billing-api');
    expect(pre.textContent).not.toContain('ingest.siembox.com');

    fireEvent.click(screen.getByRole('tab', { name: 'GitLab CI' }));
    await waitFor(() => {
      const activePre = document.querySelector('.sbx-pre:not([hidden])') ?? document.querySelector('[data-slot="tabs-panel"]:not([hidden]) .sbx-pre');
      expect(activePre?.textContent).toContain(window.location.origin);
      expect(activePre?.textContent).not.toContain('ingest.siembox.com');
    });
  });

  it('ViewHeader, FocalStrip, FilterBar, EmptyState, and PromoteCaseModal render canonical structures without .sbx-fade-in', () => {
    const onRefresh = vi.fn();
    const onPrimary = vi.fn();
    const onReset = vi.fn();
    const onPromote = vi.fn();

    const { container } = render(
      <div>
        <ViewHeader title="Scans" meta="24h window" onRefresh={onRefresh} />
        <FocalStrip
          testId="focal"
          primary={{ id: 'open', label: 'Open findings', value: '12', tone: 'critical', onClick: onPrimary }}
          cells={[
            { id: 'exposed', label: 'Runtime exposed', value: '3' },
            { id: 'repos', label: 'Repositories', value: '4' },
          ]}
        />
        <FilterBar
          searchValue="tls"
          onSearchChange={vi.fn()}
          hasActiveFilters={true}
          onReset={onReset}
        />
        <EmptyState title="No findings match." detail="Adjust filters to broaden scope." />
        <PromoteCaseModal
          open={true}
          onClose={vi.fn()}
          ariaLabel="Promote Test Case"
          heading="Promote to case"
          initialTitle="Critical TLS issue"
          initialDescription="Details"
          onSubmit={onPromote}
        />
      </div>,
    );

    expect(container.querySelector('.sbx-fade-in')).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Refresh/i }));
    expect(onRefresh).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: '12' }));
    expect(onPrimary).toHaveBeenCalledTimes(1);

    const searchInput = screen.getByRole('searchbox');
    expect(searchInput).toHaveAttribute('data-view-search', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(onReset).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Create case' }));
    expect(onPromote).toHaveBeenCalledWith({
      title: 'Critical TLS issue',
      assignee: 'soc@siembox.com',
      description: 'Details',
    });
  });

  it('client.ts forwards AbortSignal, triggers 30s timeout, invokes setOnUnauthorized on 401, and reconnects tail WS with bounded backoff', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }
      return new Response(JSON.stringify({ entities: [], rules: [], cases: [], keys: [], case: {}, comments: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    const client = new SiemboxApiClient();
    const ac = new AbortController();

    await client.listEntities(25, { signal: ac.signal });
    await client.listRules({ signal: ac.signal });
    await client.listCases({ signal: ac.signal });
    await client.getCase('case-1', { signal: ac.signal });
    await client.listKeys({ signal: ac.signal });

    expect(fetchMock).toHaveBeenCalledTimes(5);
    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.signal).toBeInstanceOf(AbortSignal);
    }

    // 401 triggers setOnUnauthorized callback
    const onUnauthorized = vi.fn();
    client.setOnUnauthorized(onUnauthorized);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 })),
    );
    await expect(client.listKeys()).rejects.toThrow(ApiError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    // 30_000ms default timeout aborts stalled request
    vi.useFakeTimers();
    let capturedSignal: AbortSignal | null | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            capturedSignal = init?.signal;
            init?.signal?.addEventListener('abort', () => {
              reject(init.signal?.reason ?? new DOMException('Aborted', 'AbortError'));
            });
          }),
      ),
    );
    const pending = client.listRules();
    const assertion = expect(pending).rejects.toThrow();
    await vi.advanceTimersByTimeAsync(30_000);
    await assertion;
    expect(capturedSignal?.aborted).toBe(true);

    // openTailSocket bounded reconnect (1s -> 15s, max 5 attempts)
    const sockets: Array<{
      onopen: (() => void) | null;
      onclose: (() => void) | null;
      onerror: (() => void) | null;
      onmessage: ((ev: MessageEvent) => void) | null;
      close: ReturnType<typeof vi.fn>;
    }> = [];
    class FakeWebSocket {
      onopen: (() => void) | null = null;
      onclose: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onmessage: ((ev: MessageEvent) => void) | null = null;
      close = vi.fn();
      constructor() {
        sockets.push(this);
      }
    }
    vi.stubGlobal('WebSocket', FakeWebSocket as unknown as typeof WebSocket);

    const onError = vi.fn();
    const dispose = client.openTailSocket({
      signal: 'logs',
      onFrame: vi.fn(),
      onError,
    });
    expect(sockets).toHaveLength(1);

    // Simulate 5 consecutive drops with exponential backoff (1s, 2s, 4s, 8s, 15s)
    const delays = [1000, 2000, 4000, 8000, 15000];
    for (let i = 0; i < delays.length; i++) {
      sockets[i].onclose?.();
      await vi.advanceTimersByTimeAsync(delays[i]);
      expect(sockets).toHaveLength(i + 2);
    }
    // 6th close stops reconnecting (bounded max 5 attempts) and notifies onError
    sockets[5].onclose?.();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(sockets).toHaveLength(6);
    expect(onError).toHaveBeenCalledWith(expect.stringMatching(/max reconnect attempts/i));
    dispose();
  });

  it('packages/ui fixes: SiqlEditor hook stability, Drawer right side, ExpandableSegment keyboard, and TacticalGraph repo classification', () => {
    // 1. SiqlEditor toggling inputProps between defined/undefined does not throw hook order errors
    function SiqlHarness() {
      const [val, setVal] = useState('logs');
      const [useCustomInput, setUseCustomInput] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setUseCustomInput((p) => !p)}>
            Toggle inputProps
          </button>
          <SiqlEditor
            ariaLabel="Hook Test"
            value={val}
            onChange={setVal}
            inputProps={useCustomInput ? { placeholder: 'custom' } : undefined}
          />
        </div>
      );
    }
    render(<SiqlHarness />);
    fireEvent.click(screen.getByRole('button', { name: 'Toggle inputProps' }));
    fireEvent.click(screen.getByRole('button', { name: 'Toggle inputProps' }));
    expect(screen.getByLabelText('Hook Test')).toBeInTheDocument();

    // 2. Drawer supports side="right"
    render(
      <Drawer open={true} onClose={vi.fn()} side="right" ariaLabel="Right Inspector Drawer">
        <div>Drawer body</div>
      </Drawer>,
    );
    const drawer = screen.getByRole('dialog', { name: 'Right Inspector Drawer' });
    expect(drawer).toHaveClass('sbx-drawer-right');

    // 3. ExpandableSegment keyboard support (focus, Enter, Space, blur)
    const { container: segContainer } = render(
      <ExpandableSegment>services/billing/extremely/long/handler.go</ExpandableSegment>,
    );
    const segWrap = segContainer.querySelector('.sbx-seg-wrap') as HTMLElement;
    const segEllipsis = segWrap.querySelector('.sbx-seg-ellipsis') as HTMLElement;
    Object.defineProperty(segEllipsis, 'scrollWidth', { configurable: true, value: 300 });
    Object.defineProperty(segEllipsis, 'clientWidth', { configurable: true, value: 120 });

    fireEvent.focus(segWrap);
    expect(segWrap).toHaveAttribute('role', 'button');
    expect(segWrap).toHaveAttribute('tabindex', '0');
    expect(document.body.querySelector('.sbx-seg-expanded')).toBeInTheDocument();

    fireEvent.keyDown(segWrap, { key: 'Enter' });
    expect(document.body.querySelector('.sbx-seg-expanded')).not.toBeInTheDocument();

    fireEvent.keyDown(segWrap, { key: ' ' });
    expect(document.body.querySelector('.sbx-seg-expanded')).toBeInTheDocument();

    fireEvent.blur(segWrap);
    expect(document.body.querySelector('.sbx-seg-expanded')).not.toBeInTheDocument();

    // 4. TacticalGraph repo classification + evalCubicAt export + clean copy
    const mid = evalCubicAt(
      { x1: 0, y1: 0, cx1: 0, cy1: 100, cx2: 100, cy2: 100, x2: 100, y2: 0 },
      0.5,
    );
    expect(mid.x).toBe(50);
    expect(mid.y).toBe(75);

    render(
      <TacticalGraph
        nodes={[
          {
            id: 'repo:acme/api',
            asset_type: 'repo',
            asset_id: 'acme/api',
            label: 'acme/api',
            layer: 1,
            status: 'warn',
            internet_facing: false,
            calls: 12,
            errors: 0,
            error_rate: 0,
            p95_ms: 0,
            p99_ms: 0,
            posture_counts: { sast: 2, sca: 3 },
            active_stories: 0,
            anomaly_count: 0,
            toxic_score: 0,
          },
        ]}
        edges={[]}
        onSelectNode={vi.fn()}
      />,
    );

    const svg = screen.getByTestId('tactical-graph-svg');
    expect(svg.textContent).toContain('REPOSITORIES');
    expect(svg.textContent).not.toContain('WAF / EDGE');
    expect(svg.textContent).toContain('5 open findings');
    expect(svg.textContent).toContain('SAST 2 · SCA 3');
    expect(svg.textContent).not.toContain('12 req');
  });

  it('ApiKeysManager skips api.listKeys() in demo read-only mode', async () => {
    const api = {
      listKeys: vi.fn().mockResolvedValue({ keys: [] }),
      createKey: vi.fn(),
      revokeKey: vi.fn(),
    } as unknown as SiemboxApiClient;

    render(
      <>
        <ToastHost />
        <ApiKeysManager api={api} isDemo={true} />
      </>,
    );

    expect(screen.getByRole('button', { name: /Generate Scoped API Key/i })).toBeDisabled();
    expect(screen.getByText(/No demo API keys listed/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(api.listKeys).not.toHaveBeenCalled();
    });
  });

  it('ScansView omits Fix button when finding only has remediation without fixed_version and hides empty Repo row', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const raw =
          typeof input === 'string'
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        const u = new URL(raw, 'http://localhost');
        const json = (payload: unknown) =>
          new Response(JSON.stringify(payload), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });

        if (u.pathname === '/api/v1/scans/summary') {
          return json({
            tenant_id: 'default',
            branch_scope: 'default',
            branches: ['main'],
            default_branches: {},
            open_findings: 2,
            critical_open: 0,
            high_open: 2,
            medium_open: 0,
            low_open: 0,
            secrets_open: 0,
            fixable_open: 1,
            resolved_total: 0,
            repos_monitored: 0,
            runtime_exposed_count: 0,
            by_scanner: { trivy: 1, semgrep: 1 },
            by_category: { iac: 1, sca: 1 },
            recent_runs: [],
          });
        }
        if (u.pathname === '/api/v1/scans/findings') {
          return json({
            total: 2,
            findings: [
              {
                id: 'fnd-remediation-only',
                tenant_id: 'default',
                fingerprint: 'fp-rem-1',
                scanner: 'trivy',
                category: 'iac',
                rule_id: 'DS002',
                title: "Image user should not be 'root'",
                severity: 'high',
                status: 'open',
                file_path: 'Dockerfile',
                remediation: 'Add a non-root USER instruction.',
                occurrences: 1,
                first_seen_ts: 1764350000000000000,
                last_seen_ts: 1764350000000000000,
              },
              {
                id: 'fnd-fixable-no-repo',
                tenant_id: 'default',
                fingerprint: 'fp-fix-2',
                scanner: 'trivy',
                category: 'sca',
                rule_id: 'CVE-2025-1234',
                cve: 'CVE-2025-1234',
                title: 'Outdated TLS dependency',
                severity: 'high',
                status: 'open',
                package: 'openssl',
                installed_version: '3.0.0',
                fixed_version: '3.0.14',
                file_path: 'go.mod',
                repo: '',
                occurrences: 1,
                first_seen_ts: 1764350000000000000,
                last_seen_ts: 1764350000000000000,
              },
            ],
          });
        }
        if (u.pathname === '/api/v1/scans/ci-snippets') {
          return json({ github_actions: '', gitlab_ci: '' });
        }
        return json({});
      }),
    );

    const client = new SiemboxApiClient();
    render(
      <>
        <ToastHost />
        <ScansView
          api={client}
          isDemo={true}
          onPivotExplorer={vi.fn()}
          onJumpToTraces={vi.fn()}
          onJumpToSiem={vi.fn()}
        />
      </>,
    );

    expect(await screen.findByText(/Outdated TLS dependency/i)).toBeInTheDocument();
    expect(screen.getByText(/Image user should not be 'root'/i)).toBeInTheDocument();

    expect(
      screen.queryByRole('button', { name: /Fix — Remediation details for finding fnd-remediation-only/i }),
    ).not.toBeInTheDocument();

    const fixBtn = screen.getByRole('button', {
      name: /Fix — Remediation details for finding fnd-fixable-no-repo/i,
    });
    fireEvent.click(fixBtn);
    expect(await screen.findByText(/Upgrade openssl from 3\.0\.0 to 3\.0\.14\./i)).toBeInTheDocument();
    expect(screen.queryByText('Repo')).not.toBeInTheDocument();
    expect(screen.queryByText(/—@head/i)).not.toBeInTheDocument();
  });

  it('App "/" shortcut defers focus via rAF without leaking "/" and Escape blurs closed combobox', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const raw =
          typeof input === 'string'
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        const u = new URL(raw, 'http://localhost');
        const json = (payload: unknown) =>
          new Response(JSON.stringify(payload), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });

        if (u.pathname === '/api/v1/auth/status') {
          return json({
            demo_enabled: true,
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
        if (u.pathname === '/api/v1/siql') {
          return json({ rows: [], columns: [], total: 0, took_ms: 1 });
        }
        if (u.pathname === '/api/v1/overview') {
          return json({ stats: {}, services: [], entities: [], mitre: [], scans: {} });
        }
        return json({});
      }),
    );

    window.history.replaceState(null, '', '/explorer');
    render(<App />);

    const siqlInput = (await screen.findByLabelText(/SiQL Query/i)) as HTMLInputElement;
    const initialVal = siqlInput.value;
    siqlInput.blur();

    const slashEvent = new KeyboardEvent('keydown', { key: '/', bubbles: true, cancelable: true });
    window.dispatchEvent(slashEvent);
    expect(slashEvent.defaultPrevented).toBe(true);
    // Focus is deferred via requestAnimationFrame so synchronous char/keypress cannot type '/'
    expect(document.activeElement).not.toBe(siqlInput);

    await waitFor(() => {
      expect(document.activeElement).toBe(siqlInput);
    });
    expect(siqlInput.value).toBe(initialVal);

    // Closed combobox (aria-expanded="false") blurs cleanly on Escape so view hotkeys work immediately
    siqlInput.setAttribute('role', 'combobox');
    siqlInput.setAttribute('aria-expanded', 'false');
    expect(document.activeElement).toBe(siqlInput);
    fireEvent.keyDown(siqlInput, { key: 'Escape' });
    expect(document.activeElement).not.toBe(siqlInput);

    fireEvent.keyDown(window, { key: '2' });
    expect(await screen.findByTestId('view-stage-overview')).toBeInTheDocument();
  });
});
