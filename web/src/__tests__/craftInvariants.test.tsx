import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SiemboxApiClient } from '../api/client';
import {
  SIEMBOX_VERSION,
  copyToClipboard,
  highlightCode,
  trapFocus,
} from '@siembox/ui/dom';
import { App } from '../App';
import { CommandPalette } from '../components/CommandPalette';
import { SettingsModal } from '../components/SettingsModal';
import { SetupWizardModal } from '../components/SetupWizardModal';
import { ExplorerView } from '../views/ExplorerView';
import { OnboardingView } from '../views/OnboardingView';
import { OverviewView } from '../views/OverviewView';
import { PostureView } from '../views/PostureView';
import { ScansView } from '../views/ScansView';
import { SiemView } from '../views/SiemView';
import { TracesView } from '../views/TracesView';

function makeApiStub(overrides: Partial<SiemboxApiClient> = {}): SiemboxApiClient {
  const noop = vi.fn().mockResolvedValue({});
  return {
    getOverview: vi.fn().mockResolvedValue({
      tenant_id: 'demo',
      ingest_eps: 120,
      ingest_bytes_per_sec: 4096,
      storage_bytes: 102400,
      quota_bytes: 1048576,
      hot_ring_bytes: 2048,
      open_cases: 1,
      signals_by_severity: { critical: 0, high: 0, medium: 0, low: 0 },
      top_entities: [],
      services: [
        {
          service: 'api-gateway',
          requests: 1000,
          errors: 0,
          error_rate: 0,
          p50_ms: 12,
          p95_ms: 42,
          p99_ms: 88,
        },
      ],
      streams: [],
    }),
    getScanSummary: vi.fn().mockResolvedValue({
      open_findings: 1,
      critical: 0,
      high: 1,
      medium: 0,
      low: 0,
      runtime_exposed: 1,
      by_scanner: {},
    }),
    getMitre: vi.fn().mockResolvedValue({ tactics: [] }),
    listSignals: vi.fn().mockResolvedValue({
      signals: [
        {
          id: 'sig-1',
          timestamp: 1700000000000,
          rule_id: 'rule-1',
          rule_title: 'Suspicious Auth Spike',
          severity: 'high',
          status: 'open',
          entity_type: 'user',
          entity_id: 'alice',
          mitre_tactics: ['TA0006'],
          mitre_techniques: ['T1110'],
          summary: 'Repeated auth failures',
        },
      ],
    }),
    listEntities: vi.fn().mockResolvedValue({ entities: [] }),
    listRules: vi.fn().mockResolvedValue({ rules: [] }),
    listCases: vi.fn().mockResolvedValue({ cases: [] }),
    listScanFindings: vi.fn().mockResolvedValue({
      findings: [
        {
          id: 'fnd-1',
          scanner: 'trivy',
          category: 'vuln',
          severity: 'high',
          status: 'open',
          title: 'OpenSSL Buffer Issue',
          file_path: 'Dockerfile',
          line: 4,
          cve: 'CVE-2024-0001',
          service: 'api-gateway',
          runtime_exposed: true,
          correlated_signals: 1,
          timestamp: 1700000000000,
        },
      ],
    }),
    listScanRuns: vi.fn().mockResolvedValue({ runs: [] }),
    listKeys: vi.fn().mockResolvedValue({
      keys: [
        {
          id: 'key-1',
          name: 'demo-ingest',
          prefix: 'sbx_ing_1234',
          scope: 'ingest',
          created_at: 1700000000000,
        },
      ],
    }),
    getCommandSitrep: vi.fn().mockResolvedValue({
      tenant_id: 'demo',
      range: '24h',
      summary: {
        active_stories: 0,
        critical_stories: 0,
        high_stories: 0,
        toxic_count: 0,
        verified_services: 0,
        drifted_services: 0,
        unscanned_services: 0,
        anomalies_24h: 0,
        posture: {},
      },
      stories: [],
      toxic_combinations: [],
    }),
    getCommandGraph: vi.fn().mockResolvedValue({
      tenant_id: 'demo',
      range: '24h',
      nodes: [],
      edges: [],
    }),
    listCommandStories: vi.fn().mockResolvedValue({ stories: [] }),
    query: vi.fn().mockResolvedValue({
      signal: 'logs',
      columns: ['timestamp', 'severity', 'service', 'body'],
      rows: [
        {
          timestamp: 1700000000000,
          service: 'api-gateway',
          body: 'health check ok',
        },
      ],
      total: 1,
    }),
    listTraces: vi.fn().mockResolvedValue({
      traces: [
        {
          trace_id: 'tr-1',
          root_service: 'storefront-web',
          root_operation: 'GET /dashboard/admin',
          duration_ms: 45,
          span_count: 1,
          error_count: 0,
          start_ts: 1700000000000,
        },
      ],
    }),
    getTrace: vi.fn().mockResolvedValue({
      trace_id: 'tr-1',
      start_ts: 1700000000000,
      end_ts: 1700000045000,
      duration_ms: 45,
      spans: [
        {
          trace_id: 'tr-1',
          span_id: 'sp-1',
          parent_span_id: '',
          service: 'storefront-web',
          name: 'GET /dashboard/admin',
          kind: 'SERVER',
          status_code: 'OK',
          timestamp: 1700000000000,
          end_timestamp: 1700000045000,
          duration_ms: 45,
          attrs: {
            'http.method': 'GET',
            'http.route': '/dashboard/admin',
          },
        },
      ],
    }),
    getTopology: vi.fn().mockResolvedValue({ nodes: [], edges: [] }),
    updateScanFindingStatus: noop,
    updateSiemSignalStatus: noop,
    createSiemCase: noop,
    createKey: noop,
    revokeKey: noop,
    ...overrides,
  } as unknown as SiemboxApiClient;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('UI Craft Invariants (Phase 2 Regression Suite)', () => {
  it('CommandPalette opens with data-instant="true" and never renders arrows or category labels inside .sbx-kbd', () => {
    render(
      <CommandPalette
        open={true}
        onClose={vi.fn()}
        onNavigate={vi.fn()}
        onNavigateSiem={vi.fn()}
        onRunSiqlPreset={vi.fn()}
        onOpenAuthModal={vi.fn()}
        onOpenSettings={vi.fn()}
        onOpenSetupWizard={vi.fn()}
      />
    );

    const dialog = screen.getByRole('dialog', { name: 'Command Palette' });
    expect(dialog).toHaveAttribute('data-instant', 'true');

    const kbds = Array.from(dialog.querySelectorAll('.sbx-kbd')).map((el) =>
      el.textContent?.trim()
    );
    expect(kbds).not.toContain('→');
    expect(kbds).not.toContain('Posture');
    expect(kbds).not.toContain('SIEM');
    expect(kbds).not.toContain('SiQL');
    expect(kbds).not.toContain('Setup');
    expect(kbds).not.toContain('Auth');
  });

  it('enforces isDemo read-only gating by disabling mutating controls across ScansView, SiemView, and OnboardingView', async () => {
    const api = makeApiStub();

    const { unmount: unmountScans } = render(
      <ScansView
        api={api}
        isDemo={true}
        onPivotExplorer={vi.fn()}
        onJumpToTraces={vi.fn()}
        onJumpToSiem={vi.fn()}
      />
    );
    const resolveBtn = await screen.findByRole('button', { name: /^Resolve finding/i });
    expect(resolveBtn).toBeDisabled();
    unmountScans();

    const { unmount: unmountSiem } = render(
      <SiemView
        api={api}
        isDemo={true}
        onJumpToTrace={vi.fn()}
        onPivotExplorer={vi.fn()}
      />
    );
    const triagingBtn = await screen.findByRole('button', { name: /^Triaging signal/i });
    expect(triagingBtn).toBeDisabled();
    unmountSiem();

    render(
      <OnboardingView
        api={api}
        principal={null}
        isDemo={true}
        onOpenAuthModal={vi.fn()}
      />
    );
    const mintBtn = await screen.findByRole('button', { name: /Generate Scoped API Key/i });
    expect(mintBtn).toBeDisabled();
  });

  it('honors Open World Assumption in PostureView (Uninstrumented) and ExplorerView (missing severity)', async () => {
    const api = makeApiStub();

    const { unmount } = render(
      <PostureView
        api={api}
        isDemo={true}
        onJumpToTrace={vi.fn()}
        onJumpToTracesByService={vi.fn()}
        onPivotExplorer={vi.fn()}
        onJumpToSiem={vi.fn()}
        onJumpToScans={vi.fn()}
      />
    );
    expect(await screen.findByText('Uninstrumented')).toBeInTheDocument();
    expect(screen.queryByText('All verified')).not.toBeInTheDocument();
    unmount();

    render(<ExplorerView api={api} onJumpToTrace={vi.fn()} />);
    await screen.findByText('health check ok');
    expect(screen.queryByText('INFO')).not.toBeInTheDocument();
  });

  it('TracesView Span Inspector defaults to structured <dl> attributes table with Raw JSON toggle and concise placeholders', async () => {
    const api = makeApiStub();
    render(<TracesView api={api} onPivotExplorer={vi.fn()} />);

    expect(screen.getByPlaceholderText('Service')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Min ms')).toBeInTheDocument();

    const inspector = await screen.findByTestId('active-span-inspector');
    expect(inspector.querySelector('dl')).not.toBeNull();
    expect(within(inspector).getByRole('button', { name: /Raw JSON/i })).toBeInTheDocument();
  });

  it('OverviewView Services selection renders bulk actions inside .sbx-panel-header without inserting .sbx-m2b-bulk-bar', async () => {
    const api = makeApiStub();
    const { container } = render(
      <OverviewView
        api={api}
        onJumpToSiem={vi.fn()}
        onJumpToTraces={vi.fn()}
        onPivotExplorer={vi.fn()}
      />
    );

    const checkbox = await screen.findByRole('checkbox', {
      name: /Select service api-gateway/i,
    });
    fireEvent.click(checkbox);

    await waitFor(() => {
      expect(screen.getByText('1 selected')).toBeInTheDocument();
    });
    expect(container.querySelector('.sbx-m2b-bulk-bar')).toBeNull();
    const bulkEl = screen.getByText('1 selected');
    expect(bulkEl.closest('.sbx-panel-header')).not.toBeNull();
  });

  it('@siembox/ui/dom exports SIEMBOX_VERSION, highlightCode, trapFocus, and copyToClipboard cleanly', async () => {
    expect(SIEMBOX_VERSION).toMatch(/^v\d+\.\d+\.\d+/);
    const html = highlightCode('json', '{"ok": true}');
    expect(html).toContain('ok');

    const wrap = document.createElement('div');
    const b1 = document.createElement('button');
    const b2 = document.createElement('button');
    wrap.append(b1, b2);
    document.body.appendChild(wrap);
    const onEscape = vi.fn();
    const detach = trapFocus(wrap, onEscape);
    fireEvent.keyDown(wrap, { key: 'Escape' });
    expect(onEscape).toHaveBeenCalledTimes(1);
    detach();
    wrap.remove();

    expect(typeof copyToClipboard).toBe('function');
  });

  it('Sidebar omits .sbx-shortcut-row legend clutter and topbar omits redundant .sbx-topbar-settings-btn', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          demo_enabled: true,
          single_org: true,
          principal: null,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      )
    );
    const { container } = render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);
    expect(container.querySelectorAll('.sbx-shortcut-row')).toHaveLength(0);
    expect(container.querySelector('.sbx-topbar-settings-btn')).toBeNull();
  });

  it('SettingsModal and SetupWizardModal gate Discover in demo mode and Step 4 shows Unverified when audit is null', async () => {
    const api = makeApiStub({
      getSettings: vi.fn().mockResolvedValue({
        active_backend: 'local',
        can_manage_storage: false,
        tenant_settings: { workspace_name: 'Demo', retention_logs_days: 30, retention_spans_days: 30, retention_metrics_days: 90 },
        instance_settings: { storage_backend: 'local' },
      }),
      listIntegrations: vi.fn().mockResolvedValue({
        integrations: [
          { id: 'int-1', provider: 'github', name: 'Acme GitHub', status: 'connected', discovered: [] },
        ],
      }),
      listUsers: vi.fn().mockResolvedValue({ users: [] }),
      verifyAuditChain: vi.fn().mockRejectedValue(new Error('unverified')),
    });

    const { unmount } = render(
      <SettingsModal
        open={true}
        initialSection="repos"
        api={api}
        principal={null}
        isDemo={true}
        onClose={vi.fn()}
      />
    );
    const discoverBtn = await screen.findByRole('button', { name: /Discover resources for Acme GitHub/i });
    expect(discoverBtn).toHaveAttribute('aria-disabled', 'true');
    unmount();

    render(
      <SetupWizardModal
        open={true}
        api={api}
        principal={null}
        isDemo={true}
        onClose={vi.fn()}
        onComplete={vi.fn()}
      />
    );
    fireEvent.click(await screen.findByRole('tab', { name: /Connect Stack/i }));
    const wizDiscover = await screen.findByRole('button', { name: /Discover Acme GitHub/i });
    expect(wizDiscover).toHaveAttribute('aria-disabled', 'true');

    fireEvent.click(screen.getByRole('tab', { name: /Verify & Launch/i }));
    expect(await screen.findByText('Unverified')).toBeInTheDocument();
  });
});
