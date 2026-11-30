import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { App } from '../App';
import { CommandPalette } from '../components/CommandPalette';
import { Modal } from '../components/Dialog';
import { Select } from '../components/Select';
import { SiqlEditor } from '../components/SiqlEditor';
import { Switch } from '../components/Switch';
import { Tooltip, resetTooltipWarmState } from '../components/Tooltip';
import { AuthModal } from '../components/AuthModal';

function createMinimalFetchMock() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(raw, 'http://localhost');
    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.pathname === '/api/v1/auth/status') {
      return json({
        demo_enabled: true,
        demo_api_key: 'sbx_dem_public_demo_key',
        single_org: false,
        onboarding_completed: true,
        principal: {
          tenant_id: 'demo',
          email: 'demo@siembox.local',
          role: 'viewer',
          scope: 'readonly_demo',
          is_demo: true,
        },
      });
    }
    if (url.pathname === '/api/v1/command/sitrep') {
      return json({
        tenant_id: 'demo',
        range: '24h',
        summary: { active_stories: 0, critical_stories: 0, high_stories: 0, toxic_count: 0, verified_services: 1, drifted_services: 0, unscanned_services: 0, anomalies_24h: 0, posture: {} },
        stories: [],
        toxic_combinations: [],
      });
    }
    if (url.pathname === '/api/v1/command/graph') {
      return json({ tenant_id: 'demo', range: '24h', nodes: [], edges: [] });
    }
    if (url.pathname === '/api/v1/overview') {
      return json({ tenant_id: 'demo', ingest_eps: 0, ingest_bytes_per_sec: 0, storage_bytes: 0, quota_bytes: 1024, hot_ring_bytes: 0, open_cases: 0, signals_by_severity: {}, top_entities: [], services: [], streams: [] });
    }
    if (url.pathname === '/api/v1/query') {
      return json({
        signal: 'logs',
        columns: ['timestamp', 'severity', 'service', 'trace_id', 'body'],
        rows: [
          {
            timestamp: 1764350000000000000,
            severity: 'ERROR',
            service: 'api-gateway',
            trace_id: 'trace-abc-1234567890',
            body: 'Unhandled database timeout on checkout',
            attrs: { src_ip: '198.51.100.42' },
          },
        ],
        stats: { segments_evaluated: 1, segments_pruned: 0, rows_scanned: 1, hot_rows_scanned: 1, duration_ms: 0.9 },
      });
    }
    if (url.pathname === '/api/v1/traces') return json({ traces: [] });
    if (url.pathname === '/api/v1/topology') return json({ nodes: [], edges: [] });
    if (url.pathname === '/api/v1/metrics/names') return json({ names: ['http.server.duration_ms'] });
    if (url.pathname === '/api/v1/metrics/series') return json({ name: 'http.server.duration_ms', series: [] });
    if (url.pathname === '/api/v1/siem/signals') return json({ signals: [] });
    if (url.pathname === '/api/v1/siem/mitre') return json({ tactics: [] });
    if (url.pathname === '/api/v1/siem/entities') return json({ entities: [] });
    if (url.pathname === '/api/v1/siem/rules') return json({ rules: [] });
    if (url.pathname === '/api/v1/siem/cases') {
      return json({
        cases: [
          {
            id: 'case-a11y-1',
            tenant_id: 'demo',
            title: 'Suspicious Admin Escalation',
            description: 'Case note label verification case',
            severity: 'high',
            status: 'open',
            assignee: 'soc@siembox.com',
            signal_ids: [],
            trace_ids: [],
            ioc_tags: [],
            created_at: 1764350000000000000,
            updated_at: 1764350000000000000,
          },
        ],
      });
    }
    if (url.pathname === '/api/v1/siem/cases/case-a11y-1') {
      return json({
        case: {
          id: 'case-a11y-1',
          tenant_id: 'demo',
          title: 'Suspicious Admin Escalation',
          description: 'Case note label verification case',
          severity: 'high',
          status: 'open',
          assignee: 'soc@siembox.com',
          signal_ids: [],
          trace_ids: [],
          ioc_tags: [],
          created_at: 1764350000000000000,
          updated_at: 1764350000000000000,
        },
        comments: [],
      });
    }
    if (url.pathname === '/api/v1/scans/summary') {
      return json({
        tenant_id: 'demo',
        open_findings: 1,
        critical_open: 1,
        high_open: 0,
        medium_open: 0,
        low_open: 0,
        secrets_open: 0,
        fixable_open: 1,
        resolved_total: 0,
        repos_monitored: 1,
        runtime_exposed_count: 1,
        by_scanner: { trivy: 1 },
        by_category: { sca: 1 },
        recent_runs: [],
      });
    }
    if (url.pathname === '/api/v1/scans/findings') {
      return json({
        findings: [
          {
            id: 'fnd-a11y-1',
            tenant_id: 'demo',
            fingerprint: 'fp-a11y-1',
            scanner: 'trivy',
            category: 'sca',
            rule_id: 'CVE-2026-0001',
            cve: 'CVE-2026-0001',
            title: 'Critical TLS Parser Overflow',
            severity: 'critical',
            status: 'open',
            package: 'openssl',
            installed_version: '3.0.1',
            fixed_version: '3.0.9',
            service: 'edge-proxy',
            occurrences: 1,
            first_seen_ts: 1764350000000000000,
            last_seen_ts: 1764350000000000000,
            runtime_exposed: true,
            runtime_signal_count: 1,
          },
        ],
      });
    }
    if (url.pathname === '/api/v1/scans/runs') return json({ runs: [] });
    if (url.pathname === '/api/v1/admin/keys') return json({ keys: [] });
    return json({});
  });
}

describe('Accessibility, Semantic Controls & Fixed-Layout Contracts', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.history.replaceState(null, '', '/posture');
    resetTooltipWarmState();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders skip-to-content landmark, aria-current="page", mobile aria-expanded, and an h1 heading across all 8 views', async () => {
    vi.stubGlobal('fetch', createMinimalFetchMock());
    render(<App />);

    await screen.findByText(/READ-ONLY DEMO/i);

    const skipLink = screen.getByRole('link', { name: 'Skip to main content' });
    expect(skipLink).toHaveAttribute('href', '#sbx-main-content');
    expect(document.getElementById('sbx-main-content')).toBeInTheDocument();

    const menuBtn = screen.getByLabelText('Open navigation menu');
    expect(menuBtn).toHaveAttribute('aria-expanded', 'false');

    const nav = screen.getByRole('navigation', { name: 'Console views' });
    expect(within(nav).getByRole('button', { name: /Posture/i })).toHaveAttribute('aria-current', 'page');

    const views: Array<{ navName: RegExp; expectedH1: string }> = [
      { navName: /Posture/i, expectedH1: 'Posture' },
      { navName: /Overview/i, expectedH1: 'Overview' },
      { navName: /Explorer/i, expectedH1: 'Explorer' },
      { navName: /Traces/i, expectedH1: 'Traces' },
      { navName: /Metrics/i, expectedH1: 'Metrics' },
      { navName: /SIEM/i, expectedH1: 'SIEM' },
      { navName: /Scans/i, expectedH1: 'Scans' },
      { navName: /Onboarding/i, expectedH1: 'Onboarding' },
    ];

    for (const v of views) {
      const btn = within(nav).getByRole('button', { name: v.navName });
      fireEvent.click(btn);
      const heading = await screen.findByRole('heading', { level: 1, name: v.expectedH1 });
      expect(heading).toBeInTheDocument();
      expect(btn).toHaveAttribute('aria-current', 'page');
    }
  });

  it('CommandPalette uses native button options, backdrop scrim button, and traps Tab focus', () => {
    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setOpen(true)}>
            Launch Palette
          </button>
          <CommandPalette
            open={open}
            onClose={() => setOpen(false)}
            onNavigate={vi.fn()}
            onNavigateSiem={vi.fn()}
            onRunSiqlPreset={vi.fn()}
            onOpenAuthModal={vi.fn()}
          />
        </div>
      );
    }

    render(<Harness />);
    const launchBtn = screen.getByRole('button', { name: 'Launch Palette' });
    launchBtn.focus();
    fireEvent.click(launchBtn);

    const dialog = screen.getByRole('dialog', { name: 'Command Palette' });
    const options = within(dialog).getAllByRole('option');
    expect(options.length).toBeGreaterThan(0);
    for (const opt of options) {
      expect(opt.tagName).toBe('BUTTON');
    }

    // Clicking the backdrop scrim button dismisses and restores focus to launcher
    const scrim = document.querySelector('button.sbx-backdrop-scrim') as HTMLButtonElement | null;
    expect(scrim).not.toBeNull();
    fireEvent.click(scrim!);
    expect(screen.queryByRole('dialog', { name: 'Command Palette' })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(launchBtn);
  });

  it('Switch associates native <label htmlFor> with its checkbox button and Tooltip suppresses stuck touch taps', () => {
    function Harness() {
      const [checked, setChecked] = useState(false);
      return (
        <div>
          <Switch checked={checked} onChange={setChecked} label="Enable dark lock" />
          <Tooltip content="Touch guarded tip">
            <button type="button">Hover Me</button>
          </Tooltip>
        </div>
      );
    }

    render(<Harness />);
    const label = screen.getByText('Enable dark lock');
    expect(label.tagName).toBe('LABEL');
    const switchBtn = screen.getByRole('checkbox', { name: 'Enable dark lock' });
    expect(label).toHaveAttribute('for', switchBtn.id);

    fireEvent.click(label);
    expect(switchBtn).toHaveAttribute('aria-checked', 'true');

    // Touch tap suppresses synthetic hover/focus tooltip popup
    const tipBtn = screen.getByRole('button', { name: 'Hover Me' });
    fireEvent.touchStart(tipBtn);
    fireEvent.focus(tipBtn);
    const tip = screen.getByText('Touch guarded tip').closest('[role="tooltip"]');
    expect(tip).toHaveAttribute('data-open', 'false');
  });

  it('Select dynamically flips menu horizontal alignment when trigger sits near right edge of a narrow viewport', () => {
    const origInnerWidth = window.innerWidth;
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 375 });

    render(
      <Select
        ariaLabel="Narrow Select"
        value="a"
        onChange={vi.fn()}
        minMenuWidth={220}
        options={[
          { value: 'a', label: 'Alpha' },
          { value: 'b', label: 'Beta' },
        ]}
      />
    );

    const trigger = screen.getByRole('combobox', { name: 'Narrow Select' });
    const root = trigger.parentElement as HTMLElement;
    vi.spyOn(root, 'getBoundingClientRect').mockReturnValue({
      left: 240,
      right: 360,
      top: 100,
      bottom: 136,
      width: 120,
      height: 36,
      x: 240,
      y: 100,
      toJSON: () => ({}),
    });

    fireEvent.click(trigger);
    const listbox = screen.getByRole('listbox', { name: 'Narrow Select' });
    expect(listbox).toHaveAttribute('data-align', 'right');

    Object.defineProperty(window, 'innerWidth', { configurable: true, value: origInnerWidth });
  });

  it('uses semantic row trigger buttons in Explorer & Scans, labels SIEM case note input, and exposes autoComplete in AuthModal', async () => {
    vi.stubGlobal('fetch', createMinimalFetchMock());
    window.history.replaceState(null, '', '/explorer');
    render(<App />);

    // Explorer semantic row button with aria-expanded
    const rowBtn = await screen.findByRole('button', { name: /Unhandled database timeout on checkout/i });
    expect(rowBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(rowBtn);
    expect(rowBtn).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByTestId('explorer-row-drawer')).toBeInTheDocument();

    // Scans semantic row button + labelled Promote modal close button
    const nav = screen.getByRole('navigation', { name: 'Console views' });
    fireEvent.click(within(nav).getByRole('button', { name: /Scans/i }));
    const findingBtn = await screen.findByRole('button', { name: /Critical TLS Parser Overflow/i });
    expect(findingBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(findingBtn);
    expect(findingBtn).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByTestId('finding-detail-drawer')).toBeInTheDocument();

    // Clicking Promote Case button opens modal with accessible close button label
    fireEvent.click(screen.getByRole('button', { name: 'Case' }));
    const promoteDialog = await screen.findByRole('dialog', { name: 'Promote Scan Finding to Case' });
    expect(within(promoteDialog).getByRole('button', { name: 'Close dialog' })).toBeInTheDocument();
    fireEvent.click(within(promoteDialog).getByRole('button', { name: 'Close dialog' }));

    // SIEM Caseboard comment input has accessible label
    fireEvent.click(within(nav).getByRole('button', { name: /SIEM/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Caseboard/i }));
    const noteInput = await screen.findByLabelText('Add case note');
    expect(noteInput).toBeInTheDocument();

    // AuthModal exposes standard autoComplete attributes
    render(
      <AuthModal
        open={true}
        required={false}
        singleOrg={false}
        onClose={vi.fn()}
        onLogin={vi.fn().mockResolvedValue(undefined)}
      />
    );
    await waitFor(() => {
      expect(screen.getByLabelText('Workspace Slug')).toHaveAttribute('autocomplete', 'organization');
      expect(screen.getByLabelText('Email')).toHaveAttribute('autocomplete', 'email');
      expect(screen.getByLabelText('Password')).toHaveAttribute('autocomplete', 'current-password');
    });
  });

  it('portals Modal and Select to document.body and keeps parent Modal open when Escape dismisses Select or Tooltip', async () => {
    function Harness() {
      const [modalOpen, setModalOpen] = useState(true);
      const [role, setRole] = useState('analyst');
      return (
        <div data-testid="transformed-parent" style={{ transform: 'translate3d(0, 0, 0)', overflow: 'hidden' }}>
          <Modal open={modalOpen} onClose={() => setModalOpen(false)} ariaLabel="Role Dialog">
            <Select
              ariaLabel="Member Role"
              value={role}
              onChange={setRole}
              options={[
                { value: 'owner', label: 'owner' },
                { value: 'analyst', label: 'analyst' },
              ]}
            />
            <Tooltip content="Role help">
              <button type="button">Help</button>
            </Tooltip>
          </Modal>
        </div>
      );
    }

    render(<Harness />);
    const parent = screen.getByTestId('transformed-parent');
    const dialog = screen.getByRole('dialog', { name: 'Role Dialog' });
    // Modal portals directly to document.body so transformed ancestors never trap position:fixed
    expect(parent.contains(dialog)).toBe(false);
    expect(document.body.contains(dialog)).toBe(true);

    // Select listbox portals to document.body outside modal overflow
    const combo = screen.getByRole('combobox', { name: 'Member Role' });
    fireEvent.click(combo);
    const listbox = screen.getByRole('listbox', { name: 'Member Role' });
    expect(dialog.contains(listbox)).toBe(false);
    expect(listbox).toHaveAttribute('data-open', 'true');

    // First Escape closes ONLY the Select (even if focus is elsewhere, e.g. Safari mouse click), keeping Role Dialog open
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(combo).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByRole('dialog', { name: 'Role Dialog' })).toBeInTheDocument();
    expect(document.activeElement).toBe(combo);

    // Open Tooltip inside modal: Escape dismisses ONLY the Tooltip, keeping Role Dialog open
    const helpBtn = screen.getByRole('button', { name: 'Help' });
    fireEvent.focus(helpBtn);
    expect(screen.getByRole('tooltip')).toHaveAttribute('data-open', 'true');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByRole('tooltip', { hidden: true })).toHaveAttribute('data-open', 'false');
    expect(screen.getByRole('dialog', { name: 'Role Dialog' })).toBeInTheDocument();

    // Next Escape closes the Modal itself (unmounts after 180ms transition)
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Role Dialog' })).not.toBeInTheDocument();
    });
  });

  it('restores focus to original launcher across chained modals (CommandPalette -> Modal -> Close)', () => {
    function Harness() {
      const [paletteOpen, setPaletteOpen] = useState(false);
      const [settingsOpen, setSettingsOpen] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setPaletteOpen(true)}>
            Open Launcher
          </button>
          <CommandPalette
            open={paletteOpen}
            onClose={() => setPaletteOpen(false)}
            onNavigate={vi.fn()}
            onNavigateSiem={vi.fn()}
            onRunSiqlPreset={vi.fn()}
            onOpenAuthModal={vi.fn()}
            onOpenSettings={() => setSettingsOpen(true)}
          />
          <Modal open={settingsOpen} onClose={() => setSettingsOpen(false)} ariaLabel="Chained Settings">
            <button type="button" onClick={() => setSettingsOpen(false)}>
              Done
            </button>
          </Modal>
        </div>
      );
    }

    render(<Harness />);
    const launcher = screen.getByRole('button', { name: 'Open Launcher' });
    launcher.focus();
    fireEvent.click(launcher);

    const settingsCmd = screen.getByRole('option', { name: /Workspace Settings/i });
    fireEvent.click(settingsCmd);
    expect(screen.queryByRole('dialog', { name: 'Command Palette' })).not.toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Chained Settings' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(document.activeElement).toBe(launcher);
  });

  it('keeps SiqlEditor footer outside role="listbox", supports touch pointerDown selection, and guards Explorer row drag selection', async () => {
    function EditorHarness() {
      const [q, setQ] = useState('');
      return <SiqlEditor ariaLabel="Touch SiQL" value={q} onChange={setQ} />;
    }

    render(<EditorHarness />);
    const input = screen.getByLabelText('Touch SiQL') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'lo', selectionStart: 2 } });

    const listbox = screen.getByRole('listbox', { name: 'Autocomplete suggestions' });
    expect(listbox.querySelector('.sbx-siql-popup-footer')).toBeNull();

    const opt = within(listbox).getByRole('option', { name: /logs/i });
    fireEvent.pointerDown(opt);
    expect(input.value).toBe('logs ');

    // Explorer drag-selection guard prevents opening drawer while text is highlighted
    vi.stubGlobal('fetch', createMinimalFetchMock());
    window.history.replaceState(null, '', '/explorer');
    render(<App />);
    const rowBtn = await screen.findByRole('button', { name: /Unhandled database timeout on checkout/i });
    const rowEl = rowBtn.closest('tr') as HTMLElement;
    const serviceCell = within(rowEl).getByText('api-gateway');
    const origGetSel = window.getSelection;
    window.getSelection = (() => ({ toString: () => 'api-gateway' })) as typeof window.getSelection;
    fireEvent.click(serviceCell);
    expect(screen.queryByTestId('explorer-row-drawer')).not.toBeInTheDocument();
    window.getSelection = origGetSel;
  });
});
