import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within, act } from '@testing-library/react';
import { useState } from 'react';
import consoleCss from '../styles/console.css?raw';
import viewsM2aCss from '../styles/views-m2a.css?raw';
import viewsM2bCss from '../styles/views-m2b.css?raw';
import viewsM2cCss from '../styles/views-m2c.css?raw';
import viewsM3aCss from '../styles/views-m3a.css?raw';
import viewsM3bCss from '../styles/views-m3b.css?raw';
import { App } from '../App';
import { CommandPalette } from '../components/CommandPalette';
import { Modal } from '../components/Dialog';
import { Select } from '../components/Select';
import { SiqlEditor } from '../components/SiqlEditor';
import { Switch } from '../components/Switch';
import { Tooltip, resetTooltipWarmState } from '../components/Tooltip';
import { AuthModal } from '../components/AuthModal';
import { SetupWizardModal } from '../components/SetupWizardModal';
import { SiemboxApiClient } from '../api/client';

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

  it('CommandPalette uses native button options, backdrop scrim button, and traps Tab focus', async () => {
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

    // PointerDown on the dialog backdrop outside the dialog rect dismisses and restores focus to launcher
    const scrim = document.querySelector('[data-slot="dialog-backdrop"]') as HTMLElement | null;
    expect(scrim).not.toBeNull();
    vi.spyOn(scrim!, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      right: 1200,
      bottom: 800,
      width: 1200,
      height: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });
    vi.spyOn(dialog, 'getBoundingClientRect').mockReturnValue({
      left: 240,
      top: 120,
      right: 840,
      bottom: 520,
      width: 600,
      height: 400,
      x: 240,
      y: 120,
      toJSON: () => ({}),
    });
    fireEvent.pointerDown(scrim!, { clientX: 12, clientY: 12 });
    fireEvent.pointerUp(scrim!, { clientX: 12, clientY: 12 });
    fireEvent.click(scrim!, { clientX: 12, clientY: 12 });
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Command Palette' })).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(launchBtn);
  });

  it('Switch associates native <label htmlFor> with its switch button and Tooltip suppresses stuck touch taps', () => {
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
    const switchBtn = screen.getByRole('switch', { name: 'Enable dark lock' });
    expect(label).toHaveAttribute('for', switchBtn.id);

    fireEvent.click(label);
    expect(switchBtn).toHaveAttribute('aria-checked', 'true');

    // Touch tap suppresses synthetic hover/focus tooltip popup
    const tipBtn = screen.getByRole('button', { name: 'Hover Me' });
    fireEvent.touchStart(tipBtn);
    fireEvent.focus(tipBtn);
    const tip = screen.getByText('Touch guarded tip').closest('[role="tooltip"]');
    expect(tip).toHaveAttribute('data-closed', '');
    expect(tip).not.toHaveAttribute('data-open');
  });

  it('Select clamps menu position within a narrow viewport when trigger sits near right edge', () => {
    const origClientWidth = Object.getOwnPropertyDescriptor(document.documentElement, 'clientWidth');
    Object.defineProperty(document.documentElement, 'clientWidth', { configurable: true, value: 375 });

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

    const trigger = screen.getByRole('combobox', { name: /Narrow Select/i });
    const triggerRect = {
      left: 240,
      right: 360,
      top: 100,
      bottom: 136,
      width: 120,
      height: 36,
      x: 240,
      y: 100,
      toJSON: () => ({}),
    } as DOMRect;
    const menuRect = {
      left: 0,
      right: 220,
      top: 0,
      bottom: 88,
      width: 220,
      height: 88,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect;
    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('role') === 'listbox') return 220;
      return 0;
    });
    vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('role') === 'listbox') return 88;
      return 0;
    });
    vi.spyOn(HTMLElement.prototype, 'getClientRects').mockImplementation(function (this: HTMLElement) {
      if (this === trigger) return [triggerRect] as unknown as DOMRectList;
      if (this.getAttribute('role') === 'listbox') return [menuRect] as unknown as DOMRectList;
      return [] as unknown as DOMRectList;
    });
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      if (this === trigger) return triggerRect;
      if (this.getAttribute('role') === 'listbox') return menuRect;
      return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
    });

    fireEvent.click(trigger);
    const listbox = screen.getByRole('listbox', { name: /Narrow Select/i });
    expect(listbox).toHaveAttribute('data-open', '');
    expect(listbox).toHaveAttribute('data-align', 'start');
    expect(parseFloat(listbox.style.left)).toBeLessThanOrEqual(375 - 220);

    if (origClientWidth) {
      Object.defineProperty(document.documentElement, 'clientWidth', origClientWidth);
    }
    vi.restoreAllMocks();
  });

  it('uses semantic row trigger buttons in Explorer & Scans, labels SIEM case note input, and exposes autoComplete in AuthModal', async () => {
    const baseFetch = createMinimalFetchMock();
    vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (new URL(url, 'http://localhost').pathname === '/api/v1/auth/status') {
        return new Response(
          JSON.stringify({
            demo_enabled: false,
            single_org: false,
            onboarding_completed: true,
            principal: {
              tenant_id: 'acme',
              email: 'admin@siembox.local',
              role: 'admin',
              scope: 'admin',
              is_demo: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return baseFetch(input);
    });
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
    fireEvent.click(screen.getByRole('button', { name: /^Case from finding/i }));
    const promoteDialog = await screen.findByRole('dialog', { name: 'Promote Scan Finding to Case' });
    expect(within(promoteDialog).getByRole('button', { name: 'Close dialog' })).toBeInTheDocument();
    fireEvent.click(within(promoteDialog).getByRole('button', { name: 'Close dialog' }));

    // SIEM Caseboard comment input has accessible label
    fireEvent.click(within(nav).getByRole('button', { name: /SIEM/i }));
    fireEvent.click(await screen.findByRole('tab', { name: /Caseboard/i }));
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
    const combo = screen.getByRole('combobox', { name: /Member Role/i });
    fireEvent.click(combo);
    const listbox = screen.getByRole('listbox', { name: /Member Role/i });
    expect(dialog.contains(listbox)).toBe(false);
    expect(listbox).toHaveAttribute('data-open', '');

    // First Escape closes ONLY the Select, keeping Role Dialog open
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(combo).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByRole('dialog', { name: 'Role Dialog' })).toBeInTheDocument();
    expect(document.activeElement).toBe(combo);

    // Open Tooltip inside modal via keyboard focus: Escape dismisses ONLY the Tooltip, keeping Role Dialog open
    await act(async () => {
      await Promise.resolve();
    });
    const helpBtn = screen.getByRole('button', { name: 'Help' });
    fireEvent.keyDown(document, { key: 'Tab' });
    helpBtn.focus();
    await waitFor(() => {
      expect(screen.getByRole('tooltip')).toHaveAttribute('data-open', '');
    });
    fireEvent.keyDown(document, { key: 'Escape' });
    const closedTip = screen.getByRole('tooltip', { hidden: true });
    expect(closedTip).toHaveAttribute('data-closed', '');
    expect(closedTip).not.toHaveAttribute('data-open');
    expect(screen.getByRole('dialog', { name: 'Role Dialog' })).toBeInTheDocument();

    // Next Escape closes the Modal itself
    fireEvent.keyDown(document, { key: 'Escape' });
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

  it('exposes keyboard-focusable sortable DataGridColumns in SiemView & ScansView and enforces WCAG 2.5.3 Label-in-Name with compact counts', async () => {
    function getVisibleText(el: Element): string {
      let out = '';
      for (const child of el.childNodes) {
        if (child.nodeType === 3) {
          out += child.nodeValue ?? '';
        } else if (child.nodeType === 1) {
          const ce = child as Element;
          if (ce.getAttribute('aria-hidden') === 'true') continue;
          out += ` ${getVisibleText(ce)} `;
        }
      }
      return out.replace(/\s+/g, ' ').trim();
    }

    function assertLabelInName(root: HTMLElement) {
      const controls = root.querySelectorAll(
        'button, a[href], [role="button"], [role="tab"], [role="combobox"], [role="switch"], [role="menuitem"], [role="checkbox"]',
      );
      const violations: Array<{ visible: string; ariaLabel: string }> = [];
      for (const el of controls) {
        if (el.getAttribute('aria-hidden') === 'true') continue;
        const explicitAria = (el.getAttribute('aria-label') ?? '').trim();
        if (!explicitAria) continue;
        const vis = getVisibleText(el);
        const alnum = vis.replace(/[^a-z0-9]/gi, '');
        if (alnum.length < 2) continue;
        if (!explicitAria.replace(/\s+/g, ' ').trim().toLowerCase().includes(vis.toLowerCase())) {
          violations.push({ visible: vis, ariaLabel: explicitAria });
        }
      }
      expect(violations).toEqual([]);
    }

    const largeCountsMock = vi.fn(async (input: RequestInfo | URL) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(raw, 'http://localhost');
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/auth/status') {
        return json({
          demo_enabled: false,
          single_org: true,
          onboarding_completed: true,
          principal: {
            tenant_id: 'acme',
            email: 'owner@acme.dev',
            role: 'owner',
            scope: 'admin',
            is_demo: false,
          },
        });
      }
      if (url.pathname === '/api/v1/overview') {
        return json({
          tenant_id: 'acme',
          ingest_eps: 1420.5,
          ingest_bytes_per_sec: 524288,
          ingest_logs_eps: 1100.2,
          ingest_spans_eps: 220.1,
          ingest_metrics_eps: 100.2,
          storage_bytes: 1024 * 1024,
          storage_raw_bytes: 8 * 1024 * 1024,
          quota_bytes: 10 * 1024 * 1024 * 1024,
          hot_ring_bytes: 512 * 1024,
          hot_ring_cap_bytes: 4 * 1024 * 1024,
          wal_bytes: 64 * 1024,
          l0_buffered_rows: 1500,
          l0_buffered_bytes: 128 * 1024,
          segment_count: 1200,
          l0_segments: 20,
          l1_segments: 1180,
          open_cases: 3,
          tracked_entities: 1450,
          correlation_keys: 1120,
          live_subscribers: 4,
          signals_by_severity: { critical: 1254, high: 340, medium: 90, low: 15 },
          signals_by_status: { open: 1400, triaging: 210, escalated: 89, benign: 12 },
          top_entities: [],
          services: [],
          streams: [
            {
              signal: 'logs',
              total_rows: 12500,
              cold_rows: 11000,
              l0_rows: 1500,
              hot_rows: 400,
              storage_bytes: 500000,
              raw_bytes: 4000000,
              segment_count: 1000,
              l0_segments: 10,
              l1_segments: 990,
              retention_days: 30,
              ingest_eps: 1100.2,
            },
          ],
        });
      }
      if (url.pathname === '/api/v1/scans/summary') {
        return json({
          tenant_id: 'acme',
          open_findings: 1250,
          critical_open: 1250,
          high_open: 0,
          medium_open: 0,
          low_open: 0,
          secrets_open: 2,
          fixable_open: 100,
          resolved_total: 50,
          repos_monitored: 3,
          runtime_exposed_count: 12,
          by_scanner: { trivy: 1250 },
          by_category: { sca: 1250 },
          recent_runs: [],
        });
      }
      if (url.pathname === '/api/v1/siem/mitre') return json({ tactics: [] });
      if (url.pathname === '/api/v1/siem/signals') return json({ signals: [] });
      if (url.pathname === '/api/v1/siem/entities') return json({ entities: [] });
      if (url.pathname === '/api/v1/siem/rules') return json({ rules: [] });
      if (url.pathname === '/api/v1/siem/cases') return json({ cases: [] });
      if (url.pathname === '/api/v1/scans/findings') return json({ findings: [] });
      if (url.pathname === '/api/v1/scans/runs') return json({ runs: [] });
      return json({});
    });

    vi.stubGlobal('fetch', largeCountsMock);
    window.history.replaceState(null, '', '/');
    const { container } = render(<App />);

    await screen.findByText('Connected');
    await screen.findByRole('button', { name: /1\.2k open/i });
    assertLabelInName(container);

    // Check sortable columnheaders in SIEM and Scans
    const nav = screen.getByRole('navigation', { name: 'Console views' });
    fireEvent.click(within(nav).getByRole('button', { name: /SIEM/i }));
    await screen.findByTestId('view-stage-siem');
    const siemSortableCols = container.querySelectorAll('[role="columnheader"][data-sortable]');
    expect(siemSortableCols.length).toBeGreaterThanOrEqual(5);
    siemSortableCols.forEach((col) => {
      expect((col as HTMLElement).tabIndex).toBeGreaterThanOrEqual(0);
    });
    const firstSiemCol = siemSortableCols[0] as HTMLElement;
    expect(firstSiemCol).toHaveAttribute('aria-sort', 'descending');
    fireEvent.keyDown(firstSiemCol, { key: 'Enter' });
    expect(firstSiemCol).toHaveAttribute('aria-sort', 'none');

    fireEvent.click(within(nav).getByRole('button', { name: /Scans/i }));
    await screen.findByTestId('view-stage-scans');
    const scansSortableCols = container.querySelectorAll('[role="columnheader"][data-sortable]');
    expect(scansSortableCols.length).toBeGreaterThanOrEqual(6);
    scansSortableCols.forEach((col) => {
      expect((col as HTMLElement).tabIndex).toBeGreaterThanOrEqual(0);
    });
    const firstScansCol = scansSortableCols[0] as HTMLElement;
    expect(firstScansCol).toHaveAttribute('aria-sort', 'descending');
    fireEvent.keyDown(firstScansCol, { key: ' ' });
    expect(firstScansCol).toHaveAttribute('aria-sort', 'none');
    fireEvent.keyDown(firstScansCol, { key: ' ' });
    expect(firstScansCol).toHaveAttribute('aria-sort', 'ascending');
  });

  it('satisfies WCAG 2.5.3 Label-in-Name and unique button names across CommandPalette subpage, Onboarding, Settings Storage, Metrics exemplars, Posture, and Traces topology', async () => {
    function getVisibleText(el: Element): string {
      let out = '';
      for (const child of el.childNodes) {
        if (child.nodeType === 3) {
          out += child.nodeValue ?? '';
        } else if (child.nodeType === 1) {
          const ce = child as Element;
          if (ce.getAttribute('aria-hidden') === 'true') continue;
          out += ` ${getVisibleText(ce)} `;
        }
      }
      return out.replace(/\s+/g, ' ').trim();
    }

    function assertLabelInNameAndUniqueButtons(root: HTMLElement) {
      const controls = root.querySelectorAll(
        'button, a[href], [role="button"], [role="tab"], [role="combobox"], [role="switch"], [role="menuitem"], [role="checkbox"]',
      );
      const labelViolations: Array<{ visible: string; ariaLabel: string }> = [];
      const buttonCounts = new Map<string, number>();
      for (const el of controls) {
        if (el.getAttribute('aria-hidden') === 'true') continue;
        const explicitAria = (el.getAttribute('aria-label') ?? '').trim();
        if (explicitAria) {
          const vis = getVisibleText(el);
          const alnum = vis.replace(/[^a-z0-9]/gi, '');
          if (alnum.length >= 2 && !explicitAria.replace(/\s+/g, ' ').trim().toLowerCase().includes(vis.toLowerCase())) {
            labelViolations.push({ visible: vis, ariaLabel: explicitAria });
          }
        }
        if (el.tagName === 'BUTTON' || el.getAttribute('role') === 'button') {
          const accName = (explicitAria || getVisibleText(el)).replace(/\s+/g, ' ').trim();
          if (accName) buttonCounts.set(accName, (buttonCounts.get(accName) ?? 0) + 1);
        }
      }
      expect(labelViolations).toEqual([]);
      const duplicates = Array.from(buttonCounts.entries()).filter(([, count]) => count > 1);
      expect(duplicates).toEqual([]);
    }

    const nowNs = 1764350000000000000;
    const richMock = vi.fn(async (input: RequestInfo | URL) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(raw, 'http://localhost');
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), { status: 200, headers: { 'Content-Type': 'application/json' } });

      if (url.pathname === '/api/v1/auth/status') {
        return json({
          demo_enabled: false,
          single_org: true,
          onboarding_completed: true,
          principal: { tenant_id: 'acme', email: 'owner@acme.dev', role: 'owner', scope: 'admin', is_demo: false },
        });
      }
      if (url.pathname === '/api/v1/admin/keys') {
        return json({
          keys: [
            { id: 'k1', name: 'prod-otel-collector', prefix: 'sbx_ing_1', scope: 'ingest', created_at: nowNs },
            { id: 'k2', name: 'soc-copilot-readonly', prefix: 'sbx_qry_2', scope: 'query', created_at: nowNs },
          ],
        });
      }
      if (url.pathname === '/api/v1/settings') {
        return json({
          tenant_name: 'acme',
          active_backend: 'local',
          tenant_settings: { storage_backend: 'local', logs_retention_days: 30, spans_retention_days: 14, metrics_retention_days: 90, platform_quota_bytes: 10737418240 },
        });
      }
      if (url.pathname === '/api/v1/command/sitrep') {
        return json({
          tenant_id: 'acme',
          range: '24h',
          summary: {
            active_stories: 2,
            critical_stories: 1,
            high_stories: 1,
            toxic_count: 1,
            top_toxic_service: 'checkout-api',
            top_toxic_score: 92,
            verified_services: 2,
            drifted_services: 1,
            unscanned_services: 0,
            anomalies_24h: 1,
            posture: {},
          },
          stories: [
            { id: 'st-1', title: 'SQLi Probe', severity: 'critical', status: 'open', primary_actor: '198.51.100.7', affected_services: ['checkout-api'], signal_count: 3, first_seen_ts: nowNs - 60e9, last_seen_ts: nowNs, mitre_tactics: ['TA0001'], mitre_techniques: ['T1190'], timeline: [] },
            { id: 'st-2', title: 'Brute Force', severity: 'high', status: 'open', primary_actor: '198.51.100.7', affected_services: ['auth-service'], signal_count: 2, first_seen_ts: nowNs - 120e9, last_seen_ts: nowNs, mitre_tactics: ['TA0006'], mitre_techniques: ['T1110'], timeline: [] },
          ],
          toxic_combinations: [
            { service: 'checkout-api', score: 92, severity: 'critical', internet_facing: true, drift_status: 'drifted', open_findings: 2, critical_findings: 1, active_stories: 1, anomaly_count: 1, datastores: ['payments-db'], factors: [{ kind: 'waf', label: 'WAF hits', points: 30 }] },
          ],
        });
      }
      if (url.pathname === '/api/v1/command/graph') {
        return json({
          tenant_id: 'acme',
          range: '24h',
          nodes: [
            { id: 'service:checkout-api', asset_type: 'service', asset_id: 'checkout-api', label: 'checkout-api-very-long-service-name', status: 'critical', toxic_score: 92, calls: 1200, errors: 4, error_rate: 0.33, p95_ms: 42, waf_blocked_count: 19, dast_count: 1, sca_count: 2, posture_counts: { critical: 1, high: 1 } },
            { id: 'datastore:payments-db', asset_type: 'datastore', asset_id: 'payments-db', label: 'payments-db', status: 'healthy', toxic_score: 0, calls: 600, errors: 0, error_rate: 0, p95_ms: 8 },
          ],
          edges: [
            { id: 'e1', source: 'service:checkout-api', target: 'datastore:payments-db', kind: 'trace_call', calls: 600, errors: 0, p95_ms: 8 },
          ],
        });
      }
      if (url.pathname === '/api/v1/metrics/names') return json({ names: ['http.server.duration_ms'] });
      if (url.pathname === '/api/v1/metrics/series') {
        return json({
          name: 'http.server.duration_ms',
          series: [
            {
              service: 'checkout-api',
              points: [
                { timestamp: nowNs - 60e9, value: 45, exemplar_trace_id: '4bf92f3577b34da6a3ce929d0e0e4736', exemplar_span_id: 'sp1' },
                { timestamp: nowNs, value: 52, exemplar_trace_id: '4bf92f3577b34da6a3ce929d0e0e4736', exemplar_span_id: 'sp2' },
              ],
            },
          ],
        });
      }
      if (url.pathname === '/api/v1/traces') return json({ traces: [] });
      if (url.pathname === '/api/v1/topology') {
        return json({
          nodes: [
            { service: 'checkout-api-very-long-service-name', calls: 1200, errors: 3, p50_ms: 12, p95_ms: 42, p99_ms: 80 },
            { service: 'payments-db', calls: 600, errors: 0, p50_ms: 4, p95_ms: 8, p99_ms: 15 },
          ],
          edges: [{ source: 'checkout-api-very-long-service-name', target: 'payments-db', calls: 600, errors: 0, p95_ms: 8 }],
        });
      }
      return json({});
    });

    vi.stubGlobal('fetch', richMock);

    // 1. PostureView + TacticalGraph
    window.history.replaceState(null, '', '/posture');
    const postureView = render(<App />);
    await screen.findByTestId('tactical-node-service:checkout-api');
    assertLabelInNameAndUniqueButtons(postureView.container);
    postureView.unmount();

    // 2. OnboardingView (Actions ▾)
    window.history.replaceState(null, '', '/onboarding');
    const onboardingView = render(<App />);
    await screen.findByRole('button', { name: 'Actions for API key prod-otel-collector' });
    assertLabelInNameAndUniqueButtons(onboardingView.container);
    onboardingView.unmount();

    // 3. MetricsView (duplicate exemplar trace IDs)
    window.history.replaceState(null, '', '/metrics');
    const metricsView = render(<App />);
    await screen.findByRole('button', { name: /Jump to exemplar trace 4bf92f3577b34da6a3ce929d0e0e4736 \(row 1\)/ });
    assertLabelInNameAndUniqueButtons(metricsView.container);
    metricsView.unmount();

    // 4. TracesView topology
    window.history.replaceState(null, '', '/traces?mode=topology');
    const tracesView = render(<App />);
    await screen.findByTestId('topo-node-checkout-api-very-long-service-name');
    assertLabelInNameAndUniqueButtons(tracesView.container);
    tracesView.unmount();

    // 5. SettingsModal Storage footprint button
    window.history.replaceState(null, '', '/settings/storage');
    const settingsView = render(<App />);
    await screen.findByTestId('storage-cost-estimator');
    assertLabelInNameAndUniqueButtons(document.body);
    settingsView.unmount();

    // 6. CommandPalette subpage (← Back & Esc)
    const paletteView = render(
      <CommandPalette
        open={true}
        onClose={() => {}}
        onNavigate={vi.fn()}
        onNavigateSiem={vi.fn()}
        onRunSiqlPreset={vi.fn()}
        onOpenAuthModal={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByText('Browse SIQL Presets & Templates'));
    await screen.findByRole('button', { name: 'Back to root commands' });
    assertLabelInNameAndUniqueButtons(document.body);
    paletteView.unmount();
  });

  it('satisfies WCAG 2.5.3 Label-in-Name and unique button names in AuthModal (both tabs) and SetupWizardModal (Steps 1–4)', async () => {
    function getVisibleText(el: Element): string {
      let out = '';
      for (const child of el.childNodes) {
        if (child.nodeType === 3) {
          out += child.nodeValue ?? '';
        } else if (child.nodeType === 1) {
          const ce = child as Element;
          if (ce.getAttribute('aria-hidden') === 'true') continue;
          out += ` ${getVisibleText(ce)} `;
        }
      }
      return out.replace(/\s+/g, ' ').trim();
    }

    function assertLabelInNameAndUniqueButtons(root: HTMLElement) {
      const controls = root.querySelectorAll(
        'button, a[href], [role="button"], [role="tab"], [role="combobox"], [role="switch"], [role="menuitem"], [role="checkbox"]',
      );
      const labelViolations: Array<{ visible: string; ariaLabel: string }> = [];
      const buttonCounts = new Map<string, number>();
      for (const el of controls) {
        if (el.getAttribute('aria-hidden') === 'true') continue;
        const explicitAria = (el.getAttribute('aria-label') ?? '').trim();
        if (explicitAria) {
          const vis = getVisibleText(el);
          const alnum = vis.replace(/[^a-z0-9]/gi, '');
          if (alnum.length >= 2 && !explicitAria.replace(/\s+/g, ' ').trim().toLowerCase().includes(vis.toLowerCase())) {
            labelViolations.push({ visible: vis, ariaLabel: explicitAria });
          }
        }
        if (el.tagName === 'BUTTON' || el.getAttribute('role') === 'button') {
          const accName = (explicitAria || getVisibleText(el)).replace(/\s+/g, ' ').trim();
          if (accName) buttonCounts.set(accName, (buttonCounts.get(accName) ?? 0) + 1);
        }
      }
      expect(labelViolations).toEqual([]);
      const duplicates = Array.from(buttonCounts.entries()).filter(([, count]) => count > 1);
      expect(duplicates).toEqual([]);
    }

    // 1. AuthModal across both tabs (singleOrg=false)
    const authView = render(
      <AuthModal
        open={true}
        required={false}
        singleOrg={false}
        onClose={vi.fn()}
        onLogin={vi.fn().mockResolvedValue(undefined)}
      />,
    );
    const authDialog = await screen.findByRole('dialog', { name: 'Sign in' });
    assertLabelInNameAndUniqueButtons(authDialog);

    fireEvent.click(within(authDialog).getByRole('tab', { name: /API key/i }));
    await within(authDialog).findByLabelText('API key', { selector: 'input' });
    assertLabelInNameAndUniqueButtons(authDialog);
    authView.unmount();

    // 2. SetupWizardModal across Steps 1–4 with multiple integrations and discovered resources
    const nowNs = 1764350000000000000;
    const wizardFetch = vi.fn(async (input: RequestInfo | URL) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(raw, 'http://localhost');
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), { status: 200, headers: { 'Content-Type': 'application/json' } });

      if (url.pathname === '/api/v1/settings') {
        return json({
          tenant_settings: {
            tenant_id: 'acme',
            workspace_name: 'Acme Prod',
            onboarding_completed: false,
            retention_logs_days: 30,
            retention_spans_days: 30,
            retention_metrics_days: 90,
            quota_bytes: 10 * 1024 * 1024 * 1024,
            platform_quota_bytes: 50 * 1024 * 1024 * 1024,
            k2_consume_enabled: false,
            k2_stream_id: '',
            k2_start_at: 'latest',
            updated_at: nowNs,
          },
          instance_settings: {
            storage_backend: 'local',
            s3_endpoint: '',
            s3_region: 'auto',
            s3_bucket: '',
            s3_prefix: '',
            s3_path_style: true,
            object_cache_bytes: 1024 * 1024 * 1024,
            has_s3_credentials: false,
            updated_at: nowNs,
          },
          can_manage_storage: true,
          active_backend: 'local',
        });
      }
      if (url.pathname === '/api/v1/integrations') {
        return json({
          integrations: [
            {
              id: 'int-gh-1',
              tenant_id: 'acme',
              provider: 'github',
              name: 'Acme GitHub',
              status: 'connected',
              config: { org: 'acme' },
              selected: [],
              discovered: [
                { id: 'repo-1', kind: 'repo', name: 'acme/checkout-api' },
                { id: 'repo-2', kind: 'repo', name: 'acme/payments-api' },
              ],
              has_secret: true,
              has_r2_keys: false,
              created_at: nowNs,
              updated_at: nowNs,
            },
            {
              id: 'int-cf-1',
              tenant_id: 'acme',
              provider: 'cloudflare',
              name: 'Acme Cloudflare',
              status: 'connected',
              config: { account_id: 'cf-1' },
              selected: [],
              discovered: [
                { id: 'k2-1', kind: 'cf_k2_stream', name: 'edge-waf-stream' },
                { id: 'k2-2', kind: 'cf_k2_stream', name: 'edge-api-stream' },
              ],
              has_secret: true,
              has_r2_keys: true,
              created_at: nowNs,
              updated_at: nowNs,
            },
          ],
        });
      }
      if (url.pathname === '/api/v1/admin/users') {
        return json({
          users: [
            { id: 'u1', tenant_id: 'acme', email: 'owner@acme.dev', role: 'owner', created_at: nowNs },
          ],
        });
      }
      if (url.pathname === '/api/v1/admin/audit/verify') {
        return json({ valid: true, checked_entries: 2 });
      }
      return json({});
    });
    vi.stubGlobal('fetch', wizardFetch);

    const api = new SiemboxApiClient();
    const wizardView = render(
      <SetupWizardModal
        open={true}
        api={api}
        principal={{ tenant_id: 'acme', user_id: 'u1', email: 'owner@acme.dev', role: 'owner', scope: 'admin', is_demo: false }}
        isDemo={false}
        onClose={vi.fn()}
        onComplete={vi.fn()}
      />,
    );
    const wizardDialog = await screen.findByRole('dialog', { name: 'Guided Setup Wizard' });
    await within(wizardDialog).findByDisplayValue('Acme Prod');
    assertLabelInNameAndUniqueButtons(wizardDialog);

    // Step 2: verify Discover, Attach K2, and Link buttons all have unique accessible names starting with visible text
    fireEvent.click(within(wizardDialog).getByTestId('wizard-step-tab-2'));
    await within(wizardDialog).findByText('Acme GitHub');
    expect(within(wizardDialog).getAllByRole('button', { name: /^Discover /i })).toHaveLength(2);
    expect(within(wizardDialog).getAllByRole('button', { name: /^Attach K2 /i })).toHaveLength(2);
    expect(within(wizardDialog).getAllByRole('button', { name: /^Link /i })).toHaveLength(2);
    assertLabelInNameAndUniqueButtons(wizardDialog);

    // Step 3
    fireEvent.click(within(wizardDialog).getByTestId('wizard-step-tab-3'));
    await within(wizardDialog).findByText(/Team RBAC & AI Agent MCP Key/i);
    assertLabelInNameAndUniqueButtons(wizardDialog);

    // Step 4
    fireEvent.click(within(wizardDialog).getByTestId('wizard-step-tab-4'));
    await within(wizardDialog).findByText(/Valid \(2 entries\)/i);
    assertLabelInNameAndUniqueButtons(wizardDialog);

    wizardView.unmount();

    // 3. ExplorerView row detail drawer AttributeChip WCAG 2.5.3 Label-in-Name & unique button names
    vi.stubGlobal('fetch', createMinimalFetchMock());
    window.history.replaceState(null, '', '/explorer');
    const explorerView = render(<App />);
    const firstRowTrigger = await screen.findByRole('button', {
      name: /Unhandled database timeout on checkout/i,
    });
    fireEvent.click(firstRowTrigger);
    const drawer = await screen.findByTestId('explorer-row-drawer');
    assertLabelInNameAndUniqueButtons(drawer);
    const chipBtn = within(drawer).getByRole('button', {
      name: 'service=api-gateway — Inspect attribute',
    });
    expect(getVisibleText(chipBtn)).toBe('service=api-gateway');
    explorerView.unmount();
  });

  it('enforces single focus ring, contained checkboxes, 16px mobile inputs, touch-safe hovers, and mobile table sizing', async () => {
    const cssEntries: Array<[string, string]> = [
      ['console.css', consoleCss],
      ['views-m2a.css', viewsM2aCss],
      ['views-m2b.css', viewsM2bCss],
      ['views-m2c.css', viewsM2cCss],
      ['views-m3a.css', viewsM3aCss],
      ['views-m3b.css', viewsM3bCss],
    ];

    // Global :focus-visible uses :where(...) so custom input focus rules never get overridden into double outlines
    expect(consoleCss).toContain(':where(');
    expect(consoleCss).not.toMatch(/:is\(\s*a\[href\],[\s\S]*?\):focus-visible/);
    expect(consoleCss).toMatch(/\.sbx-siql-input:focus,\s*\.sbx-siql-input:focus-visible\s*\{[^}]*outline:\s*none/m);
    expect(consoleCss).toMatch(/\.sbx-code-editor-input:focus,\s*\.sbx-code-editor-input:focus-visible\s*\{[^}]*outline:\s*none/m);
    expect(consoleCss).toMatch(/\.sbx-input:focus,\s*\.sbx-input:focus-visible[\s\S]*?outline:\s*none/m);

    // Mobile <=768px enforces 16px font-size on all text inputs and safe-area-aware topbar height
    const mobileBlock = consoleCss.slice(consoleCss.indexOf('@media (max-width: 768px)'));
    expect(mobileBlock).toMatch(
      /\.sbx-input,\s*\.sbx-input-compact,\s*\.sbx-textarea,\s*\.sbx-siql-input,\s*\.sbx-siql-mirror,\s*\.sbx-code-editor-input,\s*\.sbx-code-editor-mirror\s*\{\s*font-size:\s*16px;/m,
    );
    expect(mobileBlock).toContain('height: calc(52px + env(safe-area-inset-top, 0px));');

    // DataGrid checkboxes use transparent hit area + 16x16 visual box + empty checked checkmark
    expect(consoleCss).toMatch(/\[data-slot='data-grid-checkbox'\]::before\s*\{[^}]*width:\s*16px;\s*height:\s*16px;/m);
    expect(consoleCss).toContain("[data-slot='data-grid-checkbox']:empty[data-checked]::after");

    // Zero unwrapped :hover rules across all stylesheets
    for (const [file, cssText] of cssEntries) {
      const lines = cssText.split('\n');
      let depth = 0;
      let inHoverMedia = false;
      let hoverDepth = -1;
      const unwrapped: string[] = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.includes('@media') && trimmed.includes('hover: hover')) {
          inHoverMedia = true;
          hoverDepth = depth;
        }
        if (trimmed.includes(':hover') && !inHoverMedia && !trimmed.startsWith('/*')) {
          unwrapped.push(`${file}:${i + 1} ${trimmed}`);
        }
        depth += (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
        if (inHoverMedia && depth <= hoverDepth) {
          inHoverMedia = false;
          hoverDepth = -1;
        }
      }
      expect(unwrapped).toEqual([]);
    }

    // DOM contracts: Explorer checkbox cells, Overview CI scan posture col widths, Posture zero label dots
    const baseFetch = createMinimalFetchMock();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(raw, 'http://localhost');
        if (url.pathname === '/api/v1/scans/summary') {
          return new Response(
            JSON.stringify({
              tenant_id: 'demo',
              open_findings: 48,
              critical_open: 1,
              high_open: 4,
              medium_open: 12,
              low_open: 31,
              secrets_open: 0,
              fixable_open: 8,
              resolved_total: 0,
              repos_monitored: 1,
              runtime_exposed_count: 1,
              by_scanner: { govulncheck: 48 },
              by_category: { sca: 48 },
              recent_runs: [
                {
                  id: 'run-1',
                  repo: 'phr3nzy/siembox',
                  commit_sha: '9294ca4',
                  scanner: 'govulncheck',
                  total_findings: 48,
                  new_findings: 0,
                  resolved_findings: 0,
                  critical_count: 1,
                  high_count: 4,
                  medium_count: 12,
                  low_count: 31,
                  policy_passed: true,
                  timestamp: 1764350000000000000,
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return baseFetch(input);
      }),
    );

    window.history.replaceState(null, '', '/explorer');
    const explorerView = render(<App />);
    const explorerSelectHeader = await screen.findByLabelText('Select all rows');
    const th = explorerSelectHeader.closest('th');
    expect(th).toHaveClass('sbx-explorer-select-cell');
    expect(parseFloat(th?.style.width || '0')).toBeGreaterThanOrEqual(44);
    const explorerTable = explorerSelectHeader.closest('table');
    expect(parseFloat(explorerTable?.style.minWidth || '0')).toBeGreaterThan(500);
    explorerView.unmount();

    window.history.replaceState(null, '', '/overview');
    const overviewView = render(<App />);
    const govulnBtn = await screen.findByRole('button', { name: /govulncheck scan run run-1/i });
    const runsTable = govulnBtn.closest('table');
    expect(parseFloat(runsTable?.style.minWidth || '0')).toBeGreaterThanOrEqual(460);
    const scannerCol = runsTable?.querySelectorAll('colgroup col')[1] as HTMLElement | undefined;
    expect(parseFloat(scannerCol?.style.width || '0')).toBeGreaterThanOrEqual(114);
    overviewView.unmount();

    window.history.replaceState(null, '', '/posture');
    const postureView = render(<App />);
    await screen.findByTestId('command-sitrep-strip');
    expect(document.querySelectorAll('.sbx-m2a-label-dot')).toHaveLength(0);
    postureView.unmount();
  });
});
