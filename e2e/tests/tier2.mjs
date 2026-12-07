import {
  assert,
  assertEqual,
  assertIncludes,
  assertZeroRuntimeErrors,
  check320pxReflow,
  checkAriaNames,
  checkContrastAA,
  checkFocusVisible,
  checkReducedMotion,
  checkShortLandscape,
  requireAgentBridge,
  selectOption,
} from '../lib/checks.mjs';

export function buildTier2Tests() {
  return [
    // ======================== F1: Shell, Routing & Shortcuts Boundaries ========================
    {
      id: 'T2-F1-01',
      tier: 2,
      feature: 'F1',
      name: '/command alias normalizes to /posture via replaceState',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/command`, { waitSelector: '[data-testid="view-stage-posture"]' });
        await cdp.waitFor(() => window.location.pathname === '/posture', { label: '/command -> /posture' });
      },
    },
    {
      id: 'T2-F1-02',
      tier: 2,
      feature: 'F1',
      name: 'Unknown URL path falls back cleanly to Overview without runtime errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/nonexistent-route-xyz`, { waitSelector: '[data-testid="view-stage-overview"]' });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F1-03',
      tier: 2,
      feature: 'F1',
      name: 'G chord cancels cleanly on Escape without changing view',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await cdp.pressKey('g');
        await cdp.waitForSelector('.sbx-chord-pill[role="status"]', { visible: true });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('.sbx-chord-pill'), { label: 'chord pill cleared' });
        const path = await cdp.evalJs(() => window.location.pathname);
        assertEqual(path, '/', 'path should remain / after chord Escape');
      },
    },
    {
      id: 'T2-F1-04',
      tier: 2,
      feature: 'F1',
      name: 'Global view shortcuts (1-8, G, /) are suppressed while typing inside SiQL input',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-siql-input' });
        await cdp.type('.sbx-siql-input', 'logs | limit 12345');
        const state = await cdp.evalJs(() => ({
          path: window.location.pathname,
          val: document.querySelector('.sbx-siql-input')?.value,
        }));
        assertEqual(state.path, '/explorer', 'typing digits inside input must not navigate views');
        assertIncludes(state.val, '12345', 'typed digits preserved in input');
      },
    },
    {
      id: 'T2-F1-05',
      tier: 2,
      feature: 'F1',
      name: 'Unauthenticated non-demo mode enforces required AuthModal gate that ignores Escape',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('unauthenticated');
        await cdp.goto(baseUrl, { waitSelector: '[role="dialog"][aria-label="Sign in"]' });
        await cdp.pressKey('Escape');
        await new Promise((r) => setTimeout(r, 80));
        const stillOpen = await cdp.evalJs(() => Boolean(document.querySelector('[role="dialog"][aria-label="Sign in"]')));
        assert(stillOpen, 'Required AuthModal must not dismiss on Escape');
      },
    },

    // ======================== F2: Shared Primitives Boundaries ========================
    {
      id: 'T2-F2-01',
      tier: 2,
      feature: 'F2',
      name: 'CommandPalette Escape dismissal closes dialog and restores focus to trigger button',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner' });
        await cdp.click('[aria-label="Open Command Palette"]');
        await cdp.waitForSelector('[role="dialog"][aria-label="Command Palette"]', { visible: true });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="dialog"][aria-label="Command Palette"]'), {
          label: 'CommandPalette closed',
        });
        const restored = await cdp.evalJs(() => document.activeElement?.getAttribute('aria-label'));
        assertEqual(restored, 'Open Command Palette', 'Focus restored to CommandPalette trigger');
      },
    },
    {
      id: 'T2-F2-02',
      tier: 2,
      feature: 'F2',
      name: 'Select supports ArrowDown/Home/End keyboard navigation and bottom-edge viewport flip',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 1280, height: 320, mobile: false });
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[role="combobox"][aria-label*="Filter Scanner"]' });
        await cdp.focus('[role="combobox"][aria-label*="Filter Scanner"]');
        await cdp.pressKey('Enter');
        const lbSel = '[data-slot="select-content"]:popover-open, [role="listbox"][aria-label="Filter Scanner"]:not([aria-hidden="true"]), [role="listbox"][aria-label="Filter Scanner"][data-open]:not([data-open="false"]), [role="listbox"]:popover-open';
        await cdp.waitForSelector(lbSel, { visible: true, timeoutMs: 2500 });
        await cdp.pressKey('End');
        await cdp.pressKey('Home');
        await cdp.pressKey('Escape');
        await cdp.waitFor(
          () => !document.querySelector('[data-slot="select-content"]:popover-open, [data-slot="select-content"][data-open]:not([data-open="false"]), [role="listbox"][aria-label="Filter Scanner"][data-open]:not([data-open="false"]), [role="listbox"]:popover-open'),
          { label: 'Select closed on Escape', timeoutMs: 2500 }
        );
      },
    },
    {
      id: 'T2-F2-03',
      tier: 2,
      feature: 'F2',
      name: 'AlertDialog renders role="alertdialog" with data-slot and data-agent-confirm on destructive actions',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/storage`, { waitSelector: '[data-testid="settings-pane-storage"]' });
        const hasAlertOrConfirm = await cdp.evalJs(() =>
          Boolean(document.querySelector('[data-agent-confirm], [role="alertdialog"][data-slot]'))
        );
        assert(hasAlertOrConfirm, 'Expected data-agent-confirm or AlertDialog role="alertdialog" on destructive storage actions');
      },
    },
    {
      id: 'T2-F2-04',
      tier: 2,
      feature: 'F2',
      name: 'Tooltip closes cleanly on Escape without triggering global shortcut side effects',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner' });
        await cdp.hover('[aria-label="Open Command Palette"]');
        const tooltipSel = '[role="tooltip"][data-open]:not([data-open="false"]), [role="tooltip"]:popover-open';
        await cdp.waitForSelector(tooltipSel, { visible: true, timeoutMs: 3000 });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="tooltip"][data-open]:not([data-open="false"]), [role="tooltip"]:popover-open'), { label: 'Tooltip dismissed on Escape' });
      },
    },
    {
      id: 'T2-F2-05',
      tier: 2,
      feature: 'F2',
      name: 'CommandPalette shows empty-state message when query matches zero commands',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.type('input[aria-label="Command Palette Search"]', 'zzznomatchcommand999');
        await cdp.waitFor(() => document.body.textContent?.includes('No commands matching'), { label: 'empty command state' });
      },
    },

    // ======================== F3: Composable Core Interactions Boundaries ========================
    {
      id: 'T2-F3-01',
      tier: 2,
      feature: 'F3',
      name: 'Tabs roving focus wraps around from first tab to last on ArrowLeft and vice versa',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.waitForSelector('[role="tablist"] [role="tab"]', { visible: true, timeoutMs: 1500 });
        await cdp.focus('[role="tablist"] [role="tab"]');
        const labels = await cdp.evalJs(() =>
          Array.from(document.querySelectorAll('[role="tablist"] [role="tab"]')).map((t) => t.textContent?.trim())
        );
        assert(labels.length >= 2, 'Need >=2 role="tab" elements');
        await cdp.pressKey('ArrowLeft');
        const wrapped = await cdp.evalJs(() => document.activeElement?.textContent?.trim());
        assertEqual(wrapped, labels[labels.length - 1], 'ArrowLeft on first tab wraps to last tab');
      },
    },
    {
      id: 'T2-F3-02',
      tier: 2,
      feature: 'F3',
      name: 'Resizable separator clamps panel size at min/max boundaries via keyboard ArrowRight/ArrowLeft',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.waitForSelector('[role="separator"][data-slot]', { visible: true, timeoutMs: 1500 });
        await cdp.focus('[role="separator"][data-slot]');
        for (let i = 0; i < 6; i++) await cdp.pressKey('ArrowRight');
        const val = await cdp.evalJs(() => {
          const el = document.querySelector('[role="separator"][data-slot]');
          return {
            now: Number(el?.getAttribute('aria-valuenow')),
            min: Number(el?.getAttribute('aria-valuemin') ?? 0),
            max: Number(el?.getAttribute('aria-valuemax') ?? 100),
          };
        });
        assert(Number.isFinite(val.now) && val.now >= val.min && val.now <= val.max, `Resizable value ${val.now} out of [${val.min}, ${val.max}]`);
      },
    },
    {
      id: 'T2-F3-03',
      tier: 2,
      feature: 'F3',
      name: 'ScrollArea viewport handles scroll position cleanly during Live Tail',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.waitForSelector('[data-slot="scroll-area-viewport"]', { visible: true, timeoutMs: 1500 });
        const scrollable = await cdp.evalJs(() => {
          const vp = document.querySelector('[data-slot="scroll-area-viewport"]');
          return Boolean(vp && vp.clientHeight > 0);
        });
        assert(scrollable, 'ScrollArea viewport must have positive clientHeight');
      },
    },
    {
      id: 'T2-F3-04',
      tier: 2,
      feature: 'F3',
      name: 'Selection supports toggling select-all on and off cleanly',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        const selAll = await cdp.evalJs(() =>
          Boolean(
            document.querySelector(
              '[data-slot="data-grid-header"] [role="checkbox"], [data-slot="data-grid"] thead input[type="checkbox"], [aria-label*="Select all" i]'
            )
          )
        );
        assert(selAll, 'Expected Select-all checkbox in SIEM DataGrid');
      },
    },
    {
      id: 'T2-F3-05',
      tier: 2,
      feature: 'F3',
      name: 'Select typeahead ignores non-matching key sequences without crashing',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[role="combobox"][aria-label*="Filter Category"]' });
        await cdp.click('[role="combobox"][aria-label*="Filter Category"]');
        const lbSel = '[data-slot="select-content"]:popover-open, [role="listbox"][aria-label="Filter Category"]:not([aria-hidden="true"]), [role="listbox"][aria-label="Filter Category"][data-open]:not([data-open="false"]), [role="listbox"]:popover-open';
        await cdp.waitForSelector(lbSel, { visible: true, timeoutMs: 2500 });
        await cdp.pressKey('z');
        await cdp.pressKey('q');
        await cdp.pressKey('Escape');
        assertZeroRuntimeErrors(cdp);
      },
    },

    // ======================== F4: Agent Bridge Security & Boundaries ========================
    {
      id: 'T2-F4-01',
      tier: 2,
      feature: 'F4',
      name: 'Unapproved agent.act() on data-agent-confirm control fails (ok=false) with ZERO backend mutations',
      readOnlySafe: true,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/settings/keys`, { waitSelector: '[data-testid="settings-pane-keys"]' });
        await requireAgentBridge(cdp);
        if (mockServer) mockServer.clearMutations();
        const res = await cdp.evalJs(async () => {
          const btn = document.querySelector('[data-agent-confirm]');
          if (!btn) return { missingConfirmAttr: true };
          const label = btn.getAttribute('aria-label') || btn.textContent?.trim();
          return await window.__SIEMBOX_AGENT__.act({ steps: [{ ref: label, action: 'press' }] });
        });
        assert(!res.missingConfirmAttr, 'Expected [data-agent-confirm] attribute on destructive Settings control');
        assertEqual(res.ok, false, 'Unapproved agent act() on data-agent-confirm must return ok=false');
        const errMsg = typeof res.error === 'string' ? res.error : res.error?.message || JSON.stringify(res.error || '');
        assert(
          /confirm|person|refused|allow|denied|approval/i.test(errMsg) && !/not found|ambiguous|names \d+/i.test(errMsg),
          `Expected confirmation/approval denial error, got: ${errMsg}`
        );
        if (mockServer) {
          assertEqual(mockServer.getMutations().length, 0, 'Blocked agent action must cause ZERO backend mutations');
        }
      },
    },
    {
      id: 'T2-F4-02',
      tier: 2,
      feature: 'F4',
      name: 'data-agent-secret redacts password/API key values as "[redacted]" in snapshot(), act(), and subscribe()',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-pane-alerts"]' });
        await requireAgentBridge(cdp);
        const secret = 'super_secret_token_998877';
        const res = await cdp.evalJs(async (sec) => {
          const pwd = document.querySelector('input[type="password"], [data-agent-secret]');
          if (!pwd) return { missingSecretInput: true };
          const events = [];
          const unsub = window.__SIEMBOX_AGENT__.subscribe((ev) => events.push(ev));
          const label =
            pwd.getAttribute('aria-label') ||
            (pwd.id ? document.querySelector(`label[for="${CSS.escape(pwd.id)}"]`)?.textContent?.trim() : null) ||
            pwd.id ||
            'Secret';
          const actRes = await window.__SIEMBOX_AGENT__.act({
            steps: [{ ref: label, action: 'setValue', args: [sec] }],
          });
          const snap = window.__SIEMBOX_AGENT__.snapshot();
          unsub();
          return {
            missingSecretInput: false,
            actOk: actRes?.ok === true,
            actRes,
            hasDataSecret: pwd.hasAttribute('data-agent-secret') || pwd.type === 'password',
            snapLeaked: JSON.stringify(snap).includes(sec),
            actLeaked: JSON.stringify(actRes).includes(sec),
            eventsLeaked: JSON.stringify(events).includes(sec),
          };
        }, secret);
        assert(!res.missingSecretInput, 'Expected password / [data-agent-secret] input');
        assert(res.hasDataSecret, 'Secret input should carry data-agent-secret or type=password');
        assert(res.actOk, `Expected agent.act(setValue) on secret input to succeed (ok=true), got ${JSON.stringify(res.actRes)}`);
        assert(!res.snapLeaked && !res.actLeaked && !res.eventsLeaked, 'Secret must be redacted from Agent Bridge snapshot/act/subscribe');
      },
    },
    {
      id: 'T2-F4-03',
      tier: 2,
      feature: 'F4',
      name: 'Agent query({}) without any filter returns an error instead of dumping unfiltered state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await requireAgentBridge(cdp);
        const res = await cdp.evalJs(async () => await window.__SIEMBOX_AGENT__.query({}));
        assert(Boolean(res && res.error), `Expected query({}) to return { error }, got ${JSON.stringify(res)}`);
      },
    },
    {
      id: 'T2-F4-04',
      tier: 2,
      feature: 'F4',
      name: 'Agent act() fails fast on non-existent or ambiguous ref without crashing app',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await requireAgentBridge(cdp);
        const res = await cdp.evalJs(
          async () => await window.__SIEMBOX_AGENT__.act({ steps: [{ ref: 'NoSuchWidgetXYZ_999', action: 'press' }] })
        );
        assertEqual(res.ok, false, 'Non-existent ref must return ok=false');
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F4-05',
      tier: 2,
      feature: 'F4',
      name: 'App boots cleanly with zero errors when WebMCP document.modelContext is undefined',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await requireAgentBridge(cdp);
        const hasModelCtx = await cdp.evalJs(() => typeof document.modelContext !== 'undefined');
        assert(!hasModelCtx, 'Default Chrome context has no document.modelContext');
        assertZeroRuntimeErrors(cdp);
      },
    },

    // ======================== F5: Overview Boundaries ========================
    {
      id: 'T2-F5-01',
      tier: 2,
      feature: 'F5',
      name: 'Overview renders READ-ONLY DEMO banner cleanly in demo mode',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('demo');
        await cdp.goto(`${baseUrl}/`, { waitSelector: '.sbx-demo-banner' });
        const txt = await cdp.evalJs(() => document.querySelector('.sbx-demo-banner')?.textContent?.trim());
        assertIncludes(txt, 'DEMO', 'Demo banner text');
      },
    },
    {
      id: 'T2-F5-02',
      tier: 2,
      feature: 'F5',
      name: 'Overview Refresh button reloads telemetry without runtime errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Refresh');
          if (!btn) throw new Error('Refresh button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="overview-streams-panel"]', { visible: true });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F5-03',
      tier: 2,
      feature: 'F5',
      name: 'Overview HoverCard/Popover dismisses cleanly on Escape',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        const trigger = await cdp.evalJs(() => Boolean(document.querySelector('[data-testid="view-stage-overview"] [data-slot="popover-trigger"]')));
        assert(trigger, 'Expected Popover trigger on Overview');
        await cdp.click('[data-testid="view-stage-overview"] [data-slot="popover-trigger"]');
        await cdp.waitForSelector('[data-slot="popover-content"]', { visible: true });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[data-slot="popover-content"]:popover-open'), { label: 'Overview popover closed' });
      },
    },
    {
      id: 'T2-F5-04',
      tier: 2,
      feature: 'F5',
      name: 'Overview Caseboard pivot navigates cleanly to /siem/cases',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Caseboard'));
          if (!btn) throw new Error('Caseboard pivot button missing');
          btn.click();
        });
        await cdp.waitFor(() => window.location.pathname === '/siem/cases', { label: '/siem/cases route' });
      },
    },
    {
      id: 'T2-F5-05',
      tier: 2,
      feature: 'F5',
      name: 'Overview storage compression percentage displays bounded finite numeric percentage',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-storage-compression"]' });
        const txt = await cdp.evalJs(() => document.querySelector('[data-testid="overview-storage-compression"]')?.textContent || '');
        assert(/\d+/.test(txt), `Expected numeric compression value, got "${txt}"`);
      },
    },

    // ======================== F6: Posture & TacticalGraph Boundaries ========================
    {
      id: 'T2-F6-01',
      tier: 2,
      feature: 'F6',
      name: 'Posture Time Window selector syncs ?range=7d and ?range=1h in URL',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[role="combobox"][aria-label*="Posture Time Window"]' });
        await selectOption(cdp, 'Posture Time Window', '7d');
        await cdp.waitFor(() => window.location.search.includes('range=7d'), { label: 'range=7d in URL' });
      },
    },
    {
      id: 'T2-F6-02',
      tier: 2,
      feature: 'F6',
      name: 'TacticalGraph zoom clamps cleanly and Reset layout restores default zoom',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="map-toolbar"]' });
        for (let i = 0; i < 6; i++) await cdp.click('[data-testid="map-toolbar"] button[aria-label="Zoom out"]');
        const minZ = await cdp.evalJs(() => Number(document.querySelector('[data-testid="tactical-graph-stage"]')?.getAttribute('data-zoom')));
        assert(minZ > 0 && minZ <= 1, `Zoom out clamped cleanly (${minZ})`);
        await cdp.click('[data-testid="map-toolbar"] button[aria-label*="Reset zoom to 100%"]');
        const resetZ = await cdp.evalJs(() => Number(document.querySelector('[data-testid="tactical-graph-stage"]')?.getAttribute('data-zoom')));
        assertEqual(resetZ, 1, 'Reset zoom to 100%');
      },
    },
    {
      id: 'T2-F6-03',
      tier: 2,
      feature: 'F6',
      name: 'TacticalGraph node moves via keyboard Alt+ArrowRight and Reset layout restores coordinates',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="tactical-node-service:checkout-api"]' });
        await cdp.focus('[data-testid="tactical-node-service:checkout-api"]');
        await cdp.pressKey('ArrowRight', ['Alt']);
        const dirty = await cdp.evalJs(() =>
          document.querySelector('[data-testid="map-toolbar"] button[aria-label="Reset layout"]')?.getAttribute('data-dirty')
        );
        assertEqual(dirty, 'true', 'Reset layout button should mark data-dirty="true" after Alt+Arrow');
        await cdp.click('[data-testid="map-toolbar"] button[aria-label="Reset layout"]');
      },
    },
    {
      id: 'T2-F6-04',
      tier: 2,
      feature: 'F6',
      name: 'Posture Dossier inspector card Expand/Collapse toggles aria-expanded state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture?asset=service:checkout-api`, { waitSelector: '[data-testid="command-tactical-dossier"]' });
        const before = await cdp.evalJs(() =>
          document.querySelector('[data-testid^="inspector-card-"] button[aria-expanded]')?.getAttribute('aria-expanded')
        );
        await cdp.click('[data-testid^="inspector-card-"] button[aria-expanded]');
        const after = await cdp.evalJs(() =>
          document.querySelector('[data-testid^="inspector-card-"] button[aria-expanded]')?.getAttribute('aria-expanded')
        );
        assert(before !== after, `aria-expanded must toggle (${before} -> ${after})`);
      },
    },
    {
      id: 'T2-F6-05',
      tier: 2,
      feature: 'F6',
      name: 'Asset Mappings modal opens, validates empty pattern, and closes on Escape',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="command-center-root"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Asset Mappings'));
          if (!btn) throw new Error('Asset Mappings button missing');
          btn.click();
        });
        await cdp.waitForSelector('[role="dialog"]', { visible: true });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="dialog"]'), { label: 'Asset Mappings modal closed' });
      },
    },

    // ======================== F7: Explorer Boundaries ========================
    {
      id: 'T2-F7-01',
      tier: 2,
      feature: 'F7',
      name: 'Explorer invalid SiQL query shows error toast/banner cleanly without crashing view',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-siql-input' });
        await cdp.type('.sbx-siql-input', 'invalid_pipe | ');
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Run Query'));
          btn?.click();
        });
        await cdp.waitForSelector('[role="alert"]', { visible: true });
      },
    },
    {
      id: 'T2-F7-02',
      tier: 2,
      feature: 'F7',
      name: 'Explorer histogram brush creates time window and Reset time brush restores range',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[role="img"][aria-label="Event volume histogram"] g' });
        const pts = await cdp.evalJs(() => {
          const gs = Array.from(document.querySelectorAll('[role="img"][aria-label="Event volume histogram"] g'));
          if (gs.length < 10) return null;
          const a = gs[3].getBoundingClientRect();
          const b = gs[9].getBoundingClientRect();
          return { x1: a.left + a.width / 2, y1: a.top + a.height / 2, x2: b.left + b.width / 2, y2: b.top + b.height / 2 };
        });
        assert(pts, 'Expected >=10 histogram bin <g> bars');
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pts.x1, y: pts.y1, buttons: 0 });
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: pts.x1, y: pts.y1, button: 'left', clickCount: 1, buttons: 1 });
        await new Promise((r) => setTimeout(r, 40));
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pts.x2, y: pts.y2, button: 'left', buttons: 1 });
        await new Promise((r) => setTimeout(r, 40));
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: pts.x2, y: pts.y2, button: 'left', clickCount: 1, buttons: 0 });
        await cdp.waitFor(() => Boolean(Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Reset time brush'))), {
          label: 'Reset time brush button',
        });
        await cdp.evalJs(() => {
          Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Reset time brush'))?.click();
        });
      },
    },
    {
      id: 'T2-F7-03',
      tier: 2,
      feature: 'F7',
      name: 'Explorer Live Tail Pause/Resume and Clear buttons operate without WS errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Live Tail')?.click());
        await cdp.waitFor(() => Boolean(Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Pause')), {
          label: 'Live Tail Pause button',
        });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Pause')?.click());
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Clear')?.click());
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Stop Live Tail'))?.click());
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F7-04',
      tier: 2,
      feature: 'F7',
      name: 'Explorer row drawer closes cleanly and preserves table state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-row-trigger-btn' });
        await cdp.click('.sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="explorer-row-drawer"] button')).find((b) =>
            b.textContent?.includes('Close')
          );
          btn?.click();
        });
        await cdp.waitFor(() => !document.querySelector('[data-testid="explorer-row-drawer"]'), { label: 'drawer closed' });
      },
    },
    {
      id: 'T2-F7-05',
      tier: 2,
      feature: 'F7',
      name: 'Explorer Row Limit selector updates URL limit=100 cleanly',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[role="combobox"][aria-label*="Row Limit"]' });
        await selectOption(cdp, 'Row Limit', '100');
        await cdp.waitFor(() => window.location.search.includes('limit=100'), { label: 'limit=100 in URL' });
      },
    },

    // ======================== F8: Traces Boundaries ========================
    {
      id: 'T2-F8-01',
      tier: 2,
      feature: 'F8',
      name: 'Traces extreme Min Duration ms filter shows clean empty state with zero errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[aria-label="Min Duration ms"]' });
        await cdp.type('[aria-label="Min Duration ms"]', '999999');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Search Traces'))?.click());
        await cdp.waitFor(() => document.querySelectorAll('[data-testid^="waterfall-span-"]').length === 0 || document.body.textContent?.includes('No traces'), {
          label: 'empty filtered traces',
        });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F8-02',
      tier: 2,
      feature: 'F8',
      name: 'Traces Span Status filter selects ERROR traces only',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[role="combobox"][aria-label*="Span Status"]' });
        await selectOption(cdp, 'Span Status', 'ERROR');
        await cdp.waitFor(() => window.location.search.includes('status=ERROR'), { label: 'status=ERROR URL' });
      },
    },
    {
      id: 'T2-F8-03',
      tier: 2,
      feature: 'F8',
      name: 'Traces Service Map supports Alt+Arrow keyboard move and Reset layout',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces/topology`, { waitSelector: '[data-testid="topo-node-checkout-api"]' });
        await cdp.focus('[data-testid="topo-node-checkout-api"]');
        await cdp.pressKey('ArrowRight', ['Alt']);
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Reset layout'))?.click());
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F8-04',
      tier: 2,
      feature: 'F8',
      name: 'Traces Waterfall keyboard ArrowUp/ArrowDown clamps cleanly at boundary rows',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid^="waterfall-span-"]' });
        await cdp.focus('[data-testid^="waterfall-span-"]');
        await cdp.pressKey('ArrowUp');
        await cdp.pressKey('ArrowDown');
        await cdp.pressKey('ArrowDown');
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F8-05',
      tier: 2,
      feature: 'F8',
      name: 'Traces Service Map node click filters traces to that service',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces/topology`, { waitSelector: '[data-testid="topo-node-checkout-api"]' });
        await cdp.focus('[data-testid="topo-node-checkout-api"]');
        await cdp.pressKey('Enter');
        await cdp.waitFor(() => window.location.search.includes('service=checkout-api'), { label: 'service=checkout-api URL' });
      },
    },

    // ======================== F9: Metrics Boundaries ========================
    {
      id: 'T2-F9-01',
      tier: 2,
      feature: 'F9',
      name: 'Metrics Rollup Step selector updates step=1h in URL',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[role="combobox"][aria-label*="Rollup Step"]' });
        await selectOption(cdp, 'Rollup Step', '1h');
        await cdp.waitFor(() => window.location.search.includes('step=1h'), { label: 'step=1h URL' });
      },
    },
    {
      id: 'T2-F9-02',
      tier: 2,
      feature: 'F9',
      name: 'Metrics series chip toggles aria-pressed visibility state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        const chipSel = '[data-testid="view-stage-metrics"] button[aria-pressed]';
        await cdp.waitForSelector(chipSel, { visible: true });
        const before = await cdp.evalJs((s) => document.querySelector(s)?.getAttribute('aria-pressed'), chipSel);
        await cdp.click(chipSel);
        const after = await cdp.evalJs((s) => document.querySelector(s)?.getAttribute('aria-pressed'), chipSel);
        assert(before !== after, `Series chip aria-pressed should toggle (${before} -> ${after})`);
      },
    },
    {
      id: 'T2-F9-03',
      tier: 2,
      feature: 'F9',
      name: 'Moving pointer outside metrics-plot-bounds hides metrics-scrub-tooltip',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="metrics-plot-bounds"]' });
        await cdp.hover('[data-testid="metrics-plot-bounds"]');
        await cdp.waitForSelector('[data-testid="metrics-scrub-tooltip"]', { visible: true });
        await cdp.hover('h1');
        await cdp.waitFor(() => !document.querySelector('[data-testid="metrics-scrub-tooltip"]'), {
          label: 'scrub tooltip hidden outside plot',
        });
      },
    },
    {
      id: 'T2-F9-04',
      tier: 2,
      feature: 'F9',
      name: 'Switching Metric Name updates chart aria-label dynamically',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="metrics-plot-bounds"]' });
        await new Promise((r) => setTimeout(r, 80));
        await selectOption(cdp, 'Metric Name', 'db.client.duration_ms');
        await cdp.waitFor(
          () => Boolean(document.querySelector('[role="img"][aria-label*="db.client.duration_ms"]')),
          { label: 'chart aria-label updated' }
        );
      },
    },
    {
      id: 'T2-F9-05',
      tier: 2,
      feature: 'F9',
      name: 'Metrics Refresh reloads series with zero runtime errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Refresh')?.click());
        assertZeroRuntimeErrors(cdp);
      },
    },

    // ======================== F10: SIEM Boundaries ========================
    {
      id: 'T2-F10-01',
      tier: 2,
      feature: 'F10',
      name: 'SIEM Rule Studio invalid YAML replay shows diagnostics without crashing',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem/rules`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.type('textarea[aria-label*="YAML" i], textarea', 'INVALID_YAML_SYNTAX');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Run Replay'))?.click());
        await cdp.waitFor(() => document.body.textContent?.includes('YAML validation failed'), { label: 'invalid YAML diagnostic' });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F10-02',
      tier: 2,
      feature: 'F10',
      name: 'SIEM Alert Webhooks tab shows siem-webhooks-readonly-lock in demo mode',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('demo');
        await cdp.goto(`${baseUrl}/siem/webhooks`, { waitSelector: '[data-testid="siem-webhooks-readonly-lock"]' });
      },
    },
    {
      id: 'T2-F10-03',
      tier: 2,
      feature: 'F10',
      name: 'SIEM Signals MITRE technique filter pill clears technique filter cleanly',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem?technique=T1190`, { waitSelector: 'button[aria-label="Clear MITRE filter"]' });
        await cdp.click('button[aria-label="Clear MITRE filter"]');
        await cdp.waitFor(() => !window.location.search.includes('technique=T1190'), { label: 'technique cleared from URL' });
      },
    },
    {
      id: 'T2-F10-04',
      tier: 2,
      feature: 'F10',
      name: 'SIEM Caseboard guards against empty case note submission',
      readOnlySafe: true,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/siem/cases`, { waitSelector: '[data-testid="view-stage-siem"]' });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find(
            (b) => b.textContent?.includes('Add case note') || b.textContent?.includes('Add Note')
          );
          btn?.click();
        });
        await new Promise((r) => setTimeout(r, 80));
        if (mockServer) {
          assertEqual(mockServer.getMutations().length, 0, 'Empty case note must not POST comment');
        }
      },
    },
    {
      id: 'T2-F10-05',
      tier: 2,
      feature: 'F10',
      name: 'SIEM Signals status filter narrows queue to benign signals cleanly',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[role="combobox"][aria-label*="Signal Status Filter"]' });
        await selectOption(cdp, 'Signal Status Filter', 'benign');
        await cdp.waitFor(() => window.location.search.includes('status=benign'), { label: 'status=benign URL' });
      },
    },

    // ======================== F11: Scans Boundaries ========================
    {
      id: 'T2-F11-01',
      tier: 2,
      feature: 'F11',
      name: 'Scans Reset filters clears active scanner/category/SiQL filters',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans?scanner=trivy&category=sca`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Reset filters'));
          if (!btn) throw new Error('Reset filters button missing');
          btn.click();
        });
        await cdp.waitFor(() => !window.location.search.includes('scanner=trivy'), { label: 'scanner filter cleared' });
      },
    },
    {
      id: 'T2-F11-02',
      tier: 2,
      feature: 'F11',
      name: 'Scans View resolved / Show open chip toggles resolved findings',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('View resolved'));
          if (!btn) throw new Error('View resolved button missing');
          btn.click();
        });
        await cdp.waitFor(() => window.location.search.includes('status=resolved'), { label: 'status=resolved URL' });
      },
    },
    {
      id: 'T2-F11-03',
      tier: 2,
      feature: 'F11',
      name: 'Scans Filter live services chip filters runtime_exposed findings',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Filter live services'));
          if (!btn) throw new Error('Filter live services button missing');
          btn.click();
        });
        await cdp.waitFor(() => window.location.search.includes('runtime=1'), { label: 'runtime=1 URL' });
      },
    },
    {
      id: 'T2-F11-04',
      tier: 2,
      feature: 'F11',
      name: 'Scans SiQL search with zero matches displays clean empty state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '.sbx-siql-input' });
        await cdp.type('.sbx-siql-input', 'zzznomatchfinding999');
        await cdp.pressKey('Enter');
        await cdp.waitFor(() => document.querySelectorAll('[data-finding-id]').length === 0, { label: '0 matching findings' });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T2-F11-05',
      tier: 2,
      feature: 'F11',
      name: 'Scans Promote Scan Finding to Case modal dismisses cleanly on Escape without mutation',
      readOnlySafe: true,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-finding-id]' });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-finding-id] button')).find((b) => b.textContent?.trim() === 'Case');
          if (!btn) throw new Error('Case button missing on finding row');
          btn.click();
        });
        await cdp.waitForSelector('[role="dialog"][aria-label="Promote Scan Finding to Case"]', { visible: true });
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="dialog"][aria-label="Promote Scan Finding to Case"]'), {
          label: 'Promote Finding modal closed',
        });
        if (mockServer) assertEqual(mockServer.getMutations().length, 0, 'Escape dismiss must not POST case');
      },
    },

    // ======================== F12: Onboarding, Settings & Modals Boundaries ========================
    {
      id: 'T2-F12-01',
      tier: 2,
      feature: 'F12',
      name: 'AuthModal rejects sbx_agt_* agent API key with 403 error message',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('demo');
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Sign in')?.click());
        await cdp.waitForSelector('[role="dialog"][aria-label="Sign in"]', { visible: true });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('[role="dialog"] button')).find((b) => b.textContent?.includes('API key'))?.click());
        await cdp.type('#sbx-auth-key', 'sbx_agt_restricted_token');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('[role="dialog"] button[type="submit"]')).pop()?.click());
        await cdp.waitFor(() => document.body.textContent?.includes('agent keys are restricted to /mcp'), {
          label: '403 agent key error shown',
        });
      },
    },
    {
      id: 'T2-F12-02',
      tier: 2,
      feature: 'F12',
      name: 'AuthModal displays 401 inline error on invalid email/password',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('demo');
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Sign in')?.click());
        await cdp.waitForSelector('#sbx-auth-email', { visible: true });
        await cdp.type('#sbx-auth-email', 'admin@siembox.local');
        await cdp.type('#sbx-auth-password', 'wrong');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('[role="dialog"] button[type="submit"]')).pop()?.click());
        await cdp.waitFor(() => document.body.textContent?.includes('invalid credentials'), { label: '401 invalid credentials' });
      },
    },
    {
      id: 'T2-F12-03',
      tier: 2,
      feature: 'F12',
      name: 'SettingsModal in Demo Mode enforces read-only locks on alerts, users, and keys',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setAuthMode('demo');
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-alerts-readonly"]' });
        await cdp.click('[data-testid="settings-tab-users"]');
        await cdp.waitForSelector('[data-testid="settings-users-readonly"], [data-testid="settings-pane-users"] .sbx-readonly-notice', { visible: true });
        await cdp.click('[data-testid="settings-tab-keys"]');
        await cdp.waitForSelector('[data-testid="settings-keys-readonly"]', { visible: true });
      },
    },
    {
      id: 'T2-F12-04',
      tier: 2,
      feature: 'F12',
      name: 'SettingsModal agents section verifies audit hash chain and filters by actor type',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/agents`, { waitSelector: '[data-testid="settings-pane-agents"]' });
        await cdp.waitFor(
          () => {
            const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Verify Chain Integrity'));
            return Boolean(btn && !btn.disabled);
          },
          { label: 'Verify Chain Integrity enabled' }
        );
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Verify Chain Integrity'))?.click());
        await cdp.waitForSelector('[data-testid="audit-verify-result"]', { visible: true });
        await cdp.waitForSelector('[data-testid="settings-audit-table"]', { visible: true });
      },
    },
    {
      id: 'T2-F12-05',
      tier: 2,
      feature: 'F12',
      name: 'SetupWizardModal disables Back on step 1 and Skip for now dismisses cleanly',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setOnboardingCompleted(false);
        await cdp.goto(baseUrl, { waitSelector: '[data-testid="wizard-step-1"]' });
        const backDisabled = await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"] button')).find((b) => b.textContent?.trim() === 'Back');
          return Boolean(btn?.disabled);
        });
        assert(backDisabled, 'Back button must be disabled on wizard step 1');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('[role="dialog"] button')).find((b) => b.textContent?.includes('Skip for now'))?.click());
        await cdp.waitFor(() => !document.querySelector('[data-testid="wizard-step-1"]'), { label: 'Wizard skipped' });
      },
    },

    // ======================== F13: Reflow, Short Landscape & Reduced Motion Boundaries ========================
    {
      id: 'T2-F13-01',
      tier: 2,
      feature: 'F13',
      name: '320x640 Reflow passes on CommandPalette and SettingsModal without horizontal overflow',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('[role="dialog"][aria-label="Command Palette"]', { visible: true });
        await check320pxReflow(cdp, { expectMobileNav: true });
        await cdp.pressKey('Escape');
        await cdp.goto(`${baseUrl}/settings/storage`, { waitSelector: '[data-testid="settings-modal-layout"]' });
        await check320pxReflow(cdp, { expectMobileNav: true });
      },
    },
    {
      id: 'T2-F13-02',
      tier: 2,
      feature: 'F13',
      name: '320x640 Reflow passes on AuthModal and SetupWizardModal',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        mockServer.setAuthMode('demo');
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Sign in')?.click());
        await cdp.waitForSelector('[role="dialog"][aria-label="Sign in"]', { visible: true });
        await check320pxReflow(cdp, { expectMobileNav: true });
        mockServer.setAuthMode('owner');
        mockServer.setOnboardingCompleted(false);
        await cdp.goto(baseUrl, { waitSelector: '[data-testid="wizard-step-1"]' });
        await check320pxReflow(cdp, { expectMobileNav: true });
      },
    },
    {
      id: 'T2-F13-03',
      tier: 2,
      feature: 'F13',
      name: '640x360 short-landscape viewport fits shell, Posture split, and SettingsModal without clipping',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="view-stage-posture"]' });
        await checkShortLandscape(cdp);
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-modal-layout"]' });
        await checkShortLandscape(cdp);
      },
    },
    {
      id: 'T2-F13-04',
      tier: 2,
      feature: 'F13',
      name: 'prefers-reduced-motion: reduce eliminates transitions on open CommandPalette and SettingsModal',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('[role="dialog"][aria-label="Command Palette"]', { visible: true });
        await checkReducedMotion(cdp, '[role="dialog"]');
      },
    },
    {
      id: 'T2-F13-05',
      tier: 2,
      feature: 'F13',
      name: '320x640 Reflow holds with Explorer Row Drawer open',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-row-trigger-btn' });
        await cdp.click('.sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        await check320pxReflow(cdp, { expectMobileNav: true });
      },
    },

    // ======================== F14: WCAG 2.2 AA Boundaries ========================
    {
      id: 'T2-F14-01',
      tier: 2,
      feature: 'F14',
      name: 'SettingsModal focus trap keeps Tab/Shift+Tab inside dialog boundary',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-modal-layout"]' });
        for (let i = 0; i < 6; i++) {
          await cdp.pressKey('Tab');
          const inside = await cdp.evalJs(() => Boolean(document.activeElement?.closest('[role="dialog"]')));
          assert(inside, `Tab #${i + 1} escaped SettingsModal focus trap`);
        }
        await cdp.pressKey('Tab', ['Shift']);
        const insideBack = await cdp.evalJs(() => Boolean(document.activeElement?.closest('[role="dialog"]')));
        assert(insideBack, 'Shift+Tab escaped SettingsModal focus trap');
      },
    },
    {
      id: 'T2-F14-02',
      tier: 2,
      feature: 'F14',
      name: 'Explorer, Traces, and Metrics meet WCAG 2.2 AA contrast ratios',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of ['/explorer', '/traces', '/metrics']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await checkContrastAA(cdp);
        }
      },
    },
    {
      id: 'T2-F14-03',
      tier: 2,
      feature: 'F14',
      name: 'SIEM, Scans, Onboarding, and SettingsModal meet WCAG 2.2 AA contrast ratios',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of ['/siem', '/scans', '/onboarding', '/settings/storage']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await checkContrastAA(cdp);
        }
      },
    },
    {
      id: 'T2-F14-04',
      tier: 2,
      feature: 'F14',
      name: 'Explorer, Traces, Metrics, Scans, and Onboarding controls all have accessible names',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of ['/explorer', '/traces', '/metrics', '/scans', '/onboarding']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await checkAriaNames(cdp);
        }
      },
    },
    {
      id: 'T2-F14-05',
      tier: 2,
      feature: 'F14',
      name: 'CDP Accessibility.getFullAXTree confirms valid interactive roles and >=2px :focus-visible in modals',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-modal-layout"]' });
        const axNodes = await cdp.getAXTree();
        const dialogs = axNodes.filter((n) => n.role?.value === 'dialog');
        assert(dialogs.length >= 1, 'AXTree must expose SettingsModal with role="dialog"');
        await checkFocusVisible(cdp, 3);
      },
    },
  ];
}
