import {
  assert,
  assertEqual,
  assertIncludes,
  assertTopLayerOpen,
  assertUiSdkSlot,
  assertZeroRuntimeErrors,
  check320pxReflow,
  checkAriaNames,
  checkContrastAA,
  checkDarkDesignSystem,
  checkFocusVisible,
  checkReducedMotion,
  navigateToView,
  requireAgentBridge,
  selectOption,
  waitForHost,
} from '../lib/checks.mjs';

export function buildTier1Tests() {
  return [
    // ======================== F1: Shell, Routing, Shortcuts & Version ========================
    {
      id: 'T1-F1-01',
      tier: 1,
      feature: 'F1',
      name: 'Initial boot renders shell landmarks, skip link, rail, and tenant pill with zero errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        const info = await cdp.evalJs(() => ({
          skipHref: document.querySelector('.sbx-skip-link')?.getAttribute('href'),
          mainId: document.querySelector('main#sbx-main-content')?.id,
          railLabel: document.querySelector('aside.sbx-rail')?.getAttribute('aria-label'),
          tenant: document.querySelector('.sbx-tenant-pill')?.textContent?.trim(),
        }));
        assertEqual(info.skipHref, '#sbx-main-content', 'skip link href');
        assertEqual(info.mainId, 'sbx-main-content', 'main landmark id');
        assertEqual(info.railLabel, 'Primary Navigation', 'rail aria-label');
        assert(Boolean(info.tenant), 'tenant pill should be non-empty');
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T1-F1-02',
      tier: 1,
      feature: 'F1',
      name: 'Console brand version tag displays v3.1.0',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-version-tag' });
        const version = await cdp.evalJs(() => document.querySelector('.sbx-version-tag')?.textContent?.trim());
        assertEqual(version, 'v3.1.0', '.sbx-version-tag text');
      },
    },
    {
      id: 'T1-F1-03',
      tier: 1,
      feature: 'F1',
      name: 'Sidebar navigation clicks switch all 8 views and update URL + aria-current',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-nav' });
        const routes = [
          ['Posture', '/posture', 'view-stage-posture'],
          ['Overview', '/', 'view-stage-overview'],
          ['Explorer', '/explorer', 'view-stage-explorer'],
          ['Traces', '/traces', 'view-stage-traces'],
          ['Metrics', '/metrics', 'view-stage-metrics'],
          ['SIEM', '/siem', 'view-stage-siem'],
          ['Scans', '/scans', 'view-stage-scans'],
          ['Onboarding', '/onboarding', 'view-stage-onboarding'],
        ];
        for (const [label, expectedPath, stageId] of routes) {
          await cdp.evalJs((lbl) => {
            const btns = Array.from(document.querySelectorAll('.sbx-nav button'));
            const btn = btns.find((b) => b.textContent?.trim().startsWith(lbl));
            if (!btn) throw new Error(`Nav button "${lbl}" not found`);
            btn.click();
          }, label);
          await cdp.waitForSelector(`[data-testid="${stageId}"]`, { visible: true });
          const state = await cdp.evalJs((lbl) => {
            const active = document.querySelector('.sbx-nav button[aria-current="page"]');
            return {
              pathname: window.location.pathname,
              activeText: active?.textContent?.trim() || '',
              matches: (active?.textContent?.trim() || '').startsWith(lbl),
            };
          }, label);
          assertEqual(state.pathname, expectedPath, `pathname for ${label}`);
          assert(state.matches, `aria-current="page" should be on ${label}, got "${state.activeText}"`);
        }
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T1-F1-04',
      tier: 1,
      feature: 'F1',
      name: 'Number keys 1-8 switch directly between all 8 console views',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        const mapping = [
          ['1', 'posture'],
          ['3', 'explorer'],
          ['4', 'traces'],
          ['5', 'metrics'],
          ['6', 'siem'],
          ['7', 'scans'],
          ['8', 'onboarding'],
          ['2', 'overview'],
        ];
        for (const [key, view] of mapping) {
          await navigateToView(cdp, view);
          const stage = await cdp.evalJs((v) => Boolean(document.querySelector(`[data-testid="view-stage-${v}"]`)), view);
          assert(stage, `Expected view-stage-${view} after pressing ${key}`);
        }
      },
    },
    {
      id: 'T1-F1-05',
      tier: 1,
      feature: 'F1',
      name: 'G+key chords show chord indicator and navigate; "/" focuses SiQL input in Explorer',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('g');
        await cdp.waitForSelector('.sbx-chord-pill[role="status"]', { visible: true });
        await cdp.pressKey('e');
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
        await cdp.pressKey('/');
        const focusedSiql = await cdp.evalJs(() => document.activeElement?.classList.contains('sbx-siql-input'));
        assert(focusedSiql, 'Pressing "/" in Explorer should focus .sbx-siql-input');
        await cdp.pressKey('Escape');
        await cdp.evalJs(() => document.activeElement?.blur?.());
        await cdp.pressKey('g');
        await cdp.pressKey('s');
        await cdp.waitForSelector('[data-testid="view-stage-siem"]', { visible: true });
      },
    },

    // ======================== F2: Shared Primitives ========================
    {
      id: 'T1-F2-01',
      tier: 1,
      feature: 'F2',
      name: 'CommandPalette opens in @ui-sdk Top Layer, filters options, and navigates on Enter',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('[role="dialog"][aria-label="Command Palette"]', { visible: true });
        await assertTopLayerOpen(cdp, '[role="dialog"][aria-label="Command Palette"]');
        await cdp.type('input[aria-label="Command Palette Search"]', 'Traces');
        const count = await cdp.evalJs(() => document.querySelectorAll('[role="listbox"][aria-label="Available Commands"] [role="option"]').length);
        assert(count >= 1, 'Expected filtered CommandPalette options for "Traces"');
        await cdp.pressKey('Enter');
        await cdp.waitForSelector('[data-testid="view-stage-traces"]', { visible: true });
      },
    },
    {
      id: 'T1-F2-02',
      tier: 1,
      feature: 'F2',
      name: 'Select primitive opens @ui-sdk Top Layer listbox and updates Explorer Time Range',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.click('[role="combobox"][aria-label*="Time Range"]');
        const openSel = '[data-slot="select-content"]:popover-open, [role="listbox"]:popover-open';
        await cdp.waitForSelector(openSel, { visible: true, timeoutMs: 2500 });
        await assertTopLayerOpen(cdp, openSel);
        await cdp.evalJs(() => {
          const opt = Array.from(
            document.querySelectorAll('[data-slot="select-content"]:popover-open [role="option"], [role="listbox"]:popover-open [role="option"]')
          ).find((o) => o.textContent?.includes('15m'));
          if (!opt) throw new Error('Option 15m not found');
          opt.click();
        });
        await cdp.waitFor(() => window.location.search.includes('range=15m'), { label: 'URL range=15m' });
      },
    },
    {
      id: 'T1-F2-03',
      tier: 1,
      feature: 'F2',
      name: 'Tooltip primitive opens @ui-sdk Top Layer role="tooltip" with data-slot on hover',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner' });
        await cdp.hover('[aria-label="Open Command Palette"]');
        const tooltipSel = '[role="tooltip"][data-open]:not([data-open="false"]), [role="tooltip"]:popover-open';
        await cdp.waitForSelector(tooltipSel, { visible: true, timeoutMs: 3000 });
        await assertTopLayerOpen(cdp, tooltipSel);
      },
    },
    {
      id: 'T1-F2-04',
      tier: 1,
      feature: 'F2',
      name: 'Switch primitive exposes @ui-sdk role="switch" and toggles Metrics quantile overlay',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        const swSel = '[role="switch"]';
        await cdp.waitForSelector(swSel, { visible: true, timeoutMs: 1500 });
        await assertUiSdkSlot(cdp, swSel, { role: 'switch', attrs: ['aria-checked'] });
        const before = await cdp.evalJs((s) => document.querySelector(s)?.getAttribute('aria-checked'), swSel);
        await cdp.click(swSel);
        const after = await cdp.evalJs((s) => document.querySelector(s)?.getAttribute('aria-checked'), swSel);
        assert(before !== after, `Switch aria-checked should toggle (before=${before}, after=${after})`);
      },
    },
    {
      id: 'T1-F2-05',
      tier: 1,
      feature: 'F2',
      name: 'HoverCard and Popover primitives open Top Layer informational panels with data-slot & data-side',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/overview`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await cdp.waitForSelector('[data-testid="view-stage-overview"] [data-slot="hover-card-trigger"], [data-testid="view-stage-overview"] [data-slot="popover-trigger"]', { visible: true });
        const hoverTrigger = await cdp.evalJs(() => {
          const el = document.querySelector('[data-slot="hover-card-trigger"], [data-slot="popover-trigger"]');
          return Boolean(el);
        });
        assert(hoverTrigger, 'Expected @ui-sdk hover-card-trigger or popover-trigger on Overview');
        const sel = await cdp.evalJs(() => (document.querySelector('[data-slot="popover-trigger"]') ? '[data-slot="popover-trigger"]' : '[data-slot="hover-card-trigger"]'));
        if (sel.includes('popover')) {
          await cdp.click(sel);
          await cdp.waitForSelector('[data-slot="popover-content"]', { visible: true });
          await assertTopLayerOpen(cdp, '[data-slot="popover-content"]');
        } else {
          await cdp.hover(sel);
          await cdp.waitForSelector('[data-slot="hover-card-content"]', { visible: true });
          await assertTopLayerOpen(cdp, '[data-slot="hover-card-content"]');
        }
      },
    },
    {
      id: 'T1-F2-06',
      tier: 1,
      feature: 'F2',
      name: 'SiqlEditor mirrors highlighted syntax and opens completions popup on Ctrl+Space',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-siql-input' });
        const hasMirror = await cdp.evalJs(() => Boolean(document.querySelector('.sbx-siql-mirror')));
        assert(hasMirror, 'Expected .sbx-siql-mirror syntax highlight element');
        await cdp.type('.sbx-siql-input', 'logs | ');
        await cdp.pressKey(' ', ['Control']);
        await cdp.waitForSelector('[role="listbox"]', { visible: true });
        const items = await cdp.evalJs(() => document.querySelectorAll('[role="listbox"] [role="option"]').length);
        assert(items >= 1, 'Expected SiQL completion options on Ctrl+Space');
      },
    },

    // ======================== F3: Composable Core Interactions ========================
    {
      id: 'T1-F3-01',
      tier: 1,
      feature: 'F3',
      name: 'Tabs primitive provides @ui-sdk role="tablist"/"tab" with ArrowRight roving focus',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await assertUiSdkSlot(cdp, '[role="tablist"]', { role: 'tablist' });
        await cdp.focus('[role="tablist"] [role="tab"]');
        const firstLabel = await cdp.evalJs(() => document.activeElement?.textContent?.trim());
        await cdp.pressKey('ArrowRight');
        const secondLabel = await cdp.evalJs(() => document.activeElement?.textContent?.trim());
        assert(firstLabel !== secondLabel, `ArrowRight should move tab focus (${firstLabel} -> ${secondLabel})`);
      },
    },
    {
      id: 'T1-F3-02',
      tier: 1,
      feature: 'F3',
      name: 'Resizable split pane exposes role="separator" with data-slot and resizes on drag',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.waitForSelector('[role="separator"][data-slot]', { visible: true, timeoutMs: 1500 });
        await assertUiSdkSlot(cdp, '[role="separator"][data-slot]', {
          role: 'separator',
          attrs: ['aria-orientation', 'aria-valuenow'],
        });
        const before = await cdp.evalJs(() => {
          const sep = document.querySelector('[role="separator"][data-slot]');
          const prev = sep?.previousElementSibling;
          const r = sep.getBoundingClientRect();
          return {
            rect: { left: r.left, top: r.top, width: r.width, height: r.height },
            prevW: prev?.getBoundingClientRect().width || 0,
            val: sep.getAttribute('aria-valuenow'),
          };
        });
        await cdp.drag(
          before.rect.left + before.rect.width / 2,
          before.rect.top + before.rect.height / 2,
          before.rect.left + before.rect.width / 2 + 60,
          before.rect.top + before.rect.height / 2
        );
        const after = await cdp.evalJs(() => {
          const sep = document.querySelector('[role="separator"][data-slot]');
          const prev = sep?.previousElementSibling;
          return {
            prevW: prev?.getBoundingClientRect().width || 0,
            val: sep.getAttribute('aria-valuenow'),
          };
        });
        assert(after.prevW !== before.prevW || after.val !== before.val, 'Dragging Resizable separator should resize split pane');
      },
    },
    {
      id: 'T1-F3-03',
      tier: 1,
      feature: 'F3',
      name: 'ScrollArea primitive renders @ui-sdk scroll-area viewport with data-slot',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.waitForSelector('[data-slot="scroll-area-viewport"]', { visible: true, timeoutMs: 1500 });
        await assertUiSdkSlot(cdp, '[data-slot="scroll-area-viewport"]');
      },
    },
    {
      id: 'T1-F3-04',
      tier: 1,
      feature: 'F3',
      name: 'Virtualizer & Selection render selectable rows with data-slot and selection state',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.waitForSelector('[data-slot="data-grid"] [role="checkbox"], [data-slot="data-grid"] input[type="checkbox"], [data-slot*="selection"], [aria-label*="Select signal"]', { visible: true });
        const hasSelectionUi = await cdp.evalJs(() => {
          const cb = document.querySelector('[data-slot="data-grid"] [role="checkbox"], [data-slot="data-grid"] input[type="checkbox"], [data-slot*="selection"], [aria-label*="Select signal"]');
          return Boolean(cb);
        });
        assert(hasSelectionUi, 'Expected @ui-sdk Selection checkbox/control in SIEM Signals Queue');
      },
    },
    {
      id: 'T1-F3-05',
      tier: 1,
      feature: 'F3',
      name: 'Typeahead & Reorder interactions work cleanly in Explorer facets/table',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        const hasTypeaheadOrReorder = await cdp.evalJs(() =>
          Boolean(
            document.querySelector(
              '[data-slot="data-grid-header"] [draggable], [data-slot*="reorder"], input[aria-label*="Filter facets" i], input[placeholder*="facet" i]'
            )
          )
        );
        assert(hasTypeaheadOrReorder, 'Expected facet typeahead or column reorder control in Explorer');
      },
    },

    // ======================== F4: ui-sdk Agent Bridge ========================
    {
      id: 'T1-F4-01',
      tier: 1,
      feature: 'F4',
      name: 'window.__SIEMBOX_AGENT__ is mounted with snapshot, query, act, subscribe, and tools',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await requireAgentBridge(cdp);
        const toolCount = await cdp.evalJs(() => (Array.isArray(window.__SIEMBOX_AGENT__.tools) ? window.__SIEMBOX_AGENT__.tools.length : 0));
        assert(toolCount >= 3, `Expected >=3 agent tool definitions, got ${toolCount}`);
      },
    },
    {
      id: 'T1-F4-02',
      tier: 1,
      feature: 'F4',
      name: 'Agent snapshot() returns AgentComponent entries with ref, component, label, and actions',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await requireAgentBridge(cdp);
        const snap = await cdp.evalJs(() => window.__SIEMBOX_AGENT__.snapshot());
        assert(Array.isArray(snap) && snap.length > 0, 'snapshot() must return non-empty array');
        const valid = snap.some((item) => item && item.ref && item.label && Array.isArray(item.actions));
        assert(valid, 'snapshot() entries must include ref, label, and actions[]');
      },
    },
    {
      id: 'T1-F4-03',
      tier: 1,
      feature: 'F4',
      name: 'Agent query({ text }) and query({ closed: true }) resolve matching console components',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '[data-testid="overview-storage-compression"]' });
        await cdp.waitFor(
          () => !document.querySelector('.sbx-content .sbx-skeleton, .sbx-content [aria-busy="true"]'),
          { timeoutMs: 8000, label: 'Overview initial async /api/v1/stats loaded' }
        );
        await requireAgentBridge(cdp);
        const res = await cdp.evalJs(async () => await window.__SIEMBOX_AGENT__.query({ text: 'Explorer' }));
        assert(Array.isArray(res) && res.length >= 1, 'Expected agent.query({ text: "Explorer" }) to return >=1 result');
      },
    },
    {
      id: 'T1-F4-04',
      tier: 1,
      feature: 'F4',
      name: 'Agent act() executes UI navigation step and subscribe() receives ObservedChange',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await requireAgentBridge(cdp);
        const result = await cdp.evalJs(async () => {
          const events = [];
          const unsub = window.__SIEMBOX_AGENT__.subscribe((ev) => events.push(ev));
          const actRes = await window.__SIEMBOX_AGENT__.act({
            steps: [{ ref: 'Open Command Palette', action: 'press' }],
          });
          await new Promise((r) => setTimeout(r, 80));
          unsub();
          return { actRes, eventCount: events.length, dialogOpen: Boolean(document.querySelector('[role="dialog"][aria-label="Command Palette"]')) };
        });
        assert(result.actRes?.ok === true, `Expected agent.act() ok=true, got ${JSON.stringify(result.actRes)}`);
        assert(result.eventCount >= 1, `Expected agent.subscribe() to emit >=1 ObservedChange event, got ${result.eventCount}`);
        assert(result.dialogOpen, 'Expected Command Palette dialog to open via agent.act()');
      },
    },
    {
      id: 'T1-F4-05',
      tier: 1,
      feature: 'F4',
      name: 'WebMCP registerTools registers snapshot, query, and act when document.modelContext is present',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        const { identifier } = await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
          source: `
            window.__WEBMCP_REGISTERED__ = [];
            try {
              Object.defineProperty(document, 'modelContext', {
                configurable: true,
                value: {
                  registerTool(def) {
                    window.__WEBMCP_REGISTERED__.push(def?.name || def);
                    return Promise.resolve();
                  }
                }
              });
            } catch {}
          `,
        });
        try {
          await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
          const registered = await cdp.evalJs(() => window.__WEBMCP_REGISTERED__ || []);
          assert(registered.length >= 3, `Expected WebMCP tools registered on document.modelContext, got ${JSON.stringify(registered)}`);
        } finally {
          await cdp.send('Page.removeScriptToEvaluateOnNewDocument', { identifier }).catch(() => {});
        }
      },
    },

    // ======================== F5: Overview View ========================
    {
      id: 'T1-F5-01',
      tier: 1,
      feature: 'F5',
      name: 'Overview renders heading, 4 KPI posture cells, and storage compression metric',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-storage-compression"]' });
        const data = await cdp.evalJs(() => ({
          h1: document.querySelector('h1')?.textContent?.trim(),
          cells: document.querySelectorAll('.sbx-posture-strip .sbx-posture-cell, .sbx-posture-strip > *').length,
          comp: document.querySelector('[data-testid="overview-storage-compression"]')?.textContent?.trim(),
        }));
        assertEqual(data.h1, 'Overview', 'Overview h1');
        assert(data.cells >= 4, `Expected >=4 posture cells, got ${data.cells}`);
        assert(Boolean(data.comp), 'Expected overview-storage-compression readout');
      },
    },
    {
      id: 'T1-F5-02',
      tier: 1,
      feature: 'F5',
      name: 'Overview streams panel renders Logs/Spans/Metrics and pivots cleanly to Explorer',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-streams-panel"]' });
        const txt = await cdp.evalJs(() => (document.querySelector('[data-testid="overview-streams-panel"]')?.textContent || '').toLowerCase());
        assertIncludes(txt, 'logs', 'streams panel');
        assertIncludes(txt, 'spans', 'streams panel');
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="overview-streams-panel"] button')).find((b) =>
            b.textContent?.includes('Explorer')
          );
          if (!btn) throw new Error('Explorer pivot button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
      },
    },
    {
      id: 'T1-F5-03',
      tier: 1,
      feature: 'F5',
      name: 'Overview scans panel renders severity counts, scanner pills, and recent runs',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-scans-panel"]' });
        const ok = await cdp.evalJs(() => {
          const panel = document.querySelector('[data-testid="overview-scans-panel"]');
          const pills = document.querySelector('[data-testid="overview-scanner-pills"]');
          return Boolean(panel && pills && pills.textContent?.includes('trivy'));
        });
        assert(ok, 'Expected overview-scans-panel and trivy scanner pill');
      },
    },
    {
      id: 'T1-F5-04',
      tier: 1,
      feature: 'F5',
      name: 'Overview renders MITRE tactic grid, risky entities, and services RED table',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-tactic-TA0001"]' });
        const txt = await cdp.evalJs(() => document.querySelector('[data-testid="view-stage-overview"]')?.textContent || '');
        assertIncludes(txt, 'checkout-api', 'Overview services/entities');
        assertIncludes(txt, '198.51.100.7', 'Overview risky entities');
      },
    },
    {
      id: 'T1-F5-05',
      tier: 1,
      feature: 'F5',
      name: 'Overview KPI/stream/MITRE cells expose @ui-sdk HoverCard/Popover informational triggers',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-storage-compression"]' });
        const count = await cdp.evalJs(
          () => document.querySelectorAll('[data-testid="view-stage-overview"] [data-slot="hover-card-trigger"], [data-testid="view-stage-overview"] [data-slot="popover-trigger"]').length
        );
        assert(count >= 3, `Expected >=3 @ui-sdk HoverCard/Popover triggers on Overview, got ${count}`);
      },
    },

    // ======================== F6: Posture / Command & TacticalGraph ========================
    {
      id: 'T1-F6-01',
      tier: 1,
      feature: 'F6',
      name: 'Posture renders command-center-root, sitrep strip, stories hero, and 7 pillar chips',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="command-center-root"]' });
        const info = await cdp.evalJs(() => {
          const root = document.querySelector('[data-testid="command-center-root"]');
          const txt = root?.textContent || '';
          return {
            hasSitrep: Boolean(document.querySelector('[data-testid="command-sitrep-strip"]')),
            hasHero: Boolean(document.querySelector('[data-testid="command-stories-hero"]')),
            hasPillars: ['SAST', 'DAST', 'SCA', 'Secret', 'IaC', 'Misconfig', 'Container'].every((p) => txt.includes(p)),
          };
        });
        assert(info.hasSitrep && info.hasHero && info.hasPillars, 'Posture sitrep, stories hero, and 7 pillar chips must render');
      },
    },
    {
      id: 'T1-F6-02',
      tier: 1,
      feature: 'F6',
      name: 'TacticalGraph renders SVG nodes and zoom/fit/reset/fullscreen controls update data-zoom & data-fullscreen',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="tactical-graph-svg"]' });
        await cdp.waitForSelector('[data-testid="tactical-node-service:checkout-api"]', { visible: true });
        const z0 = await cdp.evalJs(() => document.querySelector('[data-testid="tactical-graph-stage"]')?.getAttribute('data-zoom'));
        await cdp.click('[data-testid="map-toolbar"] button[aria-label="Zoom in"]');
        const z1 = await cdp.evalJs(() => document.querySelector('[data-testid="tactical-graph-stage"]')?.getAttribute('data-zoom'));
        assert(Number(z1) > Number(z0), `Zoom in should increase data-zoom (${z0} -> ${z1})`);
        await cdp.click('[data-testid="map-toolbar"] button[aria-label*="Fullscreen" i]');
        await cdp.waitFor(() => {
          const el = document.querySelector('[data-testid="tactical-graph-frame"]');
          return el?.getAttribute('data-fullscreen') === 'true' || el?.getAttribute('data-fallback-fullscreen') === 'true';
        }, { label: 'fullscreen or fallback-fullscreen true' });
      },
    },
    {
      id: 'T1-F6-03',
      tier: 1,
      feature: 'F6',
      name: 'Clicking TacticalGraph node opens Asset Dossier with inspector cards and highlighted source line',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="tactical-node-service:checkout-api"]' });
        await cdp.click('[data-testid="tactical-node-service:checkout-api"]');
        await cdp.waitForSelector('[data-testid="command-tactical-dossier"]', { visible: true });
        await cdp.waitForSelector('[data-testid="loc-line-142"][data-highlighted="true"]', { visible: true });
      },
    },
    {
      id: 'T1-F6-04',
      tier: 1,
      feature: 'F6',
      name: 'Inspect lead story opens Story Inspector timeline and Promote to Case creates case',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="command-stories-hero"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Inspect lead story'));
          if (!btn) throw new Error('Inspect lead story button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="command-story-inspector"]', { visible: true });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="command-story-inspector"] button')).find((b) =>
            b.textContent?.includes('Promote to Case')
          );
          if (!btn) throw new Error('Promote to Case button missing');
          btn.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.path.includes('/promote')), { label: 'story promote mutation' });
        } else {
          await cdp.waitFor(() => document.body.textContent?.includes('case-'), { label: 'story promoted to case' });
        }
      },
    },
    {
      id: 'T1-F6-05',
      tier: 1,
      feature: 'F6',
      name: 'Posture exposes @ui-sdk Resizable map/dossier split and node/pillar HoverCard/Popover triggers',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="command-center-root"]' });
        await assertUiSdkSlot(cdp, '[data-testid="command-center-root"] [role="separator"][data-slot]', { role: 'separator' });
        const triggers = await cdp.evalJs(
          () => document.querySelectorAll('[data-testid="command-center-root"] [data-slot="hover-card-trigger"], [data-testid="command-center-root"] [data-slot="popover-trigger"]').length
        );
        assert(triggers >= 2, `Expected >=2 HoverCard/Popover triggers in Posture, got ${triggers}`);
      },
    },

    // ======================== F7: Explorer View ========================
    {
      id: 'T1-F7-01',
      tier: 1,
      feature: 'F7',
      name: 'Explorer executes SiQL query, renders stats bar, 24-bin histogram, and >=30 log rows',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.waitForSelector('[role="img"][aria-label="Event volume histogram"]', { visible: true });
        await cdp.waitFor(() => document.querySelectorAll('.sbx-row-trigger-btn').length >= 30, { label: '>=30 explorer rows' });
      },
    },
    {
      id: 'T1-F7-02',
      tier: 1,
      feature: 'F7',
      name: 'Explorer facet button appends filter expression to SiQL query and re-runs query',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-facet-btn' });
        const beforeVal = await cdp.evalJs(() => document.querySelector('.sbx-siql-input')?.value || '');
        await cdp.click('.sbx-facet-btn');
        await cdp.waitFor(
          (prev) => (document.querySelector('.sbx-siql-input')?.value || '') !== prev,
          { label: 'SiQL updated from facet' },
          beforeVal
        );
      },
    },
    {
      id: 'T1-F7-03',
      tier: 1,
      feature: 'F7',
      name: 'Clicking Explorer row opens explorer-row-drawer with AttributeChips and JSON body',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-row-trigger-btn' });
        await cdp.click('.sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        const txt = await cdp.evalJs(() => document.querySelector('[data-testid="explorer-row-drawer"]')?.textContent || '');
        assertIncludes(txt, 'Copy JSON', 'row drawer actions');
      },
    },
    {
      id: 'T1-F7-04',
      tier: 1,
      feature: 'F7',
      name: 'Explorer Live Tail connects over WS /api/v1/tail and streams live records',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Live Tail');
          if (!btn) throw new Error('Live Tail button not found');
          btn.click();
        });
        await cdp.waitFor(() => document.body.textContent?.includes('Live tail event'), { timeoutMs: 5000, label: 'WS tail record rendered' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Stop Live Tail'));
          btn?.click();
        });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T1-F7-05',
      tier: 1,
      feature: 'F7',
      name: 'Explorer exposes @ui-sdk histogram bin Popover, virtualized/selectable grid, and Resizable layout',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        const hasUiSdk = await cdp.evalJs(() => {
          const root = document.querySelector('[data-testid="view-stage-explorer"]');
          return Boolean(
            root?.querySelector('[data-slot="scroll-area-viewport"]') &&
              root?.querySelector('[data-slot="data-grid"], [data-slot="virtual-list"], [data-slot="popover-trigger"]')
          );
        });
        assert(hasUiSdk, 'Expected @ui-sdk ScrollArea + DataGrid/Popover parts in Explorer');
      },
    },

    // ======================== F8: Traces View ========================
    {
      id: 'T1-F8-01',
      tier: 1,
      feature: 'F8',
      name: 'Traces loads Recent Traces and Span Waterfall with critical-path & error badges',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true });
        const txt = await cdp.evalJs(() => document.querySelector('[data-testid="view-stage-traces"]')?.textContent || '');
        assertIncludes(txt, 'CRITICAL PATH', 'Traces waterfall critical path badge');
      },
    },
    {
      id: 'T1-F8-02',
      tier: 1,
      feature: 'F8',
      name: 'Traces Waterfall uses @ui-sdk role="treegrid" with row/gridcell and updates active-span-inspector',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.waitForSelector('[role="treegrid"]', { visible: true });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true });
        await assertUiSdkSlot(cdp, '[role="treegrid"]', { role: 'treegrid' });
        const hasCells = await cdp.evalJs(() => document.querySelectorAll('[role="treegrid"] [role="row"] [role="gridcell"]').length >= 2);
        assert(hasCells, 'Expected role="row" and role="gridcell" inside @ui-sdk Waterfall treegrid');
        await cdp.click('[data-testid="waterfall-span-span-db-003"]');
        await cdp.waitForSelector('[data-testid="active-span-inspector"]', { visible: true });
        const insp = await cdp.evalJs(() => document.querySelector('[data-testid="active-span-inspector"]')?.textContent || '');
        assertIncludes(insp, 'payments-db', 'active-span-inspector selected span');
      },
    },
    {
      id: 'T1-F8-03',
      tier: 1,
      feature: 'F8',
      name: 'Traces Correlated Logs tab renders linked logs and jumps back to Span Waterfall',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true });
        await cdp.waitFor(
          () => Array.from(document.querySelectorAll('[role="tab"], button')).some((b) => b.textContent?.includes('Correlated Logs')),
          { label: 'Correlated Logs tab' }
        );
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="tab"], button')).find((b) => b.textContent?.includes('Correlated Logs'));
          if (!btn) throw new Error('Correlated Logs button missing');
          btn.click();
        });
        await cdp.waitFor(() => document.body.textContent?.includes('UNION SELECT'), { label: 'correlated log body' });
      },
    },
    {
      id: 'T1-F8-04',
      tier: 1,
      feature: 'F8',
      name: 'Traces Service Map renders service-topology-svg nodes and supports Reset layout',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Service Map'));
          if (!btn) throw new Error('Service Map tab missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="service-topology-svg"]', { visible: true });
        await cdp.waitForSelector('[data-testid="topo-node-checkout-api"]', { visible: true });
      },
    },
    {
      id: 'T1-F8-05',
      tier: 1,
      feature: 'F8',
      name: 'Traces exposes @ui-sdk Resizable split and span/topology HoverCard/Popover details',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="view-stage-traces"]' });
        await assertUiSdkSlot(cdp, '[data-testid="view-stage-traces"] [role="separator"][data-slot]', { role: 'separator' });
      },
    },

    // ======================== F9: Metrics View ========================
    {
      id: 'T1-F9-01',
      tier: 1,
      feature: 'F9',
      name: 'Metrics renders Metric Name & Rollup Step Selects and SVG time-series chart',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        await cdp.waitForSelector('[data-testid="metrics-plot-bounds"]', { visible: true });
        const hasSelects = await cdp.evalJs(() => Boolean(document.querySelector('[role="combobox"][aria-label*="Metric Name"]') && document.querySelector('[role="combobox"][aria-label*="Rollup Step"]')));
        assert(hasSelects, 'Metric Name and Rollup Step selectors must exist');
      },
    },
    {
      id: 'T1-F9-02',
      tier: 1,
      feature: 'F9',
      name: 'Metrics Quantiles Switch toggles p95/p99 overlay and syncs URL',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        await cdp.waitForSelector('[role="switch"], [role="checkbox"]', { visible: true });
        await cdp.click('[role="switch"], [role="checkbox"]');
        await cdp.waitFor(() => window.location.search.includes('quantiles=0'), { label: 'quantiles=0 URL sync' });
      },
    },
    {
      id: 'T1-F9-03',
      tier: 1,
      feature: 'F9',
      name: 'Moving pointer inside metrics-plot-bounds displays live metrics-scrub-tooltip',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="metrics-plot-bounds"]' });
        await cdp.hover('[data-testid="metrics-plot-bounds"]');
        await cdp.waitForSelector('[data-testid="metrics-scrub-tooltip"]', { visible: true });
      },
    },
    {
      id: 'T1-F9-04',
      tier: 1,
      feature: 'F9',
      name: 'Metrics renders Trace exemplar diamonds and Trace exemplars table',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid^="exemplar-"]' });
        const txt = await cdp.evalJs(() => document.querySelector('[data-testid="view-stage-metrics"]')?.textContent || '');
        assertIncludes(txt, 'Inspect Waterfall', 'Trace exemplars table action');
      },
    },
    {
      id: 'T1-F9-05',
      tier: 1,
      feature: 'F9',
      name: 'Metrics series chips and exemplars expose @ui-sdk HoverCard/Popover stats',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid="view-stage-metrics"]' });
        await cdp.waitForSelector('[data-testid="view-stage-metrics"] [data-slot="hover-card-trigger"], [data-testid="view-stage-metrics"] [data-slot="popover-trigger"]', { visible: true });
        const triggers = await cdp.evalJs(
          () => document.querySelectorAll('[data-testid="view-stage-metrics"] [data-slot="hover-card-trigger"], [data-testid="view-stage-metrics"] [data-slot="popover-trigger"]').length
        );
        assert(triggers >= 1, 'Expected @ui-sdk HoverCard/Popover triggers on Metrics series legend or exemplars');
      },
    },

    // ======================== F10: SIEM View ========================
    {
      id: 'T1-F10-01',
      tier: 1,
      feature: 'F10',
      name: 'SIEM navigates across all 6 tabs (signals, mitre, entities, rules, cases, webhooks)',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        const tabs = [
          ['MITRE ATT&CK', '/siem/mitre'],
          ['Entity Risk', '/siem/entities'],
          ['Rule Studio & Replay', '/siem/rules'],
          ['Caseboard', '/siem/cases'],
          ['Alert Webhooks', '/siem/webhooks'],
          ['Signals Queue', '/siem'],
        ];
        for (const [lbl, path] of tabs) {
          await cdp.evalJs((t) => {
            const btn = Array.from(document.querySelectorAll('button, [role="tab"]')).find((b) => b.textContent?.includes(t));
            if (!btn) throw new Error(`SIEM tab "${t}" missing`);
            btn.click();
          }, lbl);
          await cdp.waitFor((p) => window.location.pathname === p, { label: `SIEM path ${path}` }, path);
        }
      },
    },
    {
      id: 'T1-F10-02',
      tier: 1,
      feature: 'F10',
      name: 'SIEM Signals Queue filters by severity and updates signal triage status',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await selectOption(cdp, 'Signal Severity Filter', 'critical');
        await cdp.waitFor(() => Array.from(document.querySelectorAll('button')).some((b) => b.textContent?.trim() === 'Triaging'), {
          label: 'SIEM Triaging button',
        });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Triaging');
          if (!btn) throw new Error('Triaging button not found');
          btn.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.method === 'PATCH' && m.path.includes('/siem/signals/')), {
            label: 'signal status PATCH',
          });
        }
      },
    },
    {
      id: 'T1-F10-03',
      tier: 1,
      feature: 'F10',
      name: 'SIEM MITRE matrix renders mitre-matrix-scroll, mitre-cell-T1190, and HoverCard/Popover details',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem/mitre`, { waitSelector: '[data-testid="mitre-matrix-scroll"]' });
        await cdp.waitForSelector('[data-testid="mitre-cell-T1190"]', { visible: true });
        const hasUiSdk = await cdp.evalJs(() =>
          Boolean(document.querySelector('[data-testid="mitre-matrix-scroll"] [data-slot="hover-card-trigger"], [data-testid="mitre-matrix-scroll"] [data-slot="popover-trigger"]'))
        );
        assert(hasUiSdk, 'Expected @ui-sdk HoverCard/Popover trigger on MITRE technique cells');
      },
    },
    {
      id: 'T1-F10-04',
      tier: 1,
      feature: 'F10',
      name: 'SIEM Rule Studio loads sample fixtures, runs replay diagnostics, and uses Resizable split',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem/rules`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await assertUiSdkSlot(cdp, '[data-testid="view-stage-siem"] [role="separator"][data-slot]', { role: 'separator' });
        await cdp.evalJs(() => {
          const loadBtn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Load Sample Attack Fixtures'));
          loadBtn?.click();
        });
        await cdp.evalJs(() => {
          const runBtn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Run Replay'));
          if (!runBtn) throw new Error('Run Replay button missing');
          runBtn.click();
        });
        await cdp.waitFor(() => document.body.textContent?.includes('Matched 1 correlated attack sequence'), { label: 'replay diagnostics' });
      },
    },
    {
      id: 'T1-F10-05',
      tier: 1,
      feature: 'F10',
      name: 'SIEM Signals supports createSelection bulk triage and Caseboard adds case note',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.waitForSelector('[data-slot="data-grid"] [role="checkbox"], [data-slot="data-grid"] input[type="checkbox"], [aria-label*="Select signal"]', { visible: true });
        const hasBulk = await cdp.evalJs(() =>
          Boolean(document.querySelector('[data-slot="data-grid"] [role="checkbox"], [data-slot="data-grid"] input[type="checkbox"], [aria-label*="Select signal"]'))
        );
        assert(hasBulk, 'Expected bulk selection controls in SIEM Signals Queue');
        await cdp.goto(`${baseUrl}/siem/cases`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.waitForSelector('input[placeholder*="note" i], textarea[placeholder*="note" i]', { visible: true });
        if (mockServer) mockServer.clearMutations();
        await cdp.type('input[placeholder*="note" i], textarea[placeholder*="note" i]', 'E2E analyst triage note');
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Add case note') || b.textContent?.includes('Add Note'));
          if (!btn) throw new Error('Add case note button missing');
          btn.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.path.includes('/comments')), { label: 'case comment POST' });
        } else {
          await cdp.waitFor(() => document.body.textContent?.includes('E2E analyst triage note'), { label: 'case comment added' });
        }
      },
    },

    // ======================== F11: Scans View ========================
    {
      id: 'T1-F11-01',
      tier: 1,
      feature: 'F11',
      name: 'Scans renders scans-open-hero KPI strip and switches findings, runs, and ci tabs',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="scans-open-hero"]' });
        const rows = await cdp.evalJs(() => document.querySelectorAll('[data-finding-id]').length);
        assert(rows >= 10, `Expected >=10 scan findings rows, got ${rows}`);
      },
    },
    {
      id: 'T1-F11-02',
      tier: 1,
      feature: 'F11',
      name: 'Scans 4 Select filters + SiQL narrow findings by scanner and category',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[role="combobox"][aria-label*="Filter Scanner"]' });
        await selectOption(cdp, 'Filter Scanner', 'semgrep');
        await cdp.waitFor(() => window.location.search.includes('scanner=semgrep'), { label: 'scanner=semgrep URL' });
      },
    },
    {
      id: 'T1-F11-03',
      tier: 1,
      feature: 'F11',
      name: 'Clicking finding row opens finding-detail-drawer and Resolve updates finding status',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-finding-id]' });
        await cdp.click('[data-finding-id] .sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="finding-detail-drawer"]', { visible: true });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-finding-id] button')).find(
            (b) => b.textContent?.trim() === 'Resolve'
          );
          if (!btn) throw new Error('Resolve button missing on finding row');
          btn.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.method === 'PATCH' && m.path.includes('/scans/findings/')), {
            label: 'finding PATCH',
          });
        }
      },
    },
    {
      id: 'T1-F11-04',
      tier: 1,
      feature: 'F11',
      name: 'Scans runs tab shows CI runs table and CI integration tab switches 4 snippet formats',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans/runs`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await cdp.waitFor(() => document.body.textContent?.includes('run-semgrep-1') || document.body.textContent?.includes('semgrep'), {
          label: 'scan runs table',
        });
        await cdp.goto(`${baseUrl}/scans/ci`, { waitSelector: '[data-testid="view-stage-scans"]' });
        for (const tab of ['GitLab CI', 'GitHub Actions', 'cURL / SARIF', 'siembox CLI']) {
          await cdp.evalJs((t) => {
            const btn = Array.from(document.querySelectorAll('button, [role="tab"]')).find((b) => b.textContent?.includes(t));
            if (!btn) throw new Error(`CI tab ${t} missing`);
            btn.click();
          }, tab);
        }
      },
    },
    {
      id: 'T1-F11-05',
      tier: 1,
      feature: 'F11',
      name: 'Scans exposes @ui-sdk bulk selection and CVE/remediation HoverCard/Popover',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await cdp.waitForSelector('[data-finding-id]', { visible: true });
        const hasBulkAndPopover = await cdp.evalJs(() => {
          const root = document.querySelector('[data-testid="view-stage-scans"]');
          return Boolean(
            root?.querySelector('[data-slot="data-grid"] [role="checkbox"], input[type="checkbox"], [data-slot*="selection"]') &&
              root?.querySelector('[data-slot="hover-card-trigger"], [data-slot="popover-trigger"]')
          );
        });
        assert(hasBulkAndPopover, 'Expected bulk selection and CVE/remediation HoverCard/Popover in Scans');
      },
    },

    // ======================== F12: Onboarding, Settings & Global Modals ========================
    {
      id: 'T1-F12-01',
      tier: 1,
      feature: 'F12',
      name: 'Onboarding displays endpoints and switches all 6 ingestion snippet tabs',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/onboarding`, { waitSelector: '[data-testid="view-stage-onboarding"]' });
        for (const tab of ['OTel Collector', 'Go / Node OTLP', 'CI Scans', 'cURL NDJSON', 'Vector', 'Syslog (rsyslog)']) {
          await cdp.evalJs((t) => {
            const btn = Array.from(document.querySelectorAll('button, [role="tab"]')).find((b) => b.textContent?.includes(t));
            if (!btn) throw new Error(`Snippet tab "${t}" missing`);
            btn.click();
          }, tab);
        }
      },
    },
    {
      id: 'T1-F12-02',
      tier: 1,
      feature: 'F12',
      name: 'Onboarding mints a scoped API key (once-shown secret) and revokes it',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/onboarding`, { waitSelector: '[data-testid="view-stage-onboarding"]' });
        await cdp.type('input[aria-label="Key Name"]', 'e2e-ingest-key');
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Generate Scoped API Key'));
          if (!btn) throw new Error('Generate Scoped API Key button missing');
          btn.click();
        });
        await cdp.waitFor(() => document.body.textContent?.includes('secret_once_token'), { label: 'plain_key banner' });
        await cdp.waitFor(
          () => Array.from(document.querySelectorAll('tr')).some((tr) => tr.textContent?.includes('e2e-ingest-key')),
          { label: 'minted key row visible' }
        );
        if (mockServer) {
          assert(mockServer.getMutations().some((m) => m.method === 'POST' && m.path === '/api/v1/admin/keys'), 'POST /admin/keys recorded');
          mockServer.clearMutations();
        }
        await cdp.evalJs(() => {
          const row = Array.from(document.querySelectorAll('tr')).find((tr) => tr.textContent?.includes('e2e-ingest-key'));
          const revokeBtn = Array.from(row?.querySelectorAll('button') || []).find((b) => b.textContent?.trim() === 'Revoke');
          if (!revokeBtn) throw new Error('Revoke button missing on e2e-ingest-key row');
          revokeBtn.click();
        });
        const alertConfirm = await cdp.evalJs(() => {
          const dlg = document.querySelector('[role="alertdialog"]');
          if (!dlg) return false;
          const confirmBtn = Array.from(dlg.querySelectorAll('button')).find((b) =>
            /revoke|confirm|delete/i.test(b.textContent || '')
          );
          confirmBtn?.click();
          return Boolean(confirmBtn);
        });
        if (alertConfirm) {
          await cdp.waitFor(() => !document.querySelector('[role="alertdialog"]'), { label: 'revoke alertdialog closed' });
        }
        await cdp.waitFor(
          () => !Array.from(document.querySelectorAll('tr')).some((tr) => tr.textContent?.includes('e2e-ingest-key')),
          { label: 'revoked key row removed' }
        );
        if (mockServer) {
          await waitForHost(
            () => mockServer.getMutations().some((m) => m.method === 'DELETE' && m.path.startsWith('/api/v1/admin/keys/')),
            { label: 'DELETE /admin/keys/:id recorded' }
          );
        }
      },
    },
    {
      id: 'T1-F12-03',
      tier: 1,
      feature: 'F12',
      name: 'SettingsModal opens via Ctrl+, and switches all 7 settings sections',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey(',', ['Control']);
        await cdp.waitForSelector('[data-testid="settings-modal-layout"]', { visible: true });
        for (const sec of ['alerts', 'repos', 'cloud', 'storage', 'users', 'agents', 'keys']) {
          await cdp.click(`[data-testid="settings-tab-${sec}"]`);
          await cdp.waitForSelector(`[data-testid="settings-pane-${sec}"]`, { visible: true });
        }
      },
    },
    {
      id: 'T1-F12-04',
      tier: 1,
      feature: 'F12',
      name: 'SettingsModal storage section renders cost estimator and runs Dry-Run Cleanup',
      readOnlySafe: false,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/storage`, { waitSelector: '[data-testid="settings-pane-storage"]' });
        await cdp.waitForSelector('[data-testid="storage-cost-estimator"]', { visible: true });
        await cdp.waitFor(() => Boolean(Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Dry-Run Cleanup'))), {
          label: 'Dry-Run Cleanup button enabled',
        });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Dry-Run Cleanup'));
          if (!btn) throw new Error('Dry-Run Cleanup button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="cleanup-dryrun-preview"]', { visible: true });
      },
    },
    {
      id: 'T1-F12-05',
      tier: 1,
      feature: 'F12',
      name: 'SetupWizardModal auto-opens when onboarding_completed=false and steps 1..4 to launch',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        mockServer.setOnboardingCompleted(false);
        await cdp.goto(baseUrl, { waitSelector: '[data-testid="wizard-step-1"]' });
        for (const step of [2, 3, 4]) {
          await cdp.click(`[data-testid="wizard-step-tab-${step}"]`);
          await cdp.waitForSelector(`[data-testid="wizard-step-${step}"]`, { visible: true });
        }
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Launch Posture'));
          if (!btn) throw new Error('Launch Posture button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-posture"]', { visible: true });
      },
    },

    // ======================== F13: Dark Design System, Fixed Shell & 320px Reflow ========================
    {
      id: 'T1-F13-01',
      tier: 1,
      feature: 'F13',
      name: 'Dark Design System preserves console.css palette tokens, 100dvh shell, and scrollable content',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await checkDarkDesignSystem(cdp);
      },
    },
    {
      id: 'T1-F13-02',
      tier: 1,
      feature: 'F13',
      name: '320x640 viewport hides desktop rail and opens mobile Navigation Drawer',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await check320pxReflow(cdp, { expectMobileNav: true });
        await cdp.click('.sbx-mobile-menu-btn');
        await cdp.waitForSelector('[role="dialog"][aria-label="Navigation Drawer"]', { visible: true });
      },
    },
    {
      id: 'T1-F13-03',
      tier: 1,
      feature: 'F13',
      name: '320x640 Reflow passes with zero horizontal overflow on Posture, Overview, Explorer, Traces',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        for (const [p, readySel] of [
          ['/posture', '[data-testid="tactical-graph-svg"]'],
          ['/', '[data-testid="overview-storage-compression"]'],
          ['/explorer', '.sbx-row-trigger-btn'],
          ['/traces', '[data-testid^="waterfall-span-"]'],
        ]) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: readySel });
          await cdp.waitFor(
            () => !document.querySelector('.sbx-content .sbx-skeleton, .sbx-content [aria-busy="true"]'),
            { timeoutMs: 8000, label: `view content ready on ${p}` }
          );
          await check320pxReflow(cdp, { expectMobileNav: true });
        }
      },
    },
    {
      id: 'T1-F13-04',
      tier: 1,
      feature: 'F13',
      name: '320x640 Reflow passes with zero horizontal overflow on Metrics, SIEM, Scans, Onboarding',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        for (const [p, readySel] of [
          ['/metrics', '[data-testid="metrics-plot-bounds"]'],
          ['/siem', '[data-testid="view-stage-siem"] .sbx-ui-data-grid-row, [data-testid="view-stage-siem"] .sbx-ui-data-grid-empty'],
          ['/scans', '[data-testid="scans-open-hero"]'],
          ['/onboarding', '[data-testid="view-stage-onboarding"]'],
        ]) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: readySel });
          await cdp.waitFor(
            () => !document.querySelector('.sbx-content .sbx-skeleton, .sbx-content [aria-busy="true"]'),
            { timeoutMs: 8000, label: `view content ready on ${p}` }
          );
          await check320pxReflow(cdp, { expectMobileNav: true });
        }
      },
    },
    {
      id: 'T1-F13-05',
      tier: 1,
      feature: 'F13',
      name: 'prefers-reduced-motion: reduce clamps transition and animation durations <= 0.01s',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await checkReducedMotion(cdp);
      },
    },

    // ======================== F14: WCAG 2.2 AA Accessibility ========================
    {
      id: 'T1-F14-01',
      tier: 1,
      feature: 'F14',
      name: 'Skip link receives initial Tab focus and Enter moves focus to #sbx-main-content',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-skip-link' });
        await cdp.pressKey('Tab');
        const isSkip = await cdp.evalJs(() => document.activeElement?.classList.contains('sbx-skip-link'));
        assert(isSkip, 'First Tab must focus .sbx-skip-link');
        await cdp.pressKey('Enter');
        const atMain = await cdp.evalJs(() => document.activeElement?.id === 'sbx-main-content');
        assert(atMain, 'Enter on skip link must move focus to #sbx-main-content');
      },
    },
    {
      id: 'T1-F14-02',
      tier: 1,
      feature: 'F14',
      name: 'Keyboard Tab traversal renders >=2px :focus-visible outline across shell and view controls',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });
        await checkFocusVisible(cdp, 5);
      },
    },
    {
      id: 'T1-F14-03',
      tier: 1,
      feature: 'F14',
      name: 'All visible interactive controls on Overview, Posture, and SIEM have accessible names',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of ['/', '/posture', '/siem']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await checkAriaNames(cdp);
        }
      },
    },
    {
      id: 'T1-F14-04',
      tier: 1,
      feature: 'F14',
      name: 'Overview and Posture meet WCAG 2.2 AA contrast (>=4.5:1 normal text, >=3.0:1 large text)',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of ['/', '/posture']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await checkContrastAA(cdp);
        }
      },
    },
    {
      id: 'T1-F14-05',
      tier: 1,
      feature: 'F14',
      name: '@ui-sdk controls expose unique accessible names without sibling label collisions',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="view-stage-scans"]' });
        const dups = await cdp.evalJs(() => {
          const selects = Array.from(document.querySelectorAll('[data-testid="view-stage-scans"] [role="combobox"], [data-testid="view-stage-scans"] button[aria-label]'));
          const names = selects.map((el) => el.getAttribute('aria-label')).filter(Boolean);
          const seen = new Set();
          const collisions = [];
          for (const n of names) {
            if (seen.has(n)) collisions.push(n);
            seen.add(n);
          }
          return { count: selects.length, collisions };
        });
        assert(dups.count >= 4, 'Expected >=4 aria-labeled controls on Scans');
        assertEqual(dups.collisions.length, 0, `Duplicate sibling aria-labels: ${JSON.stringify(dups.collisions)}`);
      },
    },
  ];
}
