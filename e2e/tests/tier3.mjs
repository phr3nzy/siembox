import {
  assert,
  assertEqual,
  assertIncludes,
  assertZeroRuntimeErrors,
  check320pxReflow,
  checkAriaNames,
  checkContrastAA,
  checkFocusVisible,
  checkLabelInName,
  requireAgentBridge,
  waitForHost,
} from '../lib/checks.mjs';

export function buildTier3Tests() {
  return [
    {
      id: 'T3-01',
      tier: 3,
      feature: 'F1+F2',
      name: 'CommandPalette -> View navigation switches to SIEM and updates URL cleanly',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.type('input[aria-label="Command Palette Search"]', 'SIEM');
        await cdp.pressKey('Enter');
        await cdp.waitForSelector('[data-testid="view-stage-siem"]', { visible: true });
        assertEqual(await cdp.evalJs(() => window.location.pathname), '/siem', 'SIEM route');
      },
    },
    {
      id: 'T3-02',
      tier: 3,
      feature: 'F2+F7',
      name: 'CommandPalette ad-hoc SiQL query opens Explorer and renders filtered rows',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.type('input[aria-label="Command Palette Search"]', "logs | where severity == 'ERROR'");
        await cdp.waitFor(
          () => document.querySelector('[role="listbox"][aria-label="Available Commands"]')?.textContent?.includes('SiQL presets'),
          { label: 'ad-hoc SiQL option' }
        );
        await cdp.pressKey('Enter');
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
        await cdp.waitFor(() => document.querySelectorAll('.sbx-row-trigger-btn').length >= 1, { label: 'filtered Explorer rows' });
      },
    },
    {
      id: 'T3-03',
      tier: 3,
      feature: 'F5+F7+F8+F9',
      name: 'Overview streams panel pivots cleanly to Explorer, Traces, and Metrics',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const [btnText, stage] of [
          ['Explorer', 'view-stage-explorer'],
          ['Traces', 'view-stage-traces'],
          ['Metrics', 'view-stage-metrics'],
        ]) {
          await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-streams-panel"]' });
          await cdp.evalJs((t) => {
            const btn = Array.from(document.querySelectorAll('[data-testid="overview-streams-panel"] button')).find((b) =>
              b.textContent?.includes(t)
            );
            if (!btn) throw new Error(`Stream pivot ${t} missing`);
            btn.click();
          }, btnText);
          await cdp.waitForSelector(`[data-testid="${stage}"]`, { visible: true });
        }
      },
    },
    {
      id: 'T3-04',
      tier: 3,
      feature: 'F5+F10',
      name: 'Overview MITRE tactic cell pivots directly into SIEM MITRE ATT&CK matrix',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="overview-tactic-TA0001"]' });
        await cdp.click('[data-testid="overview-tactic-TA0001"]');
        await cdp.waitForSelector('[data-testid="view-stage-siem"]', { visible: true });
        await cdp.waitFor(() => window.location.pathname.startsWith('/siem'), { label: '/siem pivot' });
      },
    },
    {
      id: 'T3-05',
      tier: 3,
      feature: 'F6+F11',
      name: 'Posture TacticalGraph node -> Asset Dossier finding highlights code line loc-line-142',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="tactical-node-service:checkout-api"]' });
        await cdp.click('[data-testid="tactical-node-service:checkout-api"]');
        await cdp.waitForSelector('[data-testid="command-tactical-dossier"]', { visible: true });
        await cdp.waitForSelector('[data-testid="loc-line-142"][data-highlighted="true"]', { visible: true });
      },
    },
    {
      id: 'T3-06',
      tier: 3,
      feature: 'F6+F10',
      name: 'Posture Attack Story -> Promote to Case creates case visible in SIEM Caseboard',
      readOnlySafe: false,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/posture`, { waitSelector: '[data-testid="command-stories-hero"]' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Inspect lead story'))?.click());
        await cdp.waitForSelector('[data-testid="command-story-inspector"]', { visible: true });
        await cdp.evalJs(() =>
          Array.from(document.querySelectorAll('[data-testid="command-story-inspector"] button'))
            .find((b) => b.textContent?.includes('Promote to Case'))
            ?.click()
        );
        await cdp.waitFor(() => document.body.textContent?.includes('case-'), { label: 'case badge created' });
        await cdp.goto(`${baseUrl}/siem/cases`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await cdp.waitFor(() => document.body.textContent?.includes('Anomalous Egress'), { label: 'promoted case in SIEM' });
      },
    },
    {
      id: 'T3-07',
      tier: 3,
      feature: 'F6+F12',
      name: 'Posture Asset Dossier Trust in Baseline records trusted baseline mutation',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/posture?asset=service:checkout-api`, { waitSelector: '[data-testid="command-tactical-dossier"]' });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Trust in Baseline'));
          if (!btn) throw new Error('Trust in Baseline button missing');
          btn.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.path.includes('/command/baselines/trust')), {
            label: 'baseline trust POST',
          });
        }
      },
    },
    {
      id: 'T3-08',
      tier: 3,
      feature: 'F7+F8',
      name: 'Explorer row drawer Jump to Trace pivots to Traces Waterfall focused on trace_id',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '.sbx-row-trigger-btn' });
        await cdp.click('.sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="explorer-row-drawer"] button')).find(
            (b) => b.textContent?.includes('Inspect Span') || b.textContent?.includes('Jump to Trace')
          );
          if (!btn) throw new Error('Jump to Trace / Inspect Span button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-traces"]', { visible: true });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true });
      },
    },
    {
      id: 'T3-09',
      tier: 3,
      feature: 'F8+F7',
      name: 'Traces active-span-inspector Query Trace Logs in Explorer pivots back with trace_id filter',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/traces`, { waitSelector: '[data-testid="active-span-inspector"]' });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="active-span-inspector"] button')).find((b) =>
            b.textContent?.includes('Query Trace Logs in Explorer')
          );
          if (!btn) throw new Error('Query Trace Logs in Explorer button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
        const siql = await cdp.evalJs(() => document.querySelector('.sbx-siql-input')?.value || '');
        assertIncludes(siql, 'trace_id', 'Explorer SiQL populated with trace_id');
      },
    },
    {
      id: 'T3-10',
      tier: 3,
      feature: 'F9+F8',
      name: 'Metrics Trace exemplar click pivots directly to Traces Waterfall',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid^="exemplar-"]' });
        await cdp.click('[data-testid^="exemplar-"]');
        await cdp.waitForSelector('[data-testid="view-stage-traces"]', { visible: true });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true });
      },
    },
    {
      id: 'T3-11',
      tier: 3,
      feature: 'F10+F3',
      name: 'SIEM MITRE cell T1190 -> Filter Signals Queue pivots to filtered Signals tab',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/siem/mitre`, { waitSelector: '[data-testid="mitre-cell-T1190"]' });
        await cdp.click('[data-testid="mitre-cell-T1190"]');
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Filter Signals Queue'));
          if (!btn) throw new Error('Filter Signals Queue button missing');
          btn.click();
        });
        await cdp.waitFor(() => window.location.search.includes('technique=T1190'), { label: 'technique=T1190 filter' });
      },
    },
    {
      id: 'T3-12',
      tier: 3,
      feature: 'F10+F2',
      name: 'SIEM Promote Signal to Case modal creates new case and navigates to Caseboard',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find(
            (b) =>
              b.textContent?.includes('Promote to Case') ||
              b.getAttribute('aria-label')?.startsWith('Case from signal') ||
              b.textContent?.trim() === 'Case'
          );
          if (!btn) throw new Error('Case / Promote to Case button missing');
          btn.click();
        });
        await cdp.waitForSelector('[role="dialog"][aria-label="Promote Signal to Case"]', { visible: true });
        await cdp.evalJs(() => {
          const submit = Array.from(document.querySelectorAll('[role="dialog"] button')).find(
            (b) => b.textContent?.includes('Create Case') || b.type === 'submit'
          );
          submit?.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.method === 'POST' && m.path === '/api/v1/siem/cases'), {
            label: 'POST /api/v1/siem/cases',
          });
        }
      },
    },
    {
      id: 'T3-13',
      tier: 3,
      feature: 'F11+F10',
      name: 'Scans LIVE runtime-exposed finding -> Promote Scan Finding to Case modal creates case',
      readOnlySafe: false,
      async run({ cdp, baseUrl, mockServer }) {
        await cdp.goto(`${baseUrl}/scans?runtime=1`, { waitSelector: '[data-finding-id]' });
        if (mockServer) mockServer.clearMutations();
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-finding-id] button')).find((b) => b.textContent?.trim() === 'Case');
          if (!btn) throw new Error('Case button missing');
          btn.click();
        });
        await cdp.waitForSelector('[role="dialog"][aria-label="Promote Scan Finding to Case"]', { visible: true });
        await cdp.evalJs(() => {
          const submit = Array.from(document.querySelectorAll('[role="dialog"] button')).find(
            (b) => b.textContent?.includes('Create Case') || b.type === 'submit'
          );
          submit?.click();
        });
        if (mockServer) {
          await waitForHost(() => mockServer.getMutations().some((m) => m.method === 'POST' && m.path === '/api/v1/siem/cases'), {
            label: 'POST /api/v1/siem/cases from Scans',
          });
        }
      },
    },
    {
      id: 'T3-14',
      tier: 3,
      feature: 'F4+F1',
      name: 'Agent Bridge snapshot() and query() track active view across Overview -> Explorer -> SIEM',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await requireAgentBridge(cdp);
        const s1 = await cdp.evalJs(() => window.__SIEMBOX_AGENT__.snapshot().length);
        assert(s1 > 0, 'Overview snapshot non-empty');
        await cdp.goto(`${baseUrl}/explorer`, { waitSelector: '[data-testid="view-stage-explorer"]' });
        const qExp = await cdp.evalJs(async () => await window.__SIEMBOX_AGENT__.query({ text: 'Run Query' }));
        assert(Array.isArray(qExp) && qExp.length >= 1, 'Agent query finds Explorer Run Query button');
        await cdp.goto(`${baseUrl}/siem`, { waitSelector: '[data-testid="view-stage-siem"]' });
        const qSiem = await cdp.evalJs(async () => await window.__SIEMBOX_AGENT__.query({ text: 'MITRE' }));
        assert(Array.isArray(qSiem) && qSiem.length >= 1, 'Agent query finds SIEM MITRE tab');
      },
    },
    {
      id: 'T3-15',
      tier: 3,
      feature: 'F4+F12',
      name: 'Agent Bridge opens SettingsModal and inspects settings controls via query/snapshot',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await requireAgentBridge(cdp);
        const res = await cdp.evalJs(async () => {
          const r = await window.__SIEMBOX_AGENT__.act({ steps: [{ ref: 'Open Settings', action: 'press' }] });
          await new Promise((x) => setTimeout(x, 80));
          const q = await window.__SIEMBOX_AGENT__.query({ text: 'Storage' });
          return { r, hasSettings: Boolean(document.querySelector('[data-testid="settings-modal-layout"]')), qLen: q?.length || 0 };
        });
        assert(res.r?.ok === true && res.hasSettings, 'Agent opened SettingsModal');
        assert(res.qLen >= 1, 'Agent queried Storage section inside SettingsModal');
      },
    },
    {
      id: 'T3-16',
      tier: 3,
      feature: 'F13+F7',
      name: '320x640 Mobile Navigation Drawer -> Explorer -> Row Drawer maintains zero overflow',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(baseUrl, { waitSelector: '.sbx-mobile-menu-btn' });
        await cdp.click('.sbx-mobile-menu-btn');
        await cdp.waitForSelector('[role="dialog"][aria-label="Navigation Drawer"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"][aria-label="Navigation Drawer"] button')).find((b) =>
            b.textContent?.includes('Explorer')
          );
          btn?.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
        await cdp.waitForSelector('.sbx-row-trigger-btn', { visible: true });
        await cdp.evalJs(() => document.querySelector('.sbx-row-trigger-btn')?.click());
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        await check320pxReflow(cdp, { expectMobileNav: true });
      },
    },
    {
      id: 'T3-17',
      tier: 3,
      feature: 'F12+F7',
      name: 'SettingsModal AI Agents & Audit Trail Query in Explorer pivots to Explorer audit query',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(`${baseUrl}/settings/agents`, { waitSelector: '[data-testid="settings-pane-agents"]' });
        await cdp.waitFor(
          () => Boolean(Array.from(document.querySelectorAll('[data-testid="settings-pane-agents"] button')).find((b) => b.textContent?.includes('Query in Explorer'))),
          { label: 'Query in Explorer button' }
        );
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="settings-pane-agents"] button')).find((b) =>
            b.textContent?.includes('Query in Explorer')
          );
          if (!btn) throw new Error('Query in Explorer button missing');
          btn.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });
        const siql = await cdp.evalJs(() => document.querySelector('.sbx-siql-input')?.value || '');
        assertIncludes(siql.toLowerCase(), 'audit', 'Explorer SiQL populated with audit source');
      },
    },
    {
      id: 'T3-18',
      tier: 3,
      feature: 'F14+F13',
      name: 'Full-app WCAG 2.2 AA contrast, ARIA names, Label-in-Name, unique names, and :focus-visible sweep across all 8 views + Settings + CommandPalette',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const p of [
          '/posture',
          '/',
          '/explorer',
          '/traces',
          '/traces?mode=topology',
          '/metrics',
          '/siem',
          '/siem/mitre',
          '/siem/entities',
          '/siem/rules',
          '/siem/cases',
          '/siem/webhooks',
          '/scans',
          '/scans/runs',
          '/scans/ci',
          '/onboarding',
          '/settings/alerts',
          '/settings/repos',
          '/settings/cloud',
          '/settings/storage',
          '/settings/users',
          '/settings/agents',
          '/settings/keys',
        ]) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '.sbx-shell' });
          await cdp.waitFor(
            (routePath) => {
              if (
                document.querySelector(
                  '.sbx-content .sbx-skeleton, .sbx-content [aria-busy="true"], [role="dialog"] .sbx-skeleton'
                )
              ) {
                return false;
              }
              const dlg = document.querySelector('[role="dialog"]');
              if (dlg) {
                if (dlg.hasAttribute('data-starting-style') || getComputedStyle(dlg).opacity !== '1') {
                  return false;
                }
                if (routePath === '/settings/agents') {
                  const auditReady =
                    document.querySelectorAll('.sbx-m3b-audit-row').length > 0 ||
                    Boolean(
                      document
                        .querySelector('[data-testid="settings-audit-table"]')
                        ?.textContent?.includes('No audit records')
                    );
                  if (!auditReady) return false;
                  const verifyBtn = Array.from(dlg.querySelectorAll('button')).find((b) =>
                    b.textContent?.includes('Verify Chain Integrity')
                  );
                  if (!verifyBtn || verifyBtn.disabled) return false;
                }
                const finiteAnims =
                  typeof dlg.getAnimations === 'function'
                    ? dlg
                        .getAnimations({ subtree: true })
                        .filter((a) => a.effect?.getComputedTiming?.().iterations !== Infinity)
                    : [];
                if (!finiteAnims.every((a) => a.playState !== 'running')) return false;
              }
              return true;
            },
            { timeoutMs: 8000, label: `view hydration on ${p}` },
            p
          );
          await new Promise((r) => setTimeout(r, 80));
          await checkAriaNames(cdp, 'body', { checkDuplicates: true });
          await checkLabelInName(cdp);
          await checkContrastAA(cdp);
          if (p === '/explorer') {
            await cdp.waitForSelector('.sbx-row-trigger-btn', { visible: true });
            await cdp.evalJs(() => {
              const trigger = document.querySelector('.sbx-row-trigger-btn');
              if (!trigger) throw new Error('Explorer first row trigger missing');
              trigger.click();
            });
            await cdp.waitFor(
              () => {
                const drawer = document.querySelector('[data-testid="explorer-row-drawer"]');
                return Boolean(drawer && drawer.querySelector('.sbx-explorer-attr-chip-text'));
              },
              { timeoutMs: 8000, label: 'Explorer row detail drawer opened' }
            );
            await checkAriaNames(cdp, '[data-testid="explorer-row-drawer"]', { checkDuplicates: true });
            await checkLabelInName(cdp, 'body');
            await checkContrastAA(cdp, '[data-testid="explorer-row-drawer"]');
          }
        }
        // Verify AuthModal (Email & password + API key tabs) passes ARIA names, Label-in-Name, and contrast
        await cdp.goto(`${baseUrl}/`, { waitSelector: '.sbx-shell' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"] [role="option"]')).find((b) =>
            b.textContent?.includes('Sign in with credentials or API key')
          );
          if (!btn) throw new Error('CommandPalette Sign in option missing');
          btn.click();
        });
        await cdp.waitFor(
          () => {
            const dlg = document.querySelector('[role="dialog"][aria-label="Sign in"]');
            if (!dlg || dlg.hasAttribute('data-starting-style') || getComputedStyle(dlg).opacity !== '1') {
              return false;
            }
            const finiteAnims =
              typeof dlg.getAnimations === 'function'
                ? dlg
                    .getAnimations({ subtree: true })
                    .filter((a) => a.effect?.getComputedTiming?.().iterations !== Infinity)
                : [];
            return finiteAnims.every((a) => a.playState !== 'running');
          },
          { timeoutMs: 8000, label: 'AuthModal settled' }
        );
        await checkAriaNames(cdp, '[role="dialog"]', { checkDuplicates: true });
        await checkLabelInName(cdp, '[role="dialog"]');
        await checkContrastAA(cdp, '[role="dialog"]');
        await cdp.evalJs(() => {
          const tab = Array.from(document.querySelectorAll('[role="dialog"] [role="tab"]')).find((t) =>
            t.textContent?.includes('API key')
          );
          if (!tab) throw new Error('AuthModal API key tab missing');
          tab.click();
        });
        await cdp.waitForSelector('#sbx-auth-key', { visible: true });
        await checkAriaNames(cdp, '[role="dialog"]', { checkDuplicates: true });
        await checkLabelInName(cdp, '[role="dialog"]');
        await checkContrastAA(cdp, '[role="dialog"]');
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="dialog"][aria-label="Sign in"]'), {
          label: 'AuthModal closed',
        });

        // Verify SetupWizardModal (Steps 1-4) passes ARIA names, Label-in-Name, and contrast
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"] [role="option"]')).find((b) =>
            b.textContent?.includes('Guided Setup Wizard')
          );
          if (!btn) throw new Error('CommandPalette Guided Setup Wizard option missing');
          btn.click();
        });
        await cdp.waitFor(
          () => {
            const dlg = document.querySelector('[role="dialog"][aria-label="Guided Setup Wizard"]');
            if (!dlg || dlg.hasAttribute('data-starting-style') || getComputedStyle(dlg).opacity !== '1') {
              return false;
            }
            return Boolean(dlg.querySelector('[data-testid="wizard-step-1"]'));
          },
          { timeoutMs: 8000, label: 'SetupWizardModal opened' }
        );
        for (const step of [1, 2, 3, 4]) {
          await cdp.evalJs((s) => {
            const tab = document.querySelector(`[data-testid="wizard-step-tab-${s}"]`);
            if (!tab) throw new Error(`SetupWizardModal tab ${s} missing`);
            tab.click();
          }, step);
          await cdp.waitFor(
            (s) => {
              const dlg = document.querySelector('[role="dialog"][aria-label="Guided Setup Wizard"]');
              if (!dlg || dlg.hasAttribute('data-starting-style') || getComputedStyle(dlg).opacity !== '1') {
                return false;
              }
              if (!dlg.querySelector(`[data-testid="wizard-step-${s}"]`)) return false;
              const finiteAnims =
                typeof dlg.getAnimations === 'function'
                  ? dlg
                      .getAnimations({ subtree: true })
                      .filter((a) => a.effect?.getComputedTiming?.().iterations !== Infinity)
                  : [];
              return finiteAnims.every((a) => a.playState !== 'running');
            },
            { timeoutMs: 8000, label: `SetupWizardModal step ${step} settled` },
            step
          );
          await checkAriaNames(cdp, '[role="dialog"]', { checkDuplicates: true });
          await checkLabelInName(cdp, '[role="dialog"]');
          await checkContrastAA(cdp, '[role="dialog"]');
        }
        await cdp.pressKey('Escape');
        await cdp.waitFor(() => !document.querySelector('[role="dialog"][aria-label="Guided Setup Wizard"]'), {
          label: 'SetupWizardModal closed',
        });

        // Verify CommandPalette subpage (← Back) passes ARIA names and Label-in-Name
        await cdp.goto(`${baseUrl}/`, { waitSelector: '.sbx-shell' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"] button')).find((b) =>
            b.textContent?.includes('Browse SIQL Presets & Templates')
          );
          if (!btn) throw new Error('CommandPalette SIQL subpage trigger missing');
          btn.click();
        });
        await cdp.waitForSelector('button[aria-label="Back to root commands"]', { visible: true });
        await checkAriaNames(cdp, '[role="dialog"]', { checkDuplicates: true });
        await checkLabelInName(cdp, '[role="dialog"]');
        await cdp.pressKey('Escape');
        // Verify sortable DataGridColumn headers are keyboard-focusable on SIEM & Scans
        for (const p of ['/siem', '/scans']) {
          await cdp.goto(`${baseUrl}${p}`, { waitSelector: '[role="columnheader"][data-sortable]' });
          const headerInfo = await cdp.evalJs(() => {
            const cols = Array.from(document.querySelectorAll('[role="columnheader"][data-sortable]'));
            return {
              count: cols.length,
              unfocusable: cols.filter(
                (c) => c.tabIndex < 0 && !c.querySelector('button, a[href], [tabindex]:not([tabindex="-1"])')
              ).length,
            };
          });
          assert(headerInfo.count >= 5, `Expected >=5 sortable columnheaders on ${p}, got ${headerInfo.count}`);
          assertEqual(headerInfo.unfocusable, 0, `All sortable columnheaders on ${p} must be keyboard-focusable`);
        }
        await checkFocusVisible(cdp, 3);
        assertZeroRuntimeErrors(cdp);
      },
    },
  ];
}
