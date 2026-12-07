import {
  assert,
  assertEqual,
  assertIncludes,
  assertUiSdkSlot,
  assertZeroRuntimeErrors,
  check320pxReflow,
  checkContrastAA,
  checkDarkDesignSystem,
  requireAgentBridge,
} from '../lib/checks.mjs';

export function buildTier4Tests() {
  return [
    {
      id: 'T4-01',
      tier: 4,
      feature: 'F1+F2+F5+F6+F10+F13',
      name: 'Scenario 1 — Incident Triage: Overview -> Posture TacticalGraph -> Asset Dossier -> Promote Story to Case',
      readOnlySafe: true,
      async run({ cdp, baseUrl, mockServer, readOnly }) {
        await cdp.goto(`${baseUrl}/`, { waitSelector: '[data-testid="view-stage-overview"]' });
        await checkDarkDesignSystem(cdp);
        const ver = await cdp.evalJs(() => document.querySelector('.sbx-version-tag')?.textContent?.trim());
        assertEqual(ver, 'v2.4.0', 'Console version tag');

        // Navigate to Posture via keyboard shortcut 1
        await cdp.pressKey('1');
        await cdp.waitForSelector('[data-testid="command-center-root"]', { visible: true });
        if (mockServer && !readOnly) {
          await cdp.waitForSelector('[data-testid="tactical-node-service:checkout-api"]', { visible: true });

          // Inspect checkout-api node & verify highlighted code line in Dossier
          await cdp.click('[data-testid="tactical-node-service:checkout-api"]');
          await cdp.waitForSelector('[data-testid="command-tactical-dossier"]', { visible: true });
          await cdp.waitForSelector('[data-testid="loc-line-142"][data-highlighted="true"]', { visible: true });
        } else {
          await cdp.waitForSelector('[data-testid^="tactical-node-"]', { visible: true });
          await cdp.click('[data-testid^="tactical-node-"]');
          await cdp.waitForSelector('[data-testid="command-tactical-dossier"]', { visible: true });
          const dossierLen = await cdp.evalJs(
            () => (document.querySelector('[data-testid="command-tactical-dossier"]')?.textContent || '').trim().length
          );
          assert(dossierLen > 0, 'Expected non-empty Tactical Dossier inspection panel');
        }

        // Inspect lead story & promote to case (skip actual POST in --read-only live mode)
        const hasLeadStory = await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Inspect lead story'));
          if (!btn) return false;
          btn.click();
          return true;
        });
        if (hasLeadStory || !readOnly) {
          assert(hasLeadStory, 'Expected Inspect lead story button');
          await cdp.waitForSelector('[data-testid="command-story-inspector"]', { visible: true });
        }
        if (!readOnly) {
          await cdp.evalJs(() =>
            Array.from(document.querySelectorAll('[data-testid="command-story-inspector"] button'))
              .find((b) => b.textContent?.includes('Promote to Case'))
              ?.click()
          );
          await cdp.waitFor(() => document.body.textContent?.includes('case-'), { label: 'Story promoted to case' });
          await cdp.goto(`${baseUrl}/siem/cases`, { waitSelector: '[data-testid="view-stage-siem"]' });
          await cdp.waitFor(() => document.body.textContent?.includes('Anomalous Egress'), { label: 'Promoted case in SIEM Caseboard' });
        }
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T4-02',
      tier: 4,
      feature: 'F1+F2+F3+F7+F8',
      name: 'Scenario 2 — Threat Hunting: CommandPalette SiQL -> Explorer Histogram & Facets -> Trace Waterfall -> Correlated Logs',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.goto(baseUrl, { waitSelector: '.sbx-topbar-user, .sbx-demo-banner, .sbx-modal, [role="dialog"]' });
        await cdp.pressKey('k', ['Control']);
        await cdp.waitForSelector('input[aria-label="Command Palette Search"]', { visible: true });
        await cdp.type('input[aria-label="Command Palette Search"]', "logs | where severity == 'ERROR'");
        await cdp.pressKey('Enter');
        await cdp.waitForSelector('[data-testid="view-stage-explorer"]', { visible: true });

        // Brush histogram & inspect row drawer -> jump to Trace
        await cdp.waitForSelector('[role="img"][aria-label="Event volume histogram"] g', { visible: true });
        const pts = await cdp.evalJs(() => {
          const gs = Array.from(document.querySelectorAll('[role="img"][aria-label="Event volume histogram"] g'));
          if (gs.length < 10) return null;
          const a = gs[3].getBoundingClientRect();
          const b = gs[9].getBoundingClientRect();
          return { x1: a.left + a.width / 2, y1: a.top + a.height / 2, x2: b.left + b.width / 2, y2: a.top + b.height / 2 };
        });
        assert(pts, 'Expected >=10 histogram bin <g> bars');
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pts.x1, y: pts.y1, buttons: 0 });
        await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: pts.x1, y: pts.y1, button: 'left', clickCount: 1, buttons: 1 });
        await new Promise((r) => setTimeout(r, 40));
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pts.x2, y: pts.y2, button: 'left', buttons: 1 });
        await new Promise((r) => setTimeout(r, 40));
        await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: pts.x2, y: pts.y2, button: 'left', clickCount: 1, buttons: 0 });
        await cdp.waitForSelector('.sbx-row-trigger-btn', { visible: true });
        await cdp.click('.sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="explorer-row-drawer"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[data-testid="explorer-row-drawer"] button')).find(
            (b) => b.textContent?.includes('Inspect Span') || b.textContent?.includes('Jump to Trace')
          );
          if (!btn) throw new Error('Jump to Trace button missing');
          btn.click();
        });

        // Verify @ui-sdk Waterfall treegrid & Correlated Logs -> pivot back to Explorer
        await cdp.waitForSelector('[data-testid="view-stage-traces"]', { visible: true });
        await cdp.waitForSelector('[role="treegrid"]', { visible: true, timeoutMs: 8000 });
        await cdp.waitForSelector('[data-testid^="waterfall-span-"]', { visible: true, timeoutMs: 8000 });
        await assertUiSdkSlot(cdp, '[role="treegrid"]', { role: 'treegrid' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Correlated Logs'))?.click());
        await cdp.waitFor(() => document.body.textContent?.includes('UNION SELECT'), { label: 'correlated log visible' });
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T4-03',
      tier: 4,
      feature: 'F2+F3+F10+F14',
      name: 'Scenario 3 — Detection Engineering & Case Response: SIEM MITRE Cell -> Bulk Selection -> Rule Studio Split & Replay -> Case Note',
      readOnlySafe: true,
      async run({ cdp, baseUrl, readOnly }) {
        await cdp.goto(`${baseUrl}/siem/mitre`, { waitSelector: '[data-testid="mitre-cell-T1190"]' });
        await cdp.click('[data-testid="mitre-cell-T1190"]');
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Filter Signals Queue'))?.click());
        await cdp.waitFor(() => window.location.search.includes('technique=T1190'), { label: 'technique filter applied' });

        // Verify bulk selection presence
        const hasBulk = await cdp.evalJs(() =>
          Boolean(document.querySelector('[data-slot="data-grid"] [role="checkbox"], [data-slot="data-grid"] input[type="checkbox"], [aria-label*="Select"]'))
        );
        assert(hasBulk, 'Expected bulk selection controls in SIEM Signals');

        // Navigate to Rule Studio & verify Resizable split + Replay
        await cdp.goto(`${baseUrl}/siem/rules`, { waitSelector: '[data-testid="view-stage-siem"]' });
        await assertUiSdkSlot(cdp, '[data-testid="view-stage-siem"] [role="separator"][data-slot]', { role: 'separator' });
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Load Sample Attack Fixtures'))?.click());
        await cdp.evalJs(() => Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Run Replay'))?.click());
        await cdp.waitFor(() => document.body.textContent?.includes('Matched'), { label: 'replay result' });

        if (!readOnly) {
          await cdp.goto(`${baseUrl}/siem/cases`, { waitSelector: '[data-testid="view-stage-siem"]' });
          await cdp.type('input[placeholder*="note" i], textarea[placeholder*="note" i]', 'Scenario 3 verified rule replay');
          await cdp.evalJs(() =>
            Array.from(document.querySelectorAll('button'))
              .find((b) => b.textContent?.includes('Add case note') || b.textContent?.includes('Add Note'))
              ?.click()
          );
          await cdp.waitFor(() => document.body.textContent?.includes('Scenario 3 verified rule replay'), { label: 'case note added' });
        }
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T4-04',
      tier: 4,
      feature: 'F2+F9+F11+F13',
      name: 'Scenario 4 — AppSec Exposure-to-Fix: Metrics Exemplar -> Scans Runtime-Exposed CVE -> Remediation Popover -> Resolve',
      readOnlySafe: true,
      async run({ cdp, baseUrl, readOnly }) {
        await cdp.goto(`${baseUrl}/metrics`, { waitSelector: '[data-testid^="exemplar-"]' });
        await cdp.click('[data-testid^="exemplar-"]');
        await cdp.waitForSelector('[data-testid="view-stage-traces"]', { visible: true });

        await cdp.goto(`${baseUrl}/scans?runtime=1`, { waitSelector: '[data-finding-id]' });
        await cdp.click('[data-finding-id] .sbx-row-trigger-btn');
        await cdp.waitForSelector('[data-testid="finding-detail-drawer"]', { visible: true });
        if (!readOnly) {
          await cdp.evalJs(() =>
            Array.from(document.querySelectorAll('[data-testid="finding-detail-drawer"] button'))
              .find((b) => b.textContent?.trim() === 'Resolve')
              ?.click()
          );
        }
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T4-05',
      tier: 4,
      feature: 'F2+F4+F12+F14',
      name: 'Scenario 5 — Agent-Assisted Inspection & Guarded Admin Audit: snapshot/query/act + data-agent-confirm & secret redaction',
      readOnlySafe: true,
      async run({ cdp, baseUrl, mockServer, readOnly }) {
        await cdp.goto(`${baseUrl}/settings/keys`, { waitSelector: '[data-testid="settings-pane-keys"]' });
        await requireAgentBridge(cdp);

        // 1. Inspect via snapshot & query
        const snapCount = await cdp.evalJs(() => window.__SIEMBOX_AGENT__.snapshot().length);
        assert(snapCount > 0, 'Agent snapshot must return active components');
        const qRes = await cdp.evalJs(async () => await window.__SIEMBOX_AGENT__.query({ text: 'Alerts' }));
        assert(Array.isArray(qRes) && qRes.length > 0, 'Agent query({ text: "Alerts" }) must return results');

        // 2. Attempt unapproved destructive act on data-agent-confirm control (skip owner-only DOM requirement if demo-locked in --read-only)
        const keysReadOnly = await cdp.evalJs(() => Boolean(document.querySelector('[data-testid="settings-keys-readonly"]')));
        if (readOnly && keysReadOnly) {
          const hasConfirm = await cdp.evalJs(() => Boolean(document.querySelector('[data-agent-confirm]')));
          if (hasConfirm) {
            const guardRes = await cdp.evalJs(async () => {
              const btn = document.querySelector('[data-agent-confirm]');
              const ref = btn.getAttribute('aria-label') || btn.textContent?.trim();
              return await window.__SIEMBOX_AGENT__.act({ steps: [{ ref, action: 'press' }] });
            });
            assertEqual(guardRes.ok, false, 'Unapproved destructive act must be rejected');
            const errMsg = typeof guardRes.error === 'string' ? guardRes.error : guardRes.error?.message || JSON.stringify(guardRes.error || '');
            assert(
              /confirm|person|refused|allow|denied|approval/i.test(errMsg) && !/not found|ambiguous|names \d+/i.test(errMsg),
              `Expected confirmation/approval denial error, got: ${errMsg}`
            );
          }
        } else {
          if (mockServer) mockServer.clearMutations();
          const guardRes = await cdp.evalJs(async () => {
            const btn = document.querySelector('[data-agent-confirm]');
            if (!btn) return { missing: true };
            const ref = btn.getAttribute('aria-label') || btn.textContent?.trim();
            return await window.__SIEMBOX_AGENT__.act({ steps: [{ ref, action: 'press' }] });
          });
          assert(!guardRes.missing, 'Expected data-agent-confirm control in Settings');
          assertEqual(guardRes.ok, false, 'Unapproved destructive act must be rejected');
          const errMsg = typeof guardRes.error === 'string' ? guardRes.error : guardRes.error?.message || JSON.stringify(guardRes.error || '');
          assert(
            /confirm|person|refused|allow|denied|approval/i.test(errMsg) && !/not found|ambiguous|names \d+/i.test(errMsg),
            `Expected confirmation/approval denial error, got: ${errMsg}`
          );
          if (mockServer) assertEqual(mockServer.getMutations().length, 0, 'Zero backend mutations on blocked agent action');
        }

        // 3. Verify secret redaction in Settings (owner) or AuthModal #sbx-auth-password (demo read-only)
        await cdp.goto(`${baseUrl}/settings/alerts`, { waitSelector: '[data-testid="settings-pane-alerts"]' });
        const alertsReadOnly = await cdp.evalJs(() => Boolean(document.querySelector('[data-testid="settings-alerts-readonly"]')));
        const useDemoAuthModal = Boolean(readOnly && alertsReadOnly);
        if (useDemoAuthModal) {
          await cdp.pressKey('Escape');
          await cdp.waitFor(() => !document.querySelector('[data-testid="settings-modal-layout"]'), { label: 'SettingsModal closed' });
          await cdp.evalJs(() => {
            const signIn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Sign in');
            if (!signIn) throw new Error('Sign in button missing in Demo Mode');
            signIn.click();
          });
          await cdp.waitForSelector('#sbx-auth-password', { visible: true });
        }

        const secretCheck = await cdp.evalJs(async (authPwdOnly) => {
          const pwd = authPwdOnly
            ? document.querySelector('#sbx-auth-password, [data-agent-secret]')
            : document.querySelector('input[type="password"], [data-agent-secret]');
          if (!pwd) return { missing: true };
          const events = [];
          const unsub = window.__SIEMBOX_AGENT__.subscribe((ev) => events.push(ev));
          const ref =
            pwd.getAttribute('aria-label') ||
            (pwd.id ? document.querySelector(`label[for="${CSS.escape(pwd.id)}"]`)?.textContent?.trim() : null) ||
            pwd.id ||
            'Secret';
          const actRes = await window.__SIEMBOX_AGENT__.act({ steps: [{ ref, action: 'setValue', args: ['top_secret_999'] }] });
          const snapStr = JSON.stringify(window.__SIEMBOX_AGENT__.snapshot());
          unsub();
          return {
            missing: false,
            actOk: actRes?.ok === true,
            actRes,
            leaked:
              snapStr.includes('top_secret_999') ||
              JSON.stringify(actRes).includes('top_secret_999') ||
              JSON.stringify(events).includes('top_secret_999'),
          };
        }, useDemoAuthModal);
        assert(!secretCheck.missing, 'Expected password / [data-agent-secret] input');
        assert(secretCheck.actOk, `Expected agent.act(setValue) on secret input to succeed (ok=true), got ${JSON.stringify(secretCheck.actRes)}`);
        assert(!secretCheck.leaked, 'Secret must be redacted across Agent Bridge');
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'T4-06',
      tier: 4,
      feature: 'F1+F2+F6+F11+F12+F13+F14',
      name: 'Scenario 6 — Mobile On-Call Flow (320x640) & Live Read-Only Smoke (Posture -> Scans -> Settings + WCAG AA)',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(baseUrl, { waitSelector: '.sbx-shell' });

        // Verify v2.4.0, dark design system, and 320px Reflow
        const version = await cdp.evalJs(() => document.querySelector('.sbx-version-tag')?.textContent?.trim());
        assertEqual(version, 'v2.4.0', 'Live/local version tag');
        await checkDarkDesignSystem(cdp);
        await check320pxReflow(cdp, { expectMobileNav: true });

        // Mobile Drawer -> Posture -> Scans -> Settings Audit
        await cdp.click('.sbx-mobile-menu-btn');
        await cdp.waitForSelector('[role="dialog"][aria-label="Navigation Drawer"]', { visible: true });
        await cdp.evalJs(() => {
          const btn = Array.from(document.querySelectorAll('[role="dialog"][aria-label="Navigation Drawer"] button')).find((b) =>
            b.textContent?.includes('Posture')
          );
          btn?.click();
        });
        await cdp.waitForSelector('[data-testid="view-stage-posture"]', { visible: true });
        await check320pxReflow(cdp, { expectMobileNav: true });

        await cdp.goto(`${baseUrl}/scans`, { waitSelector: '[data-testid="view-stage-scans"]' });
        await check320pxReflow(cdp, { expectMobileNav: true });

        await cdp.goto(`${baseUrl}/settings/agents`, { waitSelector: '[data-testid="settings-audit-table"]' });
        await cdp.waitFor(
          () => {
            const dlg = document.querySelector('[role="dialog"]');
            if (!dlg || dlg.hasAttribute('data-starting-style') || getComputedStyle(dlg).opacity !== '1') {
              return false;
            }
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
            const finiteAnims =
              typeof dlg.getAnimations === 'function'
                ? dlg
                    .getAnimations({ subtree: true })
                    .filter((a) => a.effect?.getComputedTiming?.().iterations !== Infinity)
                : [];
            return finiteAnims.every((a) => a.playState !== 'running');
          },
          { timeoutMs: 8000, label: 'settings agents audit rows, Verify Chain Integrity, and animations settled' }
        );
        await check320pxReflow(cdp, { expectMobileNav: true });
        await checkContrastAA(cdp);
        assertZeroRuntimeErrors(cdp);
      },
    },
  ];
}
