import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome } from './lib/cdp.mjs';
import {
  assert,
  assertZeroRuntimeErrors,
  check320pxReflow,
  checkDarkDesignSystem,
} from './lib/checks.mjs';
import { MockServer } from './lib/mockServer.mjs';
import { buildTier1Tests } from './tests/tier1.mjs';
import { buildTier2Tests } from './tests/tier2.mjs';
import { buildTier3Tests } from './tests/tier3.mjs';
import { buildTier4Tests } from './tests/tier4.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const opts = {
    tier: 'all',
    url: null,
    dist: path.resolve(__dirname, '../web/dist'),
    readOnly: false,
    feature: null,
    id: null,
    smoke: false,
    json: false,
    timeout: 15000,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--tier' && argv[i + 1]) opts.tier = argv[++i];
    else if (a === '--url' && argv[i + 1]) opts.url = argv[++i].replace(/\/+$/, '');
    else if (a === '--dist' && argv[i + 1]) opts.dist = path.resolve(argv[++i]);
    else if (a === '--feature' && argv[i + 1]) opts.feature = argv[++i].toUpperCase();
    else if (a === '--id' && argv[i + 1]) opts.id = argv[++i];
    else if (a === '--timeout' && argv[i + 1]) opts.timeout = Math.max(2000, Number(argv[++i]) || 15000);
    else if (a === '--read-only') opts.readOnly = true;
    else if (a === '--smoke') opts.smoke = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--help' || a === '-h') {
      console.log(`SIEMbox E2E Suite Runner
Usage: node e2e/run.mjs [options]
  --tier <1|2|3|4|all>   Select test tier(s) (default: all)
  --url <base_url>       Run against live/external console URL instead of mock server
  --dist <path>          Path to built web/dist for local mock server (default: ../web/dist)
  --read-only            Skip destructive mock-only write tests (recommended with --url)
  --feature <F1..F14>    Filter tests by feature ID (e.g. F4 or F13)
  --smoke                Run baseline harness/CDP/mock-server/WebSocket/320px smoke check
  --json                 Emit JSON results summary
  --timeout <ms>         Per-test timeout in milliseconds (default: 15000)`);
      process.exit(0);
    }
  }
  return opts;
}

function buildSmokeTests() {
  return [
    {
      id: 'SMOKE-01',
      tier: 0,
      feature: 'SMOKE',
      name: 'Mock server /healthz and /readyz return 200 OK',
      readOnlySafe: true,
      async run({ baseUrl }) {
        const h = await fetch(`${baseUrl}/healthz`).then((r) => r.json());
        const rdy = await fetch(`${baseUrl}/readyz`).then((r) => r.json());
        assert(h.status === 'ok', `/healthz expected ok, got ${JSON.stringify(h)}`);
        assert(rdy.status === 'ready', `/readyz expected ready, got ${JSON.stringify(rdy)}`);
      },
    },
    {
      id: 'SMOKE-02',
      tier: 0,
      feature: 'SMOKE',
      name: 'RFC-6455 WebSocket /api/v1/tail streams live log record cleanly',
      readOnlySafe: true,
      async run({ baseUrl }) {
        const wsUrl = baseUrl.replace(/^http/, 'ws') + '/api/v1/tail?signal=logs';
        const frame = await new Promise((resolve, reject) => {
          const ws = new WebSocket(wsUrl);
          const timer = setTimeout(() => {
            ws.close();
            reject(new Error('WS tail timed out'));
          }, 4000);
          ws.addEventListener('message', (ev) => {
            clearTimeout(timer);
            try {
              const parsed = JSON.parse(String(ev.data));
              ws.close();
              resolve(parsed);
            } catch (err) {
              ws.close();
              reject(err);
            }
          });
          ws.addEventListener('error', () => {
            clearTimeout(timer);
            reject(new Error('WS connection failed'));
          });
        });
        assert(frame.signal === 'logs' && frame.record?.body, `Invalid WS tail frame: ${JSON.stringify(frame)}`);
      },
    },
    {
      id: 'SMOKE-03',
      tier: 0,
      feature: 'SMOKE',
      name: 'Baseline SPA shell, Dark Design System, and all 8 routes render with zero console/API errors',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        for (const [route, stage] of [
          ['/posture', 'view-stage-posture'],
          ['/', 'view-stage-overview'],
          ['/explorer', 'view-stage-explorer'],
          ['/traces', 'view-stage-traces'],
          ['/metrics', 'view-stage-metrics'],
          ['/siem', 'view-stage-siem'],
          ['/scans', 'view-stage-scans'],
          ['/onboarding', 'view-stage-onboarding'],
        ]) {
          await cdp.goto(`${baseUrl}${route}`, { waitSelector: `[data-testid="${stage}"]` });
        }
        await checkDarkDesignSystem(cdp);
        assertZeroRuntimeErrors(cdp);
      },
    },
    {
      id: 'SMOKE-04',
      tier: 0,
      feature: 'SMOKE',
      name: 'Baseline 320x640 Reflow and mobile drawer work with zero horizontal overflow',
      readOnlySafe: true,
      async run({ cdp, baseUrl }) {
        await cdp.setViewport({ width: 320, height: 640, mobile: true });
        await cdp.goto(`${baseUrl}/`, { waitSelector: '.sbx-mobile-menu-btn' });
        await check320pxReflow(cdp, { expectMobileNav: true });
        await cdp.click('.sbx-mobile-menu-btn');
        await cdp.waitForSelector('[role="dialog"][aria-label="Navigation Drawer"]', { visible: true });
        assertZeroRuntimeErrors(cdp);
      },
    },
  ];
}

function selectTests(opts) {
  if (opts.smoke) return buildSmokeTests();
  const tier = String(opts.tier).toLowerCase();
  let tests = [];
  if (tier === 'all' || tier === '1') tests.push(...buildTier1Tests());
  if (tier === 'all' || tier === '2') tests.push(...buildTier2Tests());
  if (tier === 'all' || tier === '3') tests.push(...buildTier3Tests());
  if (tier === 'all' || tier === '4') tests.push(...buildTier4Tests());

  if (opts.id) {
    const ids = new Set(opts.id.split(',').map((s) => s.trim()));
    tests = tests.filter((t) => ids.has(t.id));
  }
  if (opts.feature) {
    const targetFeature = String(opts.feature).toLowerCase();
    tests = tests.filter((t) =>
      String(t.feature || '')
        .toLowerCase()
        .split('+')
        .includes(targetFeature)
    );
  }
  if (opts.readOnly) {
    tests = tests.filter((t) => t.readOnlySafe !== false);
  }
  return tests;
}

async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Test timed out after ${ms}ms (${label})`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const tests = selectTests(opts);
  if (tests.length === 0) {
    console.error('No tests matched the selected options.');
    process.exit(1);
  }

  let mockServer = null;
  let baseUrl = opts.url;
  let cdp = null;

  const cleanup = async () => {
    if (cdp) {
      await cdp.close().catch(() => {});
      cdp = null;
    }
    if (mockServer) {
      await mockServer.close().catch(() => {});
      mockServer = null;
    }
  };

  process.on('SIGINT', async () => {
    await cleanup();
    process.exit(130);
  });
  process.on('SIGTERM', async () => {
    await cleanup();
    process.exit(143);
  });

  const startedAt = Date.now();
  const results = [];

  try {
    if (!baseUrl) {
      mockServer = new MockServer({ distDir: opts.dist });
      baseUrl = await mockServer.start(0);
    }
    cdp = await launchChrome({ timeoutMs: opts.timeout });

    for (const tc of tests) {
      if (mockServer) mockServer.reset();
      await cdp.resetForTest({ clearStorage: true });
      const t0 = Date.now();
      try {
        await withTimeout(
          tc.run({ cdp, mockServer, baseUrl, readOnly: opts.readOnly }),
          opts.timeout,
          tc.id
        );
        results.push({ id: tc.id, tier: tc.tier, feature: tc.feature, name: tc.name, passed: true, durationMs: Date.now() - t0 });
      } catch (err) {
        results.push({
          id: tc.id,
          tier: tc.tier,
          feature: tc.feature,
          name: tc.name,
          passed: false,
          durationMs: Date.now() - t0,
          error: err?.message || String(err),
        });
      }
    }
  } finally {
    await cleanup();
  }

  const totalDurationMs = Date.now() - startedAt;
  const passed = results.filter((r) => r.passed).length;
  const failed = results.length - passed;

  const byTier = {};
  const byFeature = {};
  for (const r of results) {
    const tk = r.tier === 0 ? 'smoke' : `tier${r.tier}`;
    if (!byTier[tk]) byTier[tk] = { total: 0, passed: 0, failed: 0 };
    byTier[tk].total++;
    if (r.passed) byTier[tk].passed++;
    else byTier[tk].failed++;

    for (const f of String(r.feature).split('+')) {
      if (!byFeature[f]) byFeature[f] = { total: 0, passed: 0, failed: 0 };
      byFeature[f].total++;
      if (r.passed) byFeature[f].passed++;
      else byFeature[f].failed++;
    }
  }

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          baseUrl: opts.url || 'mock-server',
          readOnly: opts.readOnly,
          total: results.length,
          passed,
          failed,
          durationMs: totalDurationMs,
          byTier,
          byFeature,
          failures: results.filter((r) => !r.passed),
        },
        null,
        2
      )
    );
  } else {
    console.log(`\nSIEMbox E2E Results (${opts.url ? `live: ${opts.url}` : 'local mock + web/dist'}) — ${passed}/${results.length} passed in ${(totalDurationMs / 1000).toFixed(2)}s`);
    console.log('\nBy Tier:');
    for (const [k, v] of Object.entries(byTier)) {
      console.log(`  ${k.padEnd(8)} ${v.passed}/${v.total} passed (${v.failed} failed)`);
    }
    console.log('\nBy Feature:');
    for (const [k, v] of Object.entries(byFeature)) {
      console.log(`  ${k.padEnd(8)} ${v.passed}/${v.total} passed (${v.failed} failed)`);
    }
    const failures = results.filter((r) => !r.passed);
    if (failures.length > 0) {
      console.log(`\nFailures (${failures.length}):`);
      for (const f of failures) {
        console.log(`  [FAIL] ${f.id} (${f.feature}) — ${f.name}`);
        console.log(`         ${f.error}`);
      }
    }
  }

  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('Fatal runner error:', err);
  process.exit(1);
});
