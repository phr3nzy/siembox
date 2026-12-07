import { describe, expect, it, vi } from 'vitest';
import workerDefault from '../src/index';
import {
  computeWebhookSignature,
  PBKDF2_ITERATIONS,
  SecretVault,
  verifyPasswordPBKDF2,
} from '../src/crypto';
import { discoverIntegrationResources } from '../src/integrations';
import { isReDoSProne } from '../src/siql';
import { BlobStorage } from '../src/storage';
import { appendAuditLog, verifyAuditChain } from '../src/telemetry';
import type { Env } from '../src/types';
import { initWorkspaceSchema, WorkspaceCore } from '../src/workspace-core';
import {
  createMockR2Bucket,
  createNodeSqlAdapter,
  createTestWorkspace,
  loginAsOwner,
  reqJSON,
} from './helpers';

const INGEST_KEY = 'sbx_ing_testseedkey0123456789abcdef';

describe('Edge Worker security, parity, limits, and telemetry hardening', () => {
  it('isolates per-tenant storage_bytes from sql.databaseSize() and demo data', async () => {
    const { core, sql } = createTestWorkspace({
      env: { SIEMBOX_DEMO_MODE: 'true' },
    });
    const ownerToken = await loginAsOwner(core);

    // Ensure demo data is seeded and databaseSize is large (> 100 KB), while default tenant has 0 data.
    expect(sql.databaseSize!()).toBeGreaterThan(100_000);
    const ovEmpty = await reqJSON<{
      storage_bytes: number;
      storage_raw_bytes: number;
      quota_bytes: number;
    }>(core, 'GET', '/api/v1/overview', { token: ownerToken });
    expect(ovEmpty.status).toBe(200);
    // Only the owner login audit entry (~100 bytes) belongs to default tenant — never demo's MBs!
    expect(ovEmpty.data.storage_bytes).toBeLessThan(1024);
    expect(ovEmpty.data.storage_raw_bytes).toBeLessThan(1024);

    // Ingest 1 small log for default tenant and confirm storage_bytes reflects only default tenant's rows.
    const logRes = await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({ service: 'billing', severity: 'INFO', body: 'hello world' }),
    });
    expect(logRes.status).toBe(200);

    const ovAfter = await reqJSON<{ storage_bytes: number; storage_raw_bytes: number }>(
      core,
      'GET',
      '/api/v1/overview',
      { token: ownerToken }
    );
    expect(ovAfter.status).toBe(200);
    expect(ovAfter.data.storage_bytes).toBeGreaterThan(50);
    expect(ovAfter.data.storage_bytes).toBeLessThan(4096);
  });

  it('omits latency percentiles on log-only services and distinguishes span-backed RED stats', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // Log-only service
    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({ service: 'log-only-svc', severity: 'ERROR', body: 'boom' }),
    });

    // Span-backed service
    const nowNs = Date.now() * 1_000_000;
    await reqJSON(core, 'POST', '/v1/traces', {
      token: INGEST_KEY,
      body: {
        resourceSpans: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'span-svc' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 't-red-1',
                    spanId: 's-red-1',
                    name: 'GET /ok',
                    startTimeUnixNano: String(nowNs),
                    endTimeUnixNano: String(nowNs + 25_000_000),
                  },
                ],
              },
            ],
          },
        ],
      },
    });

    const ov = await reqJSON<{
      services: Array<{
        service: string;
        has_spans: boolean;
        telemetry_source: string;
        p50_ms?: number;
        p95_ms?: number;
        p99_ms?: number;
      }>;
    }>(core, 'GET', '/api/v1/overview', { token: ownerToken });
    expect(ov.status).toBe(200);

    const logSvc = ov.data.services.find((s) => s.service === 'log-only-svc');
    expect(logSvc).toBeDefined();
    expect(logSvc?.has_spans).toBe(false);
    expect(logSvc?.telemetry_source).toBe('logs');
    expect(logSvc?.p50_ms).toBeUndefined();
    expect(logSvc?.p95_ms).toBeUndefined();
    expect(logSvc?.p99_ms).toBeUndefined();

    const spanSvc = ov.data.services.find((s) => s.service === 'span-svc');
    expect(spanSvc).toBeDefined();
    expect(spanSvc?.has_spans).toBe(true);
    expect(spanSvc?.telemetry_source).toBe('spans');
    expect(spanSvc?.p95_ms).toBe(25);

    const logDossier = await reqJSON<{
      red: { calls: number; has_spans?: boolean; p95_ms?: number; p99_ms?: number };
    }>(core, 'GET', '/api/v1/command/assets/service/log-only-svc', { token: ownerToken });
    expect(logDossier.status).toBe(200);
    expect(logDossier.data.red.calls).toBe(1);
    expect(logDossier.data.red.has_spans).toBe(false);
    expect(logDossier.data.red.p95_ms).toBeUndefined();
    expect(logDossier.data.red.p99_ms).toBeUndefined();
  });

  it('keeps repo nodes out of WAF/EDGE with calls=0 and reconciles story signal_count with live signals', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // Upload SARIF + live critical log so an auto story is created with a real signal + finding
    await reqJSON(core, 'POST', '/api/v1/ingest/scan', {
      token: INGEST_KEY,
      headers: {
        'Content-Type': 'application/json',
        'X-Siembox-Repo': 'acme/payments',
        'X-Siembox-Service': 'payments-api',
      },
      body: {
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'semgrep' } },
            results: [
              {
                ruleId: 'sql-inj',
                level: 'error',
                message: { text: 'SQL injection' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'pay.go' }, region: { startLine: 10 } } }],
              },
            ],
          },
        ],
      },
    });
    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({
        service: 'payments-api',
        severity: 'ERROR',
        body: 'SQLi probe blocked at edge',
        WAFAction: 'block',
        ClientIP: '198.51.100.77',
      }),
    });

    const graph = await reqJSON<{
      nodes: Array<{
        id: string;
        asset_type: string;
        layer: number;
        calls: number;
        errors: number;
        posture_counts?: Record<string, number>;
      }>;
    }>(core, 'GET', '/api/v1/command/graph', { token: ownerToken });
    const repoNode = graph.data.nodes.find((n) => n.id === 'repo:acme/payments');
    expect(repoNode).toBeDefined();
    expect(repoNode?.asset_type).toBe('repo');
    expect(repoNode?.layer).not.toBe(1); // Not WAF / Edge
    expect(repoNode?.calls).toBe(0);
    expect(repoNode?.errors).toBe(0);
    expect(repoNode?.posture_counts?.sast).toBe(1);

    // Story signal_count must count only live security_signals (1), not findings+signals (2)
    const stories1 = await reqJSON<{ stories: Array<{ id: string; signal_count: number; signal_ids: string[] }> }>(
      core,
      'GET',
      '/api/v1/command/stories',
      { token: ownerToken }
    );
    expect(stories1.data.stories.length).toBe(1);
    expect(stories1.data.stories[0].signal_count).toBe(1);
    expect(stories1.data.stories[0].signal_ids.length).toBe(1);

    // Mark the signal benign -> story reconciles to signal_count = 0
    const sigId = stories1.data.stories[0].signal_ids[0];
    const patchSig = await reqJSON(core, 'PATCH', `/api/v1/siem/signals/${sigId}`, {
      token: ownerToken,
      body: { status: 'benign' },
    });
    expect(patchSig.status).toBe(200);

    const stories2 = await reqJSON<{ stories: Array<{ id: string; signal_count: number; signal_ids: string[] }> }>(
      core,
      'GET',
      '/api/v1/command/stories',
      { token: ownerToken }
    );
    expect(stories2.data.stories[0].signal_count).toBe(0);
    expect(stories2.data.stories[0].signal_ids).toEqual([]);
  });

  it('redacts secrets before storing scan blobs and does not mark static-only scans runtime_exposed', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const rawSecret = 'raw_gitleaks_secret_value_abcdef123456';
    const up = await reqJSON<{ run: { id: string } }>(
      core,
      'POST',
      '/api/v1/ingest/scan?format=gitleaks&repo=acme/cold-repo&service=cold-static-svc',
      {
        token: INGEST_KEY,
        body: [
          {
            RuleID: 'generic-api-key',
            Description: `Leaked secret ${rawSecret}`,
            StartLine: 7,
            EndLine: 7,
            Match: `API_KEY=${rawSecret}`,
            Secret: rawSecret,
            File: 'config.ts',
            Fingerprint: 'config.ts:generic-api-key:7',
          },
        ],
      }
    );
    expect(up.status).toBe(200);

    // Raw blob stored in blob_store must NOT contain the unredacted secret!
    const blobText = await core.blobs.getBlobText('default', 'scans', up.data.run.id);
    expect(blobText).toBeTruthy();
    expect(blobText).not.toContain(rawSecret);

    // Static scan alone without live logs/spans must NOT mark runtime_exposed: true
    const findsBefore = await reqJSON<{ findings: Array<{ runtime_exposed?: boolean }> }>(
      core,
      'GET',
      '/api/v1/scans/findings',
      { token: ownerToken }
    );
    expect(findsBefore.data.findings[0]?.runtime_exposed).toBeFalsy();

    // Once cold-static-svc emits live telemetry, runtime_exposed becomes true
    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({ service: 'cold-static-svc', severity: 'INFO', body: 'started' }),
    });
    const findsAfter = await reqJSON<{ findings: Array<{ runtime_exposed?: boolean }> }>(
      core,
      'GET',
      '/api/v1/scans/findings',
      { token: ownerToken }
    );
    expect(findsAfter.data.findings[0]?.runtime_exposed).toBe(true);
  });

  it('serializes concurrent appendAuditLog calls per tenant without UNIQUE constraint errors', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);

    const results = await Promise.all(
      Array.from({ length: 15 }, (_, idx) =>
        appendAuditLog(sql, {
          tenant_id: 'default',
          actor_type: 'user',
          actor_id: 'u1',
          actor_name: 'owner@siembox.test',
          role: 'owner',
          action: `concurrent.action.${idx}`,
          resource_type: 'test',
          resource_id: String(idx),
        })
      )
    );
    expect(results.map((r) => r.seq)).toEqual(Array.from({ length: 15 }, (_, i) => i + 1));
    const verify = await verifyAuditChain(sql, 'default');
    expect(verify).toEqual({ valid: true, checked_entries: 15, broken_at_seq: 0 });
  });

  it('enforces login per-IP & per-account rate limits (429), dummy PBKDF2 timing parity, and 100k iteration cap', async () => {
    // 1. PBKDF2 iteration cap at 100_000
    expect(PBKDF2_ITERATIONS).toBe(100_000);
    const overCapHash = 'pbkdf2_sha256$100001$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    expect(await verifyPasswordPBKDF2('SuperSecretPass!99', overCapHash)).toBe(false);

    // 2. Per-(tenant, email) rate limit (10 attempts/min) and dummy PBKDF2 on missing user
    const { core } = createTestWorkspace();
    for (let i = 0; i < 10; i++) {
      const r = await reqJSON(core, 'POST', '/api/v1/auth/login', {
        headers: { 'CF-Connecting-IP': '198.51.100.10' },
        body: { email: 'missing@siembox.test', password: 'WrongPassword123!' },
      });
      expect(r.status).toBe(401);
    }
    const acct429 = await reqJSON(core, 'POST', '/api/v1/auth/login', {
      headers: { 'CF-Connecting-IP': '198.51.100.11' },
      body: { email: 'missing@siembox.test', password: 'WrongPassword123!' },
    });
    expect(acct429.status).toBe(429);
    expect(Number(acct429.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);

    // 3. Per-IP rate limit (20 attempts/min) across distinct emails
    for (let i = 0; i < 20; i++) {
      const r = await reqJSON(core, 'POST', '/api/v1/auth/login', {
        headers: { 'CF-Connecting-IP': '203.0.113.55' },
        body: { email: `user${i}@siembox.test`, password: 'WrongPassword123!' },
      });
      expect(r.status).toBe(401);
    }
    const ip429 = await reqJSON(core, 'POST', '/api/v1/auth/login', {
      headers: { 'CF-Connecting-IP': '203.0.113.55' },
      body: { email: 'user99@siembox.test', password: 'WrongPassword123!' },
    });
    expect(ip429.status).toBe(429);
    expect(Number(ip429.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);
  });

  it('attaches security headers to API and env.ASSETS responses and blocks localhost CORS in prod', async () => {
    const mockAssets = {
      fetch: async () =>
        new Response('<html><body>SPA</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        }),
    } as unknown as Fetcher;

    const env = {
      ASSETS: mockAssets,
      SIEMBOX_ALLOWED_ORIGINS: 'https://app.siembox.com',
    } as unknown as Env;

    const apiResp = await workerDefault.fetch(
      new Request('https://app.siembox.com/healthz', {
        headers: { Origin: 'http://localhost:5173' },
      }),
      env
    );
    expect(apiResp.status).toBe(200);
    expect(apiResp.headers.get('Access-Control-Allow-Origin')).toBeNull();
    expect(apiResp.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(apiResp.headers.get('X-Frame-Options')).toBe('DENY');
    expect(apiResp.headers.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');
    expect(apiResp.headers.get('Permissions-Policy')).toBe('camera=(), microphone=(), geolocation=()');
    expect(apiResp.headers.get('Strict-Transport-Security')).toContain('max-age=');
    expect(apiResp.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");

    const spaResp = await workerDefault.fetch(new Request('https://app.siembox.com/'), env);
    expect(spaResp.status).toBe(200);
    expect(spaResp.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(spaResp.headers.get('X-Frame-Options')).toBe('DENY');
    expect(spaResp.headers.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');
    expect(spaResp.headers.get('Permissions-Policy')).toBe('camera=(), microphone=(), geolocation=()');
    expect(spaResp.headers.get('Strict-Transport-Security')).toContain('max-age=');
    expect(spaResp.headers.get('Content-Security-Policy')).toContain("default-src 'self'");
  });

  it('restricts ?token= query auth strictly to /api/v1/tail', async () => {
    const { core } = createTestWorkspace();
    const token = await loginAsOwner(core);

    const apiQueryAuth = await reqJSON(core, 'GET', `/api/v1/overview?token=${encodeURIComponent(token)}`);
    expect(apiQueryAuth.status).toBe(401);

    const meQueryAuth = await reqJSON(core, 'GET', `/api/v1/auth/me?token=${encodeURIComponent(token)}`);
    expect(meQueryAuth.status).toBe(401);

    const tailQueryAuth = await reqJSON(
      core,
      'GET',
      `/api/v1/tail?signal=logs&token=${encodeURIComponent(token)}`
    );
    // Authenticated past 401/403 and reached WebSocket Upgrade check (426)
    expect(tailQueryAuth.status).toBe(426);
  });

  it('chunks R2 deletes into <=1000-key batches and enforces 8 MiB SQLite BLOB guard', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const { bucket, store } = createMockR2Bucket();
    const deleteBatches: number[] = [];
    const origDelete = bucket.delete.bind(bucket);
    bucket.delete = (async (keys: string | string[]) => {
      const arr = Array.isArray(keys) ? keys : [keys];
      expect(arr.length).toBeLessThanOrEqual(1000);
      deleteBatches.push(arr.length);
      return origDelete(keys);
    }) as R2Bucket['delete'];

    const storage = new BlobStorage(sql, bucket);
    const oldTs = Date.now() * 1_000_000 - 10 * 86_400 * 1e9;
    for (let i = 0; i < 2050; i++) {
      const key = `default/logs/item-${i}.json.gz`;
      store.set(key, new Uint8Array([1, 2, 3]));
      sql.exec(
        `INSERT INTO blob_store (key, tenant_id, kind, backend, content_encoding, raw_bytes, stored_bytes, data, created_at)
         VALUES (?, 'default', 'logs', 'r2', 'gzip', 3, 3, NULL, ?)`,
        key,
        oldTs
      );
    }

    const res = await storage.deleteExpiredBlobs('default', undefined, oldTs + 1_000_000_000);
    expect(res.deleted_count).toBe(2050);
    expect(deleteBatches).toEqual([1000, 1000, 50]);
    expect(store.size).toBe(0);

    // 8 MiB DO SQLite BLOB guard when R2 is unbound
    const localStorage = new BlobStorage(sql, undefined);
    const incompressible = new Uint8Array(8 * 1024 * 1024 + 128 * 1024);
    for (let off = 0; off < incompressible.length; off += 65536) {
      crypto.getRandomValues(incompressible.subarray(off, Math.min(off + 65536, incompressible.length)));
    }
    await expect(
      localStorage.putCompressedBlob('default', 'scans', 'too-big', incompressible)
    ).rejects.toThrow(/8 MiB BLOB limit/);
  });

  it('revokes all active user sessions on password reset', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const created = await reqJSON<{ user: { id: string } }>(core, 'POST', '/api/v1/admin/users', {
      token: ownerToken,
      body: { email: 'alice@siembox.test', password: 'Password123!', role: 'analyst' },
    });
    expect(created.status).toBe(201);

    const login1 = await reqJSON<{ token: string }>(core, 'POST', '/api/v1/auth/login', {
      body: { email: 'alice@siembox.test', password: 'Password123!' },
    });
    expect(login1.status).toBe(200);
    const aliceToken = login1.data.token;

    const meBefore = await reqJSON(core, 'GET', '/api/v1/auth/me', { token: aliceToken });
    expect(meBefore.status).toBe(200);

    // Reset Alice's password
    const resetRes = await reqJSON(core, 'PATCH', `/api/v1/admin/users/${created.data.user.id}`, {
      token: ownerToken,
      body: { password: 'NewPassword456!' },
    });
    expect(resetRes.status).toBe(200);

    // Old session token must be revoked!
    const meAfter = await reqJSON(core, 'GET', '/api/v1/auth/me', { token: aliceToken });
    expect(meAfter.status).toBe(401);
  });

  it('makes promoteCommandStory idempotent without creating duplicate cases', async () => {
    const { core, sql } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({
        service: 'checkout',
        severity: 'ERROR',
        body: 'SQLi probe',
        WAFAction: 'block',
        ClientIP: '198.51.100.77',
      }),
    });

    const stories = await reqJSON<{ stories: Array<{ id: string }> }>(
      core,
      'GET',
      '/api/v1/command/stories',
      { token: ownerToken }
    );
    const storyId = stories.data.stories[0].id;

    const p1 = await reqJSON<{ case: { id: string } }>(
      core,
      'POST',
      `/api/v1/command/stories/${storyId}/promote`,
      { token: ownerToken, body: {} }
    );
    const p2 = await reqJSON<{ case: { id: string } }>(
      core,
      'POST',
      `/api/v1/command/stories/${storyId}/promote`,
      { token: ownerToken, body: {} }
    );
    expect(p1.status).toBe(200);
    expect(p2.status).toBe(200);
    expect(p2.data.case.id).toBe(p1.data.case.id);
    const caseCount = sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM cases`)[0].c;
    expect(caseCount).toBe(1);
  });

  it('evaluates enabled/custom SIEM rules, respects disabled rules, deduplicates signals, and signs async webhooks', async () => {
    const delivered: Array<{ url: string; sig: string | null; body: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const hdrs = new Headers(init?.headers);
      delivered.push({
        url,
        sig: hdrs.get('X-Siembox-Signature'),
        body: typeof init?.body === 'string' ? init.body : '',
      });
      return new Response('ok', { status: 200 });
    };

    const { core, sql } = createTestWorkspace({ fetchImpl: mockFetch });
    const ownerToken = await loginAsOwner(core);

    // Reject empty webhook URL
    const badHook = await reqJSON(core, 'POST', '/api/v1/admin/webhooks', {
      token: ownerToken,
      body: { name: 'empty', url: '   ' },
    });
    expect(badHook.status).toBe(400);

    // Create signed webhook and verify encrypted storage in SQLite
    const hookSecret = 'whsec_super_secret_key_123';
    const goodHook = await reqJSON<{ webhook: { id: string } }>(
      core,
      'POST',
      '/api/v1/admin/webhooks',
      {
        token: ownerToken,
        body: {
          name: 'soc-hook',
          provider: 'generic',
          url: 'https://hooks.example.com/alerts/secretpath',
          secret: hookSecret,
          min_severity: 'high',
          events: ['signal'],
        },
      }
    );
    expect(goodHook.status).toBe(201);
    const hookRow = sql.exec<{ url: string; secret_enc: string }>(
      `SELECT url, secret_enc FROM alert_webhooks WHERE id = ?`,
      goodHook.data.webhook.id
    )[0];
    expect(hookRow.url.startsWith('enc:v1:')).toBe(true);
    expect(hookRow.secret_enc.startsWith('enc:v1:')).toBe(true);

    // Disable builtin sbx-runtime-critical-error rule
    const disableRule = await reqJSON(core, 'POST', '/api/v1/siem/rules', {
      token: ownerToken,
      body: {
        yaml_body: 'id: sbx-runtime-critical-error\ntitle: Critical Error\nlevel: medium\ndetection:\n  severity: [FATAL, CRITICAL]',
        enabled: false,
      },
    });
    expect(disableRule.status).toBe(200);

    // Add custom high-severity rule
    const customRule = await reqJSON(core, 'POST', '/api/v1/siem/rules', {
      token: ownerToken,
      body: {
        yaml_body: [
          'id: custom-sudoers-tamper',
          'title: Sudoers Modification Detected',
          'level: high',
          'detection:',
          '  selection:',
          '    body|contains: sudoers_tamper',
          '  condition: selection',
        ].join('\n'),
        enabled: true,
      },
    });
    expect(customRule.status).toBe(200);

    // FATAL log should NOT fire disabled builtin rule
    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({ service: 'worker', severity: 'FATAL', body: 'oom kill' }),
    });
    // Send 3 matching custom-rule logs -> should deduplicate into 1 signal & 1 signed webhook
    for (let i = 0; i < 3; i++) {
      await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
        token: INGEST_KEY,
        body: JSON.stringify({
          service: 'bastion',
          severity: 'WARN',
          body: `audit: sudoers_tamper attempt #${i}`,
        }),
      });
    }

    // Flush microtasks for async webhook dispatch
    await new Promise((r) => setTimeout(r, 25));

    const sigs = await reqJSON<{ signals: Array<{ rule_id: string }> }>(
      core,
      'GET',
      '/api/v1/siem/signals',
      { token: ownerToken }
    );
    expect(sigs.data.signals.some((s) => s.rule_id === 'sbx-runtime-critical-error')).toBe(false);
    const customSigs = sigs.data.signals.filter((s) => s.rule_id === 'custom-sudoers-tamper');
    expect(customSigs.length).toBe(1);

    expect(delivered.length).toBe(1);
    expect(delivered[0].url).toBe('https://hooks.example.com/alerts/secretpath');
    const expectedSig = await computeWebhookSignature(hookSecret, delivered[0].body);
    expect(delivered[0].sig).toBe(expectedSig);
  });

  it('rejects ReDoS patterns, filters findings/stories by start_ns/end_ns, enforces quota, and audits MCP resources/read', async () => {
    // 1. Strengthened ReDoS checks
    expect(isReDoSProne('(a+)+$')).toBe(true);
    expect(isReDoSProne('(a|ab)+')).toBe(true);
    expect(isReDoSProne('a++')).toBe(true);
    expect(isReDoSProne('.*.*.*.*')).toBe(true);
    expect(isReDoSProne('(a)\\1+')).toBe(true);
    expect(isReDoSProne('timeout|retry')).toBe(false);

    // 2. SiQL start_ns/end_ns on findings & stories
    const { core, sql } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);
    const oldTs = 1_700_000_000_000_000_000;
    const newTs = Date.now() * 1_000_000;
    sql.exec(
      `INSERT INTO scan_findings (id, tenant_id, fingerprint, scanner, category, rule_id, title, severity, status, first_seen_ts, last_seen_ts)
       VALUES ('f-old', 'default', 'fp-old', 'semgrep', 'sast', 'r1', 'Old finding', 'high', 'open', ?, ?),
              ('f-new', 'default', 'fp-new', 'semgrep', 'sast', 'r2', 'New finding', 'high', 'open', ?, ?)`,
      oldTs,
      oldTs,
      newTs,
      newTs
    );
    const qFind = await reqJSON<{ rows: Array<{ id: string }> }>(core, 'POST', '/api/v1/query', {
      token: ownerToken,
      body: { query: 'findings', start_ns: newTs - 60 * 1e9, end_ns: newTs + 60 * 1e9 },
    });
    expect(qFind.data.rows.map((r) => r.id)).toEqual(['f-new']);

    // 3. Vault decryptJSON surfaces decryption error instead of silent {}
    const v1 = new SecretVault('key-1');
    const v2 = new SecretVault('key-2');
    const ct = await v1.encryptJSON({ token: 'abc' });
    await expect(v2.decryptJSON(ct)).rejects.toThrow(/decryption failed/);

    // 4. Quota check before ingest returns 507
    sql.exec(`UPDATE tenants SET quota_bytes = 50 WHERE id = 'default'`);
    const overQuota = await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: JSON.stringify({ service: 's', severity: 'INFO', body: 'x'.repeat(200) }),
    });
    expect(overQuota.status).toBe(507);

    // 5. MCP siembox://integrations gated to operator+ and resources/read audited
    const readKeyRes = await reqJSON<{ plain_key: string }>(core, 'POST', '/api/v1/admin/keys', {
      token: ownerToken,
      body: { name: 'ro', scope: 'agent', agent_name: 'ro-bot', agent_permissions: 'read' },
    });
    const mcpDeny = await reqJSON<{ error?: { code: number } }>(core, 'POST', '/mcp', {
      token: readKeyRes.data.plain_key,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'resources/read',
        params: { uri: 'siembox://integrations' },
      },
    });
    expect(mcpDeny.data.error?.code).toBe(-32003);

    const mcpOk = await reqJSON<{ result?: { contents: unknown[] } }>(core, 'POST', '/mcp', {
      token: ownerToken,
      body: {
        jsonrpc: '2.0',
        id: 2,
        method: 'resources/read',
        params: { uri: 'siembox://integrations' },
      },
    });
    expect(mcpOk.data.result?.contents).toHaveLength(1);

    const auditRes = await reqJSON<{ entries: Array<{ action: string; status: string }> }>(
      core,
      'GET',
      '/api/v1/admin/audit?action=mcp.resources.read',
      { token: ownerToken }
    );
    expect(auditRes.data.entries.some((e) => e.status === 'denied')).toBe(true);
    expect(auditRes.data.entries.some((e) => e.status === 'ok')).toBe(true);

    // 6. safeFetch caps response body at 5 MiB
    const hugeFetch: typeof fetch = async () =>
      new Response('x'.repeat(5 * 1024 * 1024 + 1024), { status: 200 });
    await expect(
      discoverIntegrationResources(
        {
          id: 'i1',
          tenant_id: 'default',
          provider: 'github',
          name: 'gh',
          config: { org: 'acme' },
          has_secret: false,
          status: 'pending',
          discovered: [],
          selected: [],
          created_at: 0,
          updated_at: 0,
        },
        { fetchImpl: hugeFetch }
      )
    ).rejects.toThrow(/5 MiB/);

    // 7. Warn on fallback vault key when SIEMBOX_ENCRYPTION_KEY is unset
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const { sql: s2 } = createNodeSqlAdapter();
      initWorkspaceSchema(s2);
      new WorkspaceCore({ sql: s2, env: {}, doId: 'fallback-test' });
      expect(warnSpy).toHaveBeenCalled();
    } finally {
      warnSpy.mockRestore();
    }
  });
});
