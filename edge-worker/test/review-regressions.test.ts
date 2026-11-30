import { describe, expect, it } from 'vitest';
import workerDefault from '../src/index';
import { scrubAuditString } from '../src/crypto';
import { validateBaseURL } from '../src/integrations';
import { compileWhereFilter } from '../src/siql';
import type { Env } from '../src/types';
import { initWorkspaceSchema, WorkspaceCore, type TailAttachment, type TailWebSocketHost } from '../src/workspace-core';
import { createNodeSqlAdapter, createTestWorkspace, loginAsOwner, reqJSON } from './helpers';

describe('Adversarial review regression tests', () => {
  it('supports all React Console Explorer SiQL queries, percentiles, bin(), parse, json, not in, comments, and rejects ReDoS', async () => {
    const { core } = createTestWorkspace();
    const token = await loginAsOwner(core);
    const ingestKey = 'sbx_ing_testseedkey0123456789abcdef';

    const nowMs = Date.now();
    const ndjson = [
      JSON.stringify({
        timestamp: new Date(nowMs - 10_000).toISOString(),
        service: 'payments',
        severity: 'ERROR',
        host: 'web-01',
        body: 'user=alice ip=10.0.0.5 failed checkout',
      }),
      JSON.stringify({
        timestamp: new Date(nowMs - 5_000).toISOString(),
        service: 'auth',
        severity: 'INFO',
        host: 'web-02',
        body: '{"action":"login","actor":"bob"}',
      }),
    ].join('\n');

    const logRes = await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: ingestKey,
      headers: { 'Content-Type': 'application/x-ndjson' },
      body: ndjson,
    });
    expect(logRes.status).toBe(200);

    // Ingest OTLP metrics aligned inside a single 1m bucket for deterministic p95 + bin()
    const alignedMinMs = Math.floor(nowMs / 60_000) * 60_000 + 5_000;
    const metricRes = await reqJSON(core, 'POST', '/v1/metrics', {
      token: ingestKey,
      body: {
        resourceMetrics: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'payments' } }] },
            scopeMetrics: [
              {
                metrics: [
                  {
                    name: 'http.server.duration',
                    gauge: {
                      dataPoints: [10, 20, 30, 40, 100].map((v, idx) => ({
                        timeUnixNano: String((alignedMinMs + 1000 * idx) * 1_000_000),
                        asDouble: v,
                      })),
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(metricRes.status).toBe(200);

    // 1. Default ExplorerView query with `sort by timestamp desc`
    const q1 = await reqJSON<{ rows: Array<Record<string, unknown>> }>(core, 'POST', '/api/v1/query', {
      token,
      body: { query: '# Explorer default\nlogs | where severity == "ERROR" | sort by timestamp desc | limit 200' },
    });
    expect(q1.status).toBe(200);
    expect(q1.data.rows.length).toBe(1);

    // 2. Metrics Preset #3 with avg(value), p95(value) by service, bin(timestamp, 1m)
    const q2 = await reqJSON<{ columns: string[]; rows: Array<Record<string, unknown>> }>(core, 'POST', '/api/v1/query', {
      token,
      body: { query: 'metrics | stats avg(value), p95(value), p50(value), dc(name), count(*) by service, bin(timestamp, 1m)' },
    });
    expect(q2.status).toBe(200);
    expect(q2.data.columns).toContain('service');
    expect(q2.data.columns).toContain('timestamp');
    expect(q2.data.columns).toContain('avg(value)');
    expect(q2.data.columns).toContain('p95(value)');
    expect(q2.data.rows.length).toBe(1);
    expect(q2.data.rows[0]['p95(value)']).toBe(100);
    expect(q2.data.rows[0]['avg(value)']).toBe(40);
    expect(q2.data.rows[0]['p50(value)']).toBe(30);
    expect(q2.data.rows[0]['dc(name)']).toBe(1);
    expect(q2.data.rows[0]['count']).toBe(5);

    // 3. Findings Preset #5 with `sort by timestamp desc`
    const q3 = await reqJSON(core, 'POST', '/api/v1/query', {
      token,
      body: { query: 'findings | where status == "open" | sort by timestamp desc | limit 200' },
    });
    expect(q3.status).toBe(200);

    // 4. `not in`, `parse`, `json`, boolean `search`
    const q4 = await reqJSON<{ rows: Array<Record<string, unknown>>; columns: string[] }>(core, 'POST', '/api/v1/query', {
      token,
      body: {
        query:
          'logs | where service not in ("auth") | parse body "user=* ip=* " as parsed_user, parsed_ip | fields parsed_user, parsed_ip',
      },
    });
    expect(q4.status).toBe(200);
    expect(q4.data.rows).toEqual([{ parsed_user: 'alice', parsed_ip: '10.0.0.5' }]);

    const q5 = await reqJSON<{ rows: Array<Record<string, unknown>> }>(core, 'POST', '/api/v1/query', {
      token,
      body: {
        query: 'logs | where service == "auth" | json body | where actor == "bob" | fields action, actor',
      },
    });
    expect(q5.status).toBe(200);
    expect(q5.data.rows).toEqual([{ action: 'login', actor: 'bob' }]);

    const q6 = await reqJSON<{ rows: Array<Record<string, unknown>> }>(core, 'POST', '/api/v1/query', {
      token,
      body: { query: 'logs | search ("checkout" and not "login")' },
    });
    expect(q6.status).toBe(200);
    expect(q6.data.rows.length).toBe(1);

    // 5. ReDoS rejection at parse time
    const qRedos = await reqJSON<{ error: string }>(core, 'POST', '/api/v1/query', {
      token,
      body: { query: 'logs | where body matches "(a+)+$"' },
    });
    expect(qRedos.status).toBe(400);
    expect(qRedos.data.error).toMatch(/nested quantifiers/i);

    // 6. compileWhereFilter rejects trailing tokens
    expect(() => compileWhereFilter('severity == "ERROR" trailing_garbage')).toThrow();
  });

  it('returns clean 400/413 on malformed JSON, non-object JSON, oversized bodies, bad percent-encoding, and malformed /mcp payloads', async () => {
    const { core } = createTestWorkspace();
    const token = await loginAsOwner(core);

    const badCase = await reqJSON(core, 'POST', '/api/v1/siem/cases', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: '{not-valid-json',
    });
    expect(badCase.status).toBe(400);

    const nullCase = await reqJSON(core, 'POST', '/api/v1/siem/cases', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: 'null',
    });
    expect(nullCase.status).toBe(400);

    const arrSettings = await reqJSON(core, 'PATCH', '/api/v1/settings', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: '[]',
    });
    expect(arrSettings.status).toBe(400);

    const badOtlp = await reqJSON(core, 'POST', '/v1/logs', {
      token: 'sbx_ing_testseedkey0123456789abcdef',
      headers: { 'Content-Type': 'application/json' },
      body: 'null',
    });
    expect(badOtlp.status).toBe(400);

    const badPath = await reqJSON(core, 'GET', '/api/v1/traces/%ZZ', { token });
    expect(badPath.status).toBe(400);

    const bigBody = JSON.stringify({ title: 'x'.repeat(4 * 1024 * 1024 + 64) });
    const tooBig = await reqJSON(core, 'POST', '/api/v1/siem/cases', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: bigBody,
    });
    expect(tooBig.status).toBe(413);

    // /mcp non-object JSON, null batch element, oversized body, and IPv6 loopback origin
    const mcpNull = await reqJSON<{ error: { code: number } }>(core, 'POST', '/mcp', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: 'null',
    });
    expect(mcpNull.status).toBe(200);
    expect(mcpNull.data.error.code).toBe(-32600);

    const mcpBatch = await reqJSON<Array<{ error?: { code: number }; result?: unknown }>>(
      core,
      'POST',
      '/mcp',
      {
        token,
        headers: { 'Content-Type': 'application/json' },
        body: '[null, {"jsonrpc":"2.0","id":1,"method":"ping"}]',
      }
    );
    expect(mcpBatch.status).toBe(200);
    expect(mcpBatch.data[0].error?.code).toBe(-32600);
    expect(mcpBatch.data[1].result).toEqual({});

    const mcpTooBig = await reqJSON(core, 'POST', '/mcp', {
      token,
      headers: { 'Content-Type': 'application/json' },
      body: bigBody,
    });
    expect(mcpTooBig.status).toBe(413);

    // IPv6 loopback [::1]:18787
    const ipv6Req = new Request('http://[::1]:18787/mcp', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: 'http://[::1]:5173',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    const ipv6Res = await core.handleRequest(ipv6Req);
    expect(ipv6Res.status).toBe(200);
  });

  it('refuses to seed default dev owner credentials on production hostnames when secrets are unset', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const prodCore = new WorkspaceCore({
      sql,
      env: { SIEMBOX_DEMO_MODE: 'false' },
      doId: 'prod-do-id',
    });

    const prodLogin = await prodCore.handleRequest(
      new Request('https://app.siembox.com/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@siembox.local', password: 'siembox-dev-admin' }),
      })
    );
    expect(prodLogin.status).toBe(401);
    const users = sql.exec(`SELECT * FROM users`);
    expect(users.length).toBe(0);

    // Local loopback host DOES seed dev fallback
    const { sql: devSql } = createNodeSqlAdapter();
    initWorkspaceSchema(devSql);
    const devCore = new WorkspaceCore({
      sql: devSql,
      env: { SIEMBOX_DEMO_MODE: 'false' },
      doId: 'dev-do-id',
    });
    const devLogin = await devCore.handleRequest(
      new Request('http://127.0.0.1:18787/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@siembox.local', password: 'siembox-dev-admin' }),
      })
    );
    expect(devLogin.status).toBe(200);
  });

  it('keeps PATCH /api/v1/settings atomic on 403 and protects s3_session_token for owners only', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const createAdmin = await reqJSON(core, 'POST', '/api/v1/admin/users', {
      token: ownerToken,
      body: { email: 'admin2@siembox.test', password: 'AdminPassword123!', role: 'admin' },
    });
    expect(createAdmin.status).toBe(201);

    const adminLogin = await reqJSON<{ token: string }>(core, 'POST', '/api/v1/auth/login', {
      body: { email: 'admin2@siembox.test', password: 'AdminPassword123!' },
    });
    const adminToken = adminLogin.data.token;

    // Non-owner admin mixes workspace_name + storage_backend -> must 403 WITHOUT mutating workspace_name!
    const hijack = await reqJSON(core, 'PATCH', '/api/v1/settings', {
      token: adminToken,
      body: { workspace_name: 'Hijacked Name', quota_bytes: 123456, storage_backend: 'r2' },
    });
    expect(hijack.status).toBe(403);

    const afterHijack = await reqJSON<{ tenant_settings: { workspace_name: string; quota_bytes: number } }>(
      core,
      'GET',
      '/api/v1/settings',
      { token: ownerToken }
    );
    expect(afterHijack.data.tenant_settings.workspace_name).toBe('Siembox Cloud');
    expect(afterHijack.data.tenant_settings.quota_bytes).not.toBe(123456);

    // Non-owner admin sending s3_session_token alone must also 403
    const sessTok = await reqJSON(core, 'PATCH', '/api/v1/settings', {
      token: adminToken,
      body: { s3_session_token: 'temp-session-token' },
    });
    expect(sessTok.status).toBe(403);

    // Owner setting S3 creds including session token succeeds
    const ownerPatch = await reqJSON<{ instance_settings: { has_s3_credentials: boolean } }>(
      core,
      'PATCH',
      '/api/v1/settings',
      {
        token: ownerToken,
        body: {
          storage_backend: 'r2',
          s3_access_key: 'AKIAEXAMPLE123',
          s3_secret_key: 'secret-value-xyz',
          s3_session_token: 'session-tok-abc',
        },
      }
    );
    expect(ownerPatch.status).toBe(200);
    expect(ownerPatch.data.instance_settings.has_s3_credentials).toBe(true);
  });

  it('preserves integration secrets on empty patch, transitions pending->connected, attaches K2 token with SSRF checks, and keeps MCP sync metadata', async () => {
    const { core, sql } = createTestWorkspace();
    const token = await loginAsOwner(core);

    // Empty secret string on create must NOT mark connected/has_secret
    const c1 = await reqJSON<{ integration: { id: string; status: string; has_secret: boolean } }>(
      core,
      'POST',
      '/api/v1/integrations',
      {
        token,
        body: {
          provider: 'cloudflare',
          name: 'cf-prod',
          config: { account_id: 'acct123' },
          secrets: { api_token: '' },
        },
      }
    );
    expect(c1.status).toBe(201);
    expect(c1.data.integration.has_secret).toBe(false);
    expect(c1.data.integration.status).toBe('pending');
    const id = c1.data.integration.id;

    // Adding real secret transitions pending -> connected
    const p1 = await reqJSON<{ integration: { status: string; has_secret: boolean } }>(
      core,
      'PATCH',
      `/api/v1/integrations/${id}`,
      {
        token,
        body: { secrets: { api_token: 'cf_secret_real_token_12345' } },
      }
    );
    expect(p1.status).toBe(200);
    expect(p1.data.integration.status).toBe('connected');
    expect(p1.data.integration.has_secret).toBe(true);

    // Patching with empty secret must PRESERVE existing encrypted secret!
    const p2 = await reqJSON(core, 'PATCH', `/api/v1/integrations/${id}`, {
      token,
      body: { name: 'cf-prod-renamed', secrets: { api_token: '' } },
    });
    expect(p2.status).toBe(200);
    const encRow = sql.exec<{ secrets_enc: string }>(`SELECT secrets_enc FROM integrations WHERE id = ?`, id)[0];
    const decrypted = await core.vault.decryptJSON(encRow.secrets_enc);
    expect(decrypted.api_token).toBe('cf_secret_real_token_12345');

    // Seed discovered K2 stream and attach it -> persists k2_token_enc & has_k2_token
    sql.exec(
      `UPDATE integrations SET discovered_json = ?, last_sync_ts = 123456789, last_error = 'minor-warn' WHERE id = ?`,
      JSON.stringify([
        {
          id: 'k2-stream-1',
          kind: 'cf_k2_stream',
          name: 'siembox-k2',
          endpoint: 'https://k2-stream-1.k2.cloudflarestorage.com',
        },
      ]),
      id
    );
    const p3 = await reqJSON<{ k2_attached: boolean }>(core, 'PATCH', `/api/v1/integrations/${id}`, {
      token,
      body: {
        selected: [{ id: 'k2-stream-1', kind: 'cf_k2_stream', name: 'siembox-k2', attach_k2: true }],
      },
    });
    expect(p3.status).toBe(200);
    expect(p3.data.k2_attached).toBe(true);
    const settings = await reqJSON<{ tenant_settings: { k2_consume_enabled: boolean; has_k2_token: boolean } }>(
      core,
      'GET',
      '/api/v1/settings',
      { token }
    );
    expect(settings.data.tenant_settings.k2_consume_enabled).toBe(true);
    expect(settings.data.tenant_settings.has_k2_token).toBe(true);

    // MCP siembox_configure_integration must preserve last_sync_ts & last_error
    const mcpCfg = await reqJSON<{ result: { isError?: boolean; content: Array<{ text: string }> } }>(
      core,
      'POST',
      '/mcp',
      {
        token,
        body: {
          jsonrpc: '2.0',
          id: 42,
          method: 'tools/call',
          params: {
            name: 'siembox_configure_integration',
            arguments: {
              provider: 'cloudflare',
              name: 'cf-prod-renamed',
              selected_resources: [],
            },
          },
        },
      }
    );
    expect(mcpCfg.status).toBe(200);
    expect(mcpCfg.data.result.isError).toBeUndefined();
    const rowAfterMcp = sql.exec<{ last_sync_ts: number; last_error: string }>(
      `SELECT last_sync_ts, last_error FROM integrations WHERE id = ?`,
      id
    )[0];
    expect(rowAfterMcp.last_sync_ts).toBe(123456789);
    expect(rowAfterMcp.last_error).toBe('minor-warn');

    // SSRF blocks NAT64 and RFC 2544 benchmarking CIDRs
    expect(() => validateBaseURL('http://[64:ff9b::127.0.0.1]/api')).toThrow(/blocked/i);
    expect(() => validateBaseURL('http://198.18.0.1/api')).toThrow(/blocked/i);
  });

  it('enforces /api/v1/tail Origin + audit_logs blocks, hibernation WS host delivery, OTLP severityNumber + span events, and overview accuracy', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const sentFrames: string[] = [];
    const attachments = new Map<WebSocket, TailAttachment>();
    const fakeWs = {
      send: (data: string) => sentFrames.push(data),
      close: () => {},
      serializeAttachment: (att: TailAttachment) => attachments.set(fakeWs, att),
      deserializeAttachment: () => attachments.get(fakeWs) ?? null,
    } as unknown as WebSocket;

    const wsHost: TailWebSocketHost = {
      acceptWebSocket: (ws, att) => attachments.set(ws, att),
      getWebSockets: () => [...attachments.keys()],
    };

    const core = new WorkspaceCore({
      sql,
      env: {
        SIEMBOX_OWNER_EMAIL: 'owner@siembox.test',
        SIEMBOX_OWNER_PASSWORD: 'OwnerPassword123!',
        SIEMBOX_INGEST_KEY: 'sbx_ing_testseedkey0123456789abcdef',
      },
      doId: 'ws-test-do',
      wsHost,
    });
    const token = await loginAsOwner(core);

    // Foreign Origin on /api/v1/tail -> 403
    const badOrigin = await reqJSON(core, 'GET', '/api/v1/tail?signal=logs', {
      token,
      headers: { Origin: 'https://evil.attacker.example' },
    });
    expect(badOrigin.status).toBe(403);

    // audit_logs alias -> 403
    const auditTail = await reqJSON(core, 'GET', '/api/v1/tail?signal=audit_logs', { token });
    expect(auditTail.status).toBe(403);

    // traces alias normalized to spans -> 426 Upgrade required (not 400 invalid signal)
    const traceTail = await reqJSON(core, 'GET', '/api/v1/tail?signal=traces', { token });
    expect(traceTail.status).toBe(426);

    // Register a hibernated WS subscriber and ingest OTLP log with numeric severityNumber=17 (ERROR)
    wsHost.acceptWebSocket(fakeWs, { tenantId: 'default', signal: 'logs', filter: 'severity == "ERROR"' });
    const otlpLog = await reqJSON(core, 'POST', '/v1/logs', {
      token: 'sbx_ing_testseedkey0123456789abcdef',
      body: {
        resourceLogs: [
          {
            resource: {
              attributes: [
                { key: 'service.name', value: { stringValue: 'edge-api' } },
                { key: 'host.name', value: { stringValue: 'worker-iad-1' } },
              ],
            },
            scopeLogs: [
              {
                logRecords: [
                  { severityNumber: 17, body: { stringValue: 'upstream timeout' } },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(otlpLog.status).toBe(200);
    expect(sentFrames.length).toBe(1);
    expect(JSON.parse(sentFrames[0]).record.severity).toBe('ERROR');

    // Ingest OTLP trace with span events
    const otlpTrace = await reqJSON(core, 'POST', '/v1/traces', {
      token: 'sbx_ing_testseedkey0123456789abcdef',
      body: {
        resourceSpans: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'edge-api' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'trace-evt-1',
                    spanId: 'span-evt-1',
                    name: 'GET /checkout',
                    startTimeUnixNano: String(Date.now() * 1_000_000),
                    endTimeUnixNano: String((Date.now() + 25) * 1_000_000),
                    events: [
                      {
                        name: 'exception',
                        timeUnixNano: String((Date.now() + 10) * 1_000_000),
                        attributes: [{ key: 'exception.type', value: { stringValue: 'TimeoutError' } }],
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(otlpTrace.status).toBe(200);
    const wf = await reqJSON<{ spans: Array<{ events: Array<{ name: string; attrs: Record<string, string> }> }> }>(
      core,
      'GET',
      '/api/v1/traces/trace-evt-1',
      { token }
    );
    expect(wf.status).toBe(200);
    expect(wf.data.spans[0].events.length).toBe(1);
    expect(wf.data.spans[0].events[0].name).toBe('exception');
    expect(wf.data.spans[0].events[0].attrs['exception.type']).toBe('TimeoutError');

    // Overview shows real live_subscribers=1, active_hosts>=1, empty metrics segment_count=0
    const ov = await reqJSON<{
      live_subscribers: number;
      active_hosts: number;
      streams: Array<{ signal: string; segment_count: number }>;
      services: Array<{ service: string }>;
    }>(core, 'GET', '/api/v1/overview', { token });
    expect(ov.status).toBe(200);
    expect(ov.data.live_subscribers).toBe(1);
    expect(ov.data.active_hosts).toBeGreaterThanOrEqual(1);
    const metricStream = ov.data.streams.find((s) => s.signal === 'metrics');
    expect(metricStream?.segment_count).toBe(0);
    expect(ov.data.services.some((s) => s.service === 'edge-api')).toBe(true);
  });

  it('computes 2-hop toxic BFS, monorepo graph edges, strict dossier filtering, SARIF severity/category fixes, and MCP triage before-audit', async () => {
    const { core } = createTestWorkspace();
    const token = await loginAsOwner(core);
    const ingestKey = 'sbx_ing_testseedkey0123456789abcdef';

    // 2-hop trace: gateway (internet_facing via http.route) -> mid-api -> worker-svc -> orders-db
    const t0 = Date.now() * 1_000_000;
    await reqJSON(core, 'POST', '/v1/traces', {
      token: ingestKey,
      body: {
        resourceSpans: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'gateway' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'bfs-trace-1',
                    spanId: 's1',
                    name: 'GET /api',
                    startTimeUnixNano: String(t0),
                    endTimeUnixNano: String(t0 + 50_000_000),
                    attributes: [{ key: 'http.route', value: { stringValue: '/api' } }],
                  },
                ],
              },
            ],
          },
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'mid-api' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'bfs-trace-1',
                    spanId: 's2',
                    parentSpanId: 's1',
                    name: 'rpc.call',
                    startTimeUnixNano: String(t0 + 5_000_000),
                    endTimeUnixNano: String(t0 + 40_000_000),
                  },
                ],
              },
            ],
          },
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'worker-svc' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'bfs-trace-1',
                    spanId: 's3',
                    parentSpanId: 's2',
                    name: 'db.query',
                    startTimeUnixNano: String(t0 + 10_000_000),
                    endTimeUnixNano: String(t0 + 30_000_000),
                  },
                ],
              },
            ],
          },
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'orders-db' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'bfs-trace-1',
                    spanId: 's4',
                    parentSpanId: 's3',
                    name: 'SELECT',
                    startTimeUnixNano: String(t0 + 15_000_000),
                    endTimeUnixNano: String(t0 + 25_000_000),
                  },
                ],
              },
            ],
          },
        ],
      },
    });

    // Upload SARIF with rule ds_store_exposed (must be SAST, not IaC) + tag CRITICAL (must map critical!)
    const sarifSvcA = {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'semgrep',
              rules: [
                {
                  id: 'ds_store_exposed',
                  shortDescription: { text: 'Exposed .DS_Store handler' },
                  properties: { tags: ['CRITICAL', 'CWE-200'] },
                },
                {
                  id: 'DS002',
                  shortDescription: { text: 'Dockerfile runs as root' },
                  properties: { tags: ['dockerfile'] },
                },
              ],
            },
          },
          results: [
            {
              ruleId: 'ds_store_exposed',
              level: 'error',
              message: { text: 'Serves .DS_Store files' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'svc-a/main.go' }, region: { startLine: 12 } } }],
            },
            {
              ruleId: 'DS002',
              level: 'warning',
              message: { text: 'Missing USER directive' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'Dockerfile' }, region: { startLine: 1 } } }],
            },
          ],
        },
      ],
    };

    const upA = await reqJSON(core, 'POST', '/api/v1/ingest/scan', {
      token: ingestKey,
      headers: {
        'Content-Type': 'application/json',
        'X-Siembox-Repo': 'org/mono',
        'X-Siembox-Service': 'mid-api',
        'X-Siembox-Target': 'mid-api',
      },
      body: sarifSvcA,
    });
    expect(upA.status).toBe(200);

    // Upload finding for second service in same monorepo
    await reqJSON(core, 'POST', '/api/v1/ingest/scan', {
      token: ingestKey,
      headers: {
        'Content-Type': 'application/json',
        'X-Siembox-Repo': 'org/mono',
        'X-Siembox-Service': 'worker-svc',
        'X-Siembox-Target': 'worker-svc',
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
                message: { text: 'SQL injection in worker' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'worker/db.go' }, region: { startLine: 44 } } }],
              },
            ],
          },
        ],
      },
    });

    // Map org/mono -> mid-api
    await reqJSON(core, 'POST', '/api/v1/command/mappings', {
      token,
      body: { match_kind: 'repo', pattern: 'org/mono', target_asset_type: 'service', target_asset_id: 'mid-api' },
    });

    // Verify SARIF category & severity
    const finds = await reqJSON<{ findings: Array<{ id: string; rule_id: string; category: string; severity: string }> }>(
      core,
      'GET',
      '/api/v1/scans/findings',
      { token }
    );
    const dsStore = finds.data.findings.find((f) => f.rule_id === 'ds_store_exposed');
    const ds002 = finds.data.findings.find((f) => f.rule_id === 'DS002');
    expect(dsStore?.category).toBe('sast');
    expect(dsStore?.severity).toBe('critical');
    expect(ds002?.category).toBe('iac');

    // Verify 2-hop BFS: mid-api reaches orders-db (2 hops) AND is internet-reachable (1 hop from gateway)!
    const dossierMid = await reqJSON<{
      toxic: { internet_facing: boolean; datastores?: string[] };
      findings: Array<{ rule_id: string }>;
    }>(core, 'GET', '/api/v1/command/assets/service/mid-api', { token });
    expect(dossierMid.status).toBe(200);
    expect(dossierMid.data.toxic.internet_facing).toBe(true);
    expect(dossierMid.data.toxic.datastores).toContain('orders-db');
    // Strict dossier filter: worker-svc finding (`sql-inj`) must NOT bleed into mid-api dossier!
    expect(dossierMid.data.findings.some((f) => f.rule_id === 'sql-inj')).toBe(false);

    // Graph must emit BOTH monorepo edges (repo:org/mono -> service:mid-api AND -> service:worker-svc)
    const graph = await reqJSON<{ edges: Array<{ source: string; target: string }> }>(
      core,
      'GET',
      '/api/v1/command/graph',
      { token }
    );
    expect(graph.data.edges.some((e) => e.source === 'repo:org/mono' && e.target === 'service:mid-api')).toBe(true);
    expect(graph.data.edges.some((e) => e.source === 'repo:org/mono' && e.target === 'service:worker-svc')).toBe(true);

    // MCP siembox_triage_finding records `before_json` in audit log
    await reqJSON(core, 'POST', '/mcp', {
      token,
      body: {
        jsonrpc: '2.0',
        id: 99,
        method: 'tools/call',
        params: {
          name: 'siembox_triage_finding',
          arguments: { finding_id: dsStore!.id, status: 'triaging' },
        },
      },
    });
    const audit = await reqJSON<{ entries: Array<{ action: string; before_json?: string }> }>(
      core,
      'GET',
      '/api/v1/admin/audit?action=mcp.siembox_triage_finding',
      { token }
    );
    expect(audit.data.entries[0]?.before_json).toContain('"status":"open"');
  });

  it('aligns cleanup dry-run vs execute across all blob kinds, scrubs broad sbx_* tokens, and restricts prod loopback CORS', async () => {
    const { core, sql } = createTestWorkspace();
    const token = await loginAsOwner(core);

    const oldTs = Date.now() * 1_000_000 - 45 * 86_400 * 1e9;
    await core.blobs.putCompressedBlob('default', 'scans', 'old-scan-1', '{"a":1}');
    await core.blobs.putCompressedBlob('default', 'logs', 'old-log-1', '{"b":2}');
    sql.exec(`UPDATE blob_store SET created_at = ?`, oldTs);

    const dry = await reqJSON<{ plan: { expired_segments: number; confirm_token: string } }>(
      core,
      'POST',
      '/api/v1/settings/cleanup',
      { token, body: { dry_run: true } }
    );
    expect(dry.status).toBe(200);
    expect(dry.data.plan.expired_segments).toBe(2);

    const exec = await reqJSON<{ deleted_segments: number }>(
      core,
      'POST',
      '/api/v1/settings/cleanup',
      { token, body: { dry_run: false, confirm_token: dry.data.plan.confirm_token } }
    );
    expect(exec.status).toBe(200);
    expect(exec.data.deleted_segments).toBe(2);
    expect(sql.exec(`SELECT COUNT(*) AS c FROM blob_store`)[0]?.c).toBe(0);

    // Broad sbx_* scrubbing
    expect(scrubAuditString('confirm=sbx_cfm_abcdef123456')).toBe('confirm=[REDACTED]');
    expect(scrubAuditString('custom=sbx_custom_secret9999')).toBe('custom=[REDACTED]');

    // Worker index.ts CORS blocks arbitrary localhost port when targeting production app.siembox.com
    const dummyEnv = {} as Env;
    const prodResp = await workerDefault.fetch(
      new Request('https://app.siembox.com/healthz', {
        headers: { Origin: 'http://localhost:9999' },
      }),
      dummyEnv
    );
    expect(prodResp.status).toBe(200);
    expect(prodResp.headers.get('Access-Control-Allow-Origin')).toBeNull();

    const localResp = await workerDefault.fetch(
      new Request('http://127.0.0.1:18787/healthz', {
        headers: { Origin: 'http://localhost:9999' },
      }),
      dummyEnv
    );
    expect(localResp.status).toBe(200);
    expect(localResp.headers.get('Access-Control-Allow-Origin')).toBe('http://localhost:9999');
  });
});
