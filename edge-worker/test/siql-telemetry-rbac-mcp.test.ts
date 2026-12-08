import { describe, expect, it } from 'vitest';
import type { AuditVerifyResult, CleanupResult, QueryResult, SettingsResponse } from '../src/types';
import { createMockR2Bucket, createTestWorkspace, loginAsOwner, reqJSON } from './helpers';

const INGEST_KEY = 'sbx_ing_testseedkey0123456789abcdef';

describe('SiQL, 5-role RBAC, MCP confinement, SSRF & settings/cleanup', () => {
  it('enforces onboarding_completed=false on first boot and reports storage_backend & r2_bound', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    const setRes = await reqJSON<SettingsResponse>(core, 'GET', '/api/v1/settings', {
      token: ownerToken,
    });
    expect(setRes.status).toBe(200);
    expect(setRes.data.tenant_settings.onboarding_completed).toBe(false);
    expect(setRes.data.storage_backend).toBe('local');
    expect(setRes.data.r2_bound).toBe(false);
    expect(setRes.data.can_manage_storage).toBe(true);

    // With R2 bound -> automatically switches active backend to "r2"
    const { bucket } = createMockR2Bucket();
    const r2Ws = createTestWorkspace({ env: { R2_BUCKET: bucket } });
    const r2Owner = await loginAsOwner(r2Ws.core);
    const r2Set = await reqJSON<SettingsResponse>(r2Ws.core, 'GET', '/api/v1/settings', {
      token: r2Owner,
    });
    expect(r2Set.data.storage_backend).toBe('r2');
    expect(r2Set.data.r2_bound).toBe(true);
    expect(r2Set.data.instance_settings.storage_backend).toBe('r2');
  });

  it('enforces 5-role RBAC, owner/admin privilege boundaries, last-owner 409, and SiQL audit 403', async () => {
    const { core, db } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // List users to find seeded owner id
    const users0 = await reqJSON<{ users: Array<{ id: string; role: string }> }>(
      core,
      'GET',
      '/api/v1/admin/users',
      { token: ownerToken }
    );
    const ownerId = users0.data.users[0].id;

    // Cannot demote or delete last active owner (409 Conflict)
    const demoteLast = await reqJSON(core, 'PATCH', `/api/v1/admin/users/${ownerId}`, {
      token: ownerToken,
      body: { role: 'admin' },
    });
    expect(demoteLast.status).toBe(409);

    const delLast = await reqJSON(core, 'DELETE', `/api/v1/admin/users/${ownerId}`, {
      token: ownerToken,
    });
    expect(delLast.status).toBe(409);

    // Owner creates admin, operator, and viewer
    const mkUser = async (email: string, role: string) => {
      const r = await reqJSON<{ user: { id: string } }>(core, 'POST', '/api/v1/admin/users', {
        token: ownerToken,
        body: { email, password: 'Password1234!', role },
      });
      expect(r.status).toBe(201);
      const login = await reqJSON<{ token: string }>(core, 'POST', '/api/v1/auth/login', {
        body: { email, password: 'Password1234!' },
      });
      return { id: r.data.user.id, token: login.data.token };
    };

    const admin = await mkUser('admin@siembox.test', 'admin');
    const operator = await mkUser('ops@siembox.test', 'operator');
    const viewer = await mkUser('viewer@siembox.test', 'viewer');

    // Admin CANNOT create owner/admin user or mint/revoke admin key
    const adminCreateOwner = await reqJSON(core, 'POST', '/api/v1/admin/users', {
      token: admin.token,
      body: { email: 'rogue@siembox.test', password: 'Password1234!', role: 'owner' },
    });
    expect(adminCreateOwner.status).toBe(403);

    const adminEditOwner = await reqJSON(core, 'PATCH', `/api/v1/admin/users/${ownerId}`, {
      token: admin.token,
      body: { disabled: true },
    });
    expect(adminEditOwner.status).toBe(403);

    const adminMintAdminKey = await reqJSON(core, 'POST', '/api/v1/admin/keys', {
      token: admin.token,
      body: { name: 'escalation', scope: 'admin' },
    });
    expect(adminMintAdminKey.status).toBe(403);

    // Viewer & Operator get 403 on SiQL `audit`, while Owner succeeds
    const viewerAuditSiql = await reqJSON(core, 'POST', '/api/v1/query', {
      token: viewer.token,
      body: { query: 'audit | limit 10' },
    });
    expect(viewerAuditSiql.status).toBe(403);

    const opAuditSiql = await reqJSON(core, 'POST', '/api/v1/query', {
      token: operator.token,
      body: { query: 'audit | limit 10' },
    });
    expect(opAuditSiql.status).toBe(403);

    const ownerAuditSiql = await reqJSON<QueryResult>(core, 'POST', '/api/v1/query', {
      token: ownerToken,
      body: { query: 'audit | stats count() by action | sort count desc | limit 5' },
    });
    expect(ownerAuditSiql.status).toBe(200);
    expect(ownerAuditSiql.data.rows.length).toBeGreaterThan(0);

    // WebSocket tail rejects signal=audit with 403
    const tailAudit = await reqJSON(core, 'GET', '/api/v1/tail?signal=audit', {
      token: ownerToken,
    });
    expect(tailAudit.status).toBe(403);

    // audit_logs is forever append-only even at SQLite trigger layer!
    expect(() => db.prepare('DELETE FROM audit_logs').run()).toThrow(/append-only/);
    expect(() => db.prepare("UPDATE audit_logs SET status = 'tampered'").run()).toThrow(/append-only/);

    // Verify audit chain integrity
    const verifyRes = await reqJSON<AuditVerifyResult>(core, 'GET', '/api/v1/admin/audit/verify', {
      token: ownerToken,
    });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.data.valid).toBe(true);
    expect(verifyRes.data.checked_entries).toBeGreaterThanOrEqual(5);
  });

  it('enforces sbx_agt_ /mcp-only confinement, 13 scoped tools, rate limits, and dry-run confirm cleanup', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);

    // Mint read-only agent key (rpm=3) and ops_admin agent key
    const readKeyRes = await reqJSON<{ plain_key: string }>(core, 'POST', '/api/v1/admin/keys', {
      token: ownerToken,
      body: {
        name: 'triage-readonly',
        scope: 'agent',
        agent_name: 'claude-read',
        agent_permissions: 'read',
        rate_limit_rpm: 3,
      },
    });
    expect(readKeyRes.status).toBe(201);
    const readAgentKey = readKeyRes.data.plain_key;
    expect(readAgentKey.startsWith('sbx_agt_')).toBe(true);

    const opsKeyRes = await reqJSON<{ plain_key: string }>(core, 'POST', '/api/v1/admin/keys', {
      token: ownerToken,
      body: {
        name: 'ops-bot',
        scope: 'agent',
        agent_name: 'claude-ops',
        agent_permissions: 'ops_admin',
        rate_limit_rpm: 60,
      },
    });
    const opsAgentKey = opsKeyRes.data.plain_key;

    // Strict /mcp-only confinement: 403 everywhere else!
    expect((await reqJSON(core, 'GET', '/api/v1/overview', { token: readAgentKey })).status).toBe(403);
    expect(
      (await reqJSON(core, 'POST', '/api/v1/auth/login', { body: { api_key: readAgentKey } })).status
    ).toBe(403);
    expect(
      (await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', { token: readAgentKey, body: '{}' })).status
    ).toBe(403);
    expect((await reqJSON(core, 'GET', '/api/v1/auth/status', { token: readAgentKey })).status).toBe(403);

    // MCP initialize + tools/list (all 13 tools)
    const initRes = await reqJSON<{ result: { protocolVersion: string } }>(core, 'POST', '/mcp', {
      token: opsAgentKey,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize' },
    });
    expect(initRes.status).toBe(200);
    expect(initRes.data.result.protocolVersion).toBe('2025-03-26');
    expect(initRes.headers.get('Mcp-Session-Id')?.startsWith('mcp_')).toBe(true);

    const listRes = await reqJSON<{ result: { tools: Array<{ name: string }> } }>(
      core,
      'POST',
      '/mcp',
      {
        token: opsAgentKey,
        body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      }
    );
    expect(listRes.data.result.tools).toHaveLength(13);

    // Read-only agent denied on triage & ops_admin tools (-32003) and hits 429 on 4th call (rpm=3)
    const denied = await reqJSON<{ error: { code: number } }>(core, 'POST', '/mcp', {
      token: readAgentKey,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'siembox_run_cleanup', arguments: { dry_run: true } },
      },
    });
    expect(denied.data.error.code).toBe(-32003);

    // Batch of 2 consumes remaining 2 tokens, next call returns 429
    const batch = await reqJSON<unknown[]>(core, 'POST', '/mcp', {
      token: readAgentKey,
      body: [
        { jsonrpc: '2.0', id: 2, method: 'ping' },
        { jsonrpc: '2.0', id: 3, method: 'ping' },
      ],
    });
    expect(batch.status).toBe(200);
    expect(Array.isArray(batch.data)).toBe(true);

    const limited = await reqJSON(core, 'POST', '/mcp', {
      token: readAgentKey,
      body: { jsonrpc: '2.0', id: 4, method: 'ping' },
    });
    expect(limited.status).toBe(429);

    // ops_admin agent runs cleanup dry_run -> confirm_token -> execute -> replay rejected
    const dryRes = await reqJSON<{ result: { content: Array<{ text: string }> } }>(
      core,
      'POST',
      '/mcp',
      {
        token: opsAgentKey,
        body: {
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: { name: 'siembox_run_cleanup', arguments: { dry_run: true } },
        },
      }
    );
    const dryPayload = JSON.parse(dryRes.data.result.content[0].text) as CleanupResult;
    expect(dryPayload.dry_run).toBe(true);
    expect(dryPayload.audit_logs_preserved).toBe(true);
    const confirmToken = dryPayload.plan.confirm_token!;
    expect(confirmToken.startsWith('sbx_cfm_')).toBe(true);

    const execRes = await reqJSON<{ result: { content: Array<{ text: string }> } }>(
      core,
      'POST',
      '/mcp',
      {
        token: opsAgentKey,
        body: {
          jsonrpc: '2.0',
          id: 11,
          method: 'tools/call',
          params: {
            name: 'siembox_run_cleanup',
            arguments: { dry_run: false, confirm_token: confirmToken },
          },
        },
      }
    );
    const execPayload = JSON.parse(execRes.data.result.content[0].text) as CleanupResult;
    expect(execPayload.dry_run).toBe(false);
    expect(execPayload.audit_logs_preserved).toBe(true);

    // Reusing single-use confirm_token fails!
    const replayRes = await reqJSON<{ result: { isError: boolean } }>(core, 'POST', '/mcp', {
      token: opsAgentKey,
      body: {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'siembox_run_cleanup',
          arguments: { dry_run: false, confirm_token: confirmToken },
        },
      },
    });
    expect(replayRes.data.result.isError).toBe(true);

    // Verify audit chain still valid and recorded MCP actions
    const verify = await reqJSON<AuditVerifyResult>(core, 'GET', '/api/v1/admin/audit/verify', {
      token: ownerToken,
    });
    expect(verify.data.valid).toBe(true);
  });

  it('blocks SSRF targets and supports live public GitHub org/user discovery without token + repo sync', async () => {
    let capturedUA = '';
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const hdrs = new Headers(init?.headers);
      capturedUA = hdrs.get('User-Agent') ?? '';
      if (url.includes('/orgs/phr3nzy/repos')) {
        return new Response('Not Found', { status: 404 });
      }
      if (url.includes('/users/phr3nzy/repos')) {
        return new Response(
          JSON.stringify([
            {
              id: 777,
              full_name: 'phr3nzy/siembox',
              default_branch: 'main',
              language: 'Go',
              html_url: 'https://github.com/phr3nzy/siembox',
              private: false,
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 200 });
    };

    const { core } = createTestWorkspace({ fetchImpl: mockFetch });
    const ownerToken = await loginAsOwner(core);

    // SSRF rejection on loopback, metadata, obfuscated IPv4, IPv6 loopback
    for (const badUrl of [
      'http://127.0.0.1:8080',
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/',
      'http://[::1]:8080',
      'http://0x7f000001/',
      'http://localhost/api',
    ]) {
      const r = await reqJSON(core, 'POST', '/api/v1/integrations', {
        token: ownerToken,
        body: { provider: 'github', name: 'ssrf', config: { base_url: badUrl } },
      });
      expect(r.status).toBe(400);
    }

    // Public GitHub integration without a PAT
    const createRes = await reqJSON<{ integration: { id: string } }>(
      core,
      'POST',
      '/api/v1/integrations',
      {
        token: ownerToken,
        body: {
          provider: 'github',
          name: 'phr3nzy-public',
          config: { org: 'phr3nzy' },
        },
      }
    );
    expect(createRes.status).toBe(201);
    const id = createRes.data.integration.id;

    const discRes = await reqJSON<{
      discovery: { resources: Array<{ id: string; name: string; kind: string }> };
    }>(core, 'POST', `/api/v1/integrations/${id}/discover`, { token: ownerToken });
    expect(discRes.status).toBe(200);
    expect(capturedUA).toBe('siembox-edge/3.2.1');
    expect(discRes.data.discovery.resources[0].name).toBe('phr3nzy/siembox');

    // Sync selected repo -> asset_mappings (match_kind = "repo")
    const patchRes = await reqJSON<{ synced_mappings: number }>(
      core,
      'PATCH',
      `/api/v1/integrations/${id}`,
      {
        token: ownerToken,
        body: {
          selected: [
            {
              id: 'gh:777',
              kind: 'repo',
              name: 'phr3nzy/siembox',
              target_asset_type: 'service',
              target_asset_id: 'siemboxd',
            },
          ],
        },
      }
    );
    expect(patchRes.status).toBe(200);
    expect(patchRes.data.synced_mappings).toBe(1);

    const mapsRes = await reqJSON<{ mappings: Array<{ match_kind: string; pattern: string }> }>(
      core,
      'GET',
      '/api/v1/command/mappings',
      { token: ownerToken }
    );
    expect(mapsRes.data.mappings.some((m) => m.match_kind === 'repo' && m.pattern === 'phr3nzy/siembox')).toBe(
      true
    );
  });

  it('ingests OTLP traces/metrics/logs + syslog and serves Overview, Traces, Topology, Metrics, SiQL', async () => {
    const { core } = createTestWorkspace();
    const ownerToken = await loginAsOwner(core);
    const now = Date.now() * 1_000_000;

    // OTLP Traces
    const trRes = await reqJSON(core, 'POST', '/v1/traces', {
      token: INGEST_KEY,
      body: {
        resourceSpans: [
          {
            resource: {
              attributes: [{ key: 'service.name', value: { stringValue: 'siembox-edge' } }],
            },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: '0123456789abcdef0123456789abcdef',
                    spanId: '1111111111111111',
                    name: 'GET /api/v1/overview',
                    startTimeUnixNano: String(now - 50_000_000),
                    endTimeUnixNano: String(now),
                    status: { code: 1 },
                  },
                ],
              },
            ],
          },
          {
            resource: {
              attributes: [{ key: 'service.name', value: { stringValue: 'siemboxd' } }],
            },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: '0123456789abcdef0123456789abcdef',
                    spanId: '2222222222222222',
                    parentSpanId: '1111111111111111',
                    name: 'SQLite.Query',
                    startTimeUnixNano: String(now - 40_000_000),
                    endTimeUnixNano: String(now - 10_000_000),
                    status: { code: 2, message: 'timeout' },
                  },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(trRes.status).toBe(200);

    // OTLP Metrics
    const mRes = await reqJSON(core, 'POST', '/v1/metrics', {
      token: INGEST_KEY,
      body: {
        resourceMetrics: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'siembox-edge' } }] },
            scopeMetrics: [
              {
                metrics: [
                  {
                    name: 'http.server.duration_ms',
                    gauge: {
                      dataPoints: [{ timeUnixNano: String(now), asDouble: 42.5 }],
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
    });
    expect(mRes.status).toBe(200);

    // Syslog
    const sysRes = await reqJSON<{ ingested: number }>(core, 'POST', '/api/v1/ingest/syslog', {
      token: INGEST_KEY,
      body: '<131>1 2026-11-30T12:00:00Z edge-01 siembox-edge - - - upstream timeout on siemboxd\n',
      headers: { 'Content-Type': 'text/plain' },
    });
    expect(sysRes.status).toBe(200);
    expect(sysRes.data.ingested).toBe(1);

    // Query traces, waterfall, topology, metrics, overview, SiQL
    const tracesList = await reqJSON<{ traces: Array<{ trace_id: string; error_count: number }> }>(
      core,
      'GET',
      '/api/v1/traces',
      { token: ownerToken }
    );
    expect(tracesList.data.traces).toHaveLength(1);
    expect(tracesList.data.traces[0].error_count).toBe(1);

    const wf = await reqJSON<{ spans: unknown[] }>(
      core,
      'GET',
      '/api/v1/traces/0123456789abcdef0123456789abcdef',
      { token: ownerToken }
    );
    expect(wf.status).toBe(200);
    expect(wf.data.spans).toHaveLength(2);

    const topo = await reqJSON<{ nodes: unknown[]; edges: unknown[] }>(
      core,
      'GET',
      '/api/v1/topology',
      { token: ownerToken }
    );
    expect(topo.data.nodes).toHaveLength(2);
    expect(topo.data.edges).toHaveLength(1);

    const mNames = await reqJSON<{ names: string[] }>(core, 'GET', '/api/v1/metrics/names', {
      token: ownerToken,
    });
    expect(mNames.data.names).toContain('http.server.duration_ms');

    const siql = await reqJSON<QueryResult>(core, 'POST', '/api/v1/query', {
      token: ownerToken,
      body: {
        query:
          'traces | where status_code == "ERROR" and service startswith "siem" | stats count(), avg(duration_ms) by service',
      },
    });
    expect(siql.status).toBe(200);
    expect(siql.data.rows).toHaveLength(1);
    expect(siql.data.rows[0].service).toBe('siemboxd');
  });
});
