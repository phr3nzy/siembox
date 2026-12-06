import { describe, expect, it } from 'vitest';
import worker from '../src/index';
import type { CleanupResult, Env, QueryResult } from '../src/types';
import { createTestWorkspace, loginAsOwner, reqJSON } from './helpers';

const INGEST_KEY = 'sbx_ing_testseedkey0123456789abcdef';

describe('edge cases: scan lifecycle, MCP 13 tools, SiQL ops, demo mode, webhooks & router', () => {
  it('handles accepted_risk preservation, regression reopening, reconcile=false, and multipart scan upload', async () => {
    const { core } = createTestWorkspace();
    const owner = await loginAsOwner(core);

    const makeTrivy = (vulnId: string) => ({
      SchemaVersion: 2,
      ArtifactType: 'filesystem',
      ArtifactName: '.',
      Results: [
        {
          Target: 'go.mod',
          Class: 'lang-pkgs',
          Vulnerabilities: [
            {
              VulnerabilityID: vulnId,
              PkgName: 'example.com/lib',
              InstalledVersion: '1.0.0',
              Severity: 'CRITICAL',
              Title: `Critical ${vulnId}`,
            },
          ],
        },
      ],
    });

    // 1. Upload CVE-1 -> open critical
    const r1 = await reqJSON<{ critical_count: number; gate_failed: boolean }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=org/app&branch=main&service=api',
      { token: INGEST_KEY, body: makeTrivy('CVE-2026-0001') }
    );
    expect(r1.status).toBe(200);
    expect(r1.data.critical_count).toBe(1);
    expect(r1.data.gate_failed).toBe(true);

    // 2. Mark accepted_risk -> re-upload -> stays accepted_risk and does NOT trip gate!
    const list1 = await reqJSON<{ findings: Array<{ id: string; status: string }> }>(
      core,
      'GET',
      '/api/v1/scans/findings',
      { token: owner }
    );
    const fid = list1.data.findings[0].id;
    const patch = await reqJSON(core, 'PATCH', `/api/v1/scans/findings/${fid}`, {
      token: owner,
      body: { status: 'accepted_risk' },
    });
    expect(patch.status).toBe(200);

    const r2 = await reqJSON<{ critical_count: number; gate_failed: boolean }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=org/app&branch=main&service=api',
      { token: INGEST_KEY, body: makeTrivy('CVE-2026-0001') }
    );
    expect(r2.status).toBe(200);
    expect(r2.data.critical_count).toBe(0);
    expect(r2.data.gate_failed).toBe(false);

    // 3. Upload CVE-2, then empty with reconcile=false -> CVE-2 stays open
    await reqJSON(core, 'POST', '/api/v1/ingest/scan?repo=org/app&branch=main&service=api', {
      token: INGEST_KEY,
      body: makeTrivy('CVE-2026-0002'),
    });
    const rNoRec = await reqJSON<{ resolved_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=org/app&branch=main&service=api&reconcile=false',
      {
        token: INGEST_KEY,
        body: { SchemaVersion: 2, ArtifactType: 'filesystem', ArtifactName: '.', Results: [] },
      }
    );
    expect(rNoRec.data.resolved_findings).toBe(0);

    // 4. Reconcile=true resolves CVE-2, then re-uploading CVE-2 reopens it as a regression
    const rRec = await reqJSON<{ resolved_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=org/app&branch=main&service=api&reconcile=true',
      {
        token: INGEST_KEY,
        body: { SchemaVersion: 2, ArtifactType: 'filesystem', ArtifactName: '.', Results: [] },
      }
    );
    expect(rRec.data.resolved_findings).toBe(1);

    const rRegress = await reqJSON<{ new_findings: number }>(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=org/app&branch=main&service=api',
      { token: INGEST_KEY, body: makeTrivy('CVE-2026-0002') }
    );
    expect(rRegress.data.new_findings).toBe(1);

    // 5. Multipart form upload
    const fd = new FormData();
    fd.append('repo', 'org/multipart-app');
    fd.append('branch', 'main');
    fd.append(
      'file',
      new Blob([JSON.stringify(makeTrivy('CVE-2026-0003'))], { type: 'application/json' }),
      'trivy.json'
    );
    const mpResp = await core.handleRequest(
      new Request('https://app.siembox.com/api/v1/ingest/scan', {
        method: 'POST',
        headers: { Authorization: `Bearer ${INGEST_KEY}` },
        body: fd,
      })
    );
    expect(mpResp.status).toBe(200);
    const mpJson = (await mpResp.json()) as { ingested_findings: number };
    expect(mpJson.ingested_findings).toBe(1);
  });

  it('exercises all 13 MCP tools, read-only agent audit isolation, Origin DNS-rebinding guard, and quota clamping', async () => {
    const { core } = createTestWorkspace();
    const owner = await loginAsOwner(core);

    // Seed scan + trace + NDJSON so stories, findings, traces exist
    await reqJSON(
      core,
      'POST',
      '/api/v1/ingest/scan?repo=phr3nzy/siembox&branch=main&service=siemboxd',
      {
        token: INGEST_KEY,
        body: {
          SchemaVersion: 2,
          ArtifactType: 'filesystem',
          ArtifactName: '.',
          Results: [
            {
              Target: 'go.mod',
              Class: 'lang-pkgs',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2026-1111',
                  PkgName: 'net/http',
                  InstalledVersion: '1.0',
                  Severity: 'CRITICAL',
                  Title: 'Critical vuln',
                },
              ],
            },
          ],
        },
      }
    );
    const now = Date.now() * 1_000_000;
    await reqJSON(core, 'POST', '/v1/traces', {
      token: INGEST_KEY,
      body: {
        resourceSpans: [
          {
            resource: { attributes: [{ key: 'service.name', value: { stringValue: 'siemboxd' } }] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                    spanId: 'bbbbbbbbbbbbbbbb',
                    name: 'POST /ingest',
                    startTimeUnixNano: String(now - 10_000_000),
                    endTimeUnixNano: String(now),
                    status: { code: 1 },
                  },
                ],
              },
            ],
          },
        ],
      },
    });

    const readKey = (
      await reqJSON<{ plain_key: string; record: { id: string } }>(core, 'POST', '/api/v1/admin/keys', {
        token: owner,
        body: { name: 'ro', scope: 'agent', agent_name: 'ro-bot', agent_permissions: 'read' },
      })
    ).data;
    const opsKey = (
      await reqJSON<{ plain_key: string }>(core, 'POST', '/api/v1/admin/keys', {
        token: owner,
        body: { name: 'ops', scope: 'agent', agent_name: 'ops-bot', agent_permissions: 'ops_admin' },
      })
    ).data.plain_key;

    // DNS rebinding / bad Origin check on /mcp
    const badOrigin = await reqJSON(core, 'POST', '/mcp', {
      token: opsKey,
      headers: { Origin: 'https://evil.attacker.test' },
      body: { jsonrpc: '2.0', id: 1, method: 'ping' },
    });
    expect(badOrigin.status).toBe(403);

    const loopbackCrossHost = await reqJSON(core, 'POST', '/mcp', {
      token: opsKey,
      headers: { Origin: 'http://localhost:5173' },
      body: { jsonrpc: '2.0', id: 1, method: 'ping' },
    });
    expect(loopbackCrossHost.status).toBe(403);

    const callTool = async (token: string, name: string, args: Record<string, unknown> = {}) => {
      const r = await reqJSON<{
        result?: { content: Array<{ text: string }>; isError?: boolean };
        error?: { code: number; message: string };
      }>(core, 'POST', '/mcp', {
        token,
        body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
      });
      expect(r.status).toBe(200);
      expect(r.data.error).toBeUndefined();
      expect(r.data.result?.isError).toBeFalsy();
      return JSON.parse(r.data.result!.content[0].text) as Record<string, unknown>;
    };

    // Tier 1: Read tools (all 5)
    const sitrep = await callTool(readKey.plain_key, 'siembox_get_posture_sitrep', { range: '24h' });
    const stories = sitrep.stories as Array<{ id: string }>;
    expect(stories.length).toBeGreaterThanOrEqual(1);

    const dossier = await callTool(readKey.plain_key, 'siembox_inspect_asset', {
      asset_type: 'service',
      asset_id: 'siemboxd',
    });
    const findings = dossier.findings as Array<{ id: string }>;
    expect(findings.length).toBe(1);

    const trace = await callTool(readKey.plain_key, 'siembox_get_trace', {
      trace_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    });
    expect((trace.spans as unknown[]).length).toBe(1);

    const siqlAudit = await callTool(readKey.plain_key, 'siembox_query_siql', {
      query: 'audit | limit 50',
    });
    // Read-only agent MUST ONLY see its own actor_id entries, never owner login entries!
    const auditRows = siqlAudit.rows as Array<{ actor_id: string }>;
    expect(auditRows.every((r) => r.actor_id === readKey.record.id)).toBe(true);

    const auditTool = await callTool(readKey.plain_key, 'siembox_query_audit_log', { limit: 50 });
    expect(
      (auditTool.entries as Array<{ actor_id: string }>).every((e) => e.actor_id === readKey.record.id)
    ).toBe(true);

    // Tier 2: Triage tools (all 4)
    await callTool(opsKey, 'siembox_triage_story', {
      story_id: stories[0].id,
      status: 'investigating',
    });
    await callTool(opsKey, 'siembox_promote_story_to_case', { story_id: stories[0].id });
    await callTool(opsKey, 'siembox_triage_finding', {
      finding_id: findings[0].id,
      status: 'triaging',
    });
    await callTool(opsKey, 'siembox_trust_baseline', {
      scope_key: 'siemboxd',
      kind: 'egress_dest',
      value: 'api.github.com',
    });

    // Tier 3: Ops Admin tools (all 4)
    await callTool(opsKey, 'siembox_link_repo_to_service', {
      match_kind: 'repo',
      pattern: 'phr3nzy/siembox',
      target_asset_id: 'siemboxd',
    });
    await callTool(opsKey, 'siembox_configure_integration', {
      provider: 'github',
      name: 'mcp-gh',
      selected_resources: [
        { id: 'gh:1', kind: 'repo', name: 'phr3nzy/siembox', target_asset_id: 'siemboxd' },
      ],
    });
    const retOut = await callTool(opsKey, 'siembox_update_retention', {
      logs_days: 14,
      quota_bytes: 999 * 1024 * 1024 * 1024, // exceeds 5 GiB -> must clamp!
    });
    expect(retOut.quota_clamped).toBe(true);

    // Cross-actor cleanup confirm_token rejection
    const dry = (await callTool(opsKey, 'siembox_run_cleanup', {
      dry_run: true,
    })) as unknown as CleanupResult;
    const ownerCrossActor = await reqJSON(core, 'POST', '/api/v1/settings/cleanup', {
      token: owner,
      body: { dry_run: false, confirm_token: dry.plan.confirm_token },
    });
    expect(ownerCrossActor.status).toBe(400);

    // Resources list & read
    const resList = await reqJSON<{ result: { resources: unknown[] } }>(core, 'POST', '/mcp', {
      token: readKey.plain_key,
      body: { jsonrpc: '2.0', id: 9, method: 'resources/list' },
    });
    expect(resList.data.result.resources).toHaveLength(4);
  });

  it('supports SiQL full operator set and enforces ScopeQuery audit 403', async () => {
    const { core } = createTestWorkspace();
    const owner = await loginAsOwner(core);

    const qryKey = (
      await reqJSON<{ plain_key: string }>(core, 'POST', '/api/v1/admin/keys', {
        token: owner,
        body: { name: 'readonly-query', scope: 'query' },
      })
    ).data.plain_key;

    await reqJSON(core, 'POST', '/api/v1/ingest/ndjson', {
      token: INGEST_KEY,
      body: [
        JSON.stringify({ service: 'alpha-api', severity: 'ERROR', body: 'db timeout 504', latency: 500 }),
        JSON.stringify({ service: 'alpha-api', severity: 'INFO', body: 'ok 200', latency: 10 }),
        JSON.stringify({ service: 'beta-worker', severity: 'WARN', body: 'retry queue', latency: 100 }),
      ].join('\n'),
    });

    const q1 = await reqJSON<QueryResult>(core, 'POST', '/api/v1/query', {
      token: qryKey,
      body: {
        query:
          'logs | where (service startswith "alpha" or service endswith "worker") and body matches "timeout|retry" and severity in ("ERROR", "WARN") | stats count(), min(severity_num), max(severity_num) by service | sort service asc',
      },
    });
    expect(q1.status).toBe(200);
    expect(q1.data.rows).toHaveLength(2);
    expect(q1.data.rows[0].service).toBe('alpha-api');

    // ScopeQuery cannot query audit
    const qAudit = await reqJSON(core, 'POST', '/api/v1/query', {
      token: qryKey,
      body: { query: 'audit | limit 5' },
    });
    expect(qAudit.status).toBe(403);
  });

  it('supports demo workspace read-only mode, webhooks SSRF/masking, and Cloudflare/AWS discovery', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/zones')) {
        return new Response(
          JSON.stringify({ result: [{ id: 'z1', name: 'siembox.com', status: 'active' }] }),
          { status: 200 }
        );
      }
      if (url.includes('/r2/buckets')) {
        return new Response(
          JSON.stringify({ result: { buckets: [{ name: 'siembox-storage', location: 'wnam' }] } }),
          { status: 200 }
        );
      }
      const parsedUrl = new URL(url);
      if (parsedUrl.pathname.endsWith('/k2/streams')) {
        return new Response(JSON.stringify({ result: [{ id: 'k2-edge', name: 'k2-edge' }] }), {
          status: 200,
        });
      }
      if (parsedUrl.hostname === 'ecs.us-east-1.amazonaws.com') {
        const auth = new Headers(init?.headers).get('Authorization') ?? '';
        expect(auth.startsWith('AWS4-HMAC-SHA256 ')).toBe(true);
        return new Response(
          JSON.stringify({ clusterArns: ['arn:aws:ecs:us-east-1:123456789012:cluster/prod'] }),
          { status: 200 }
        );
      }
      if (parsedUrl.hostname === 'wafv2.us-east-1.amazonaws.com') {
        return new Response(JSON.stringify({ WebACLs: [] }), { status: 200 });
      }
      if (parsedUrl.hostname === 'hooks.slack.com') {
        return new Response('ok', { status: 200 });
      }
      return new Response('{}', { status: 200 });
    };

    const { core } = createTestWorkspace({
      env: { SIEMBOX_DEMO_MODE: 'true' },
      fetchImpl: mockFetch,
    });

    // Demo mode status & read-only enforcement
    const st = await reqJSON<{ demo_enabled: boolean; demo_api_key: string }>(
      core,
      'GET',
      '/api/v1/auth/status'
    );
    expect(st.data.demo_enabled).toBe(true);
    expect(st.data.demo_api_key.startsWith('sbx_dem_')).toBe(true);

    const demoWrite = await reqJSON(core, 'POST', '/api/v1/admin/keys', {
      token: st.data.demo_api_key,
      body: { name: 'nope', scope: 'ingest' },
    });
    expect(demoWrite.status).toBe(403);

    const demoMcp = await reqJSON(core, 'POST', '/mcp', {
      token: st.data.demo_api_key,
      body: { jsonrpc: '2.0', id: 1, method: 'ping' },
    });
    expect(demoMcp.status).toBe(403);

    // Owner tests webhooks + Cloudflare + AWS SigV4 discovery
    const owner = await loginAsOwner(core);
    const badWh = await reqJSON(core, 'POST', '/api/v1/admin/webhooks', {
      token: owner,
      body: { name: 'ssrf', url: 'http://127.0.0.1:9000/hook' },
    });
    expect(badWh.status).toBe(400);

    const wh = await reqJSON<{ webhook: { id: string; url: string } }>(
      core,
      'POST',
      '/api/v1/admin/webhooks',
      {
        token: owner,
        body: {
          name: 'slack-ops',
          provider: 'slack',
          url: 'https://hooks.slack.com/services/T000/B000/SECRETTOKEN123',
        },
      }
    );
    expect(wh.status).toBe(201);
    expect(wh.data.webhook.url).not.toContain('SECRETTOKEN123');

    const whTest = await reqJSON<{ ok: boolean; status_code: number }>(
      core,
      'POST',
      `/api/v1/admin/webhooks/${wh.data.webhook.id}/test`,
      { token: owner }
    );
    expect(whTest.status).toBe(200);
    expect(whTest.data.ok).toBe(true);

    // Cloudflare discovery + suggested_r2
    const cf = await reqJSON<{ integration: { id: string } }>(core, 'POST', '/api/v1/integrations', {
      token: owner,
      body: {
        provider: 'cloudflare',
        name: 'cf-prod',
        config: { account_id: 'acc123' },
        secrets: { api_token: 'cf-tok-123' },
      },
    });
    const cfDisc = await reqJSON<{
      discovery: { resources: unknown[]; suggested_r2?: { bucket?: string } };
    }>(core, 'POST', `/api/v1/integrations/${cf.data.integration.id}/discover`, { token: owner });
    expect(cfDisc.status).toBe(200);
    expect(cfDisc.data.discovery.resources).toHaveLength(3);
    expect(cfDisc.data.discovery.suggested_r2?.bucket).toBe('siembox-storage');

    // AWS SigV4 discovery
    const aws = await reqJSON<{ integration: { id: string } }>(core, 'POST', '/api/v1/integrations', {
      token: owner,
      body: {
        provider: 'aws',
        name: 'aws-prod',
        config: { region: 'us-east-1' },
        secrets: { access_key: 'AKIAEXAMPLE1234567890', secret_key: 'secret-key-example' },
      },
    });
    const awsDisc = await reqJSON<{ discovery: { resources: unknown[] } }>(
      core,
      'POST',
      `/api/v1/integrations/${aws.data.integration.id}/discover`,
      { token: owner }
    );
    expect(awsDisc.status).toBe(200);
    expect(awsDisc.data.discovery.resources).toHaveLength(1);
  });

  it('routes /healthz, /api/*, /mcp to DO and falls back non-API paths to ASSETS SPA', async () => {
    const { core } = createTestWorkspace();
    let assetFetchedPath = '';
    const env = {
      WORKSPACE: {
        getByName: () => ({
          fetch: (req: Request) => core.handleRequest(req),
        }),
      },
      ASSETS: {
        fetch: async (req: Request) => {
          assetFetchedPath = new URL(req.url).pathname;
          return new Response('<html><div id="root"></div></html>', {
            headers: { 'Content-Type': 'text/html' },
          });
        },
      },
    } as unknown as Env;

    const hz = await worker.fetch(new Request('https://app.siembox.com/healthz'), env);
    expect(hz.status).toBe(200);
    expect(((await hz.json()) as { status: string }).status).toBe('ok');

    const corsPre = await worker.fetch(
      new Request('https://app.siembox.com/api/v1/overview', {
        method: 'OPTIONS',
        headers: { Origin: 'https://app.siembox.com' },
      }),
      env
    );
    expect(corsPre.status).toBe(204);
    expect(corsPre.headers.get('Access-Control-Allow-Origin')).toBe('https://app.siembox.com');

    const spa = await worker.fetch(new Request('https://app.siembox.com/posture'), env);
    expect(spa.status).toBe(200);
    expect(assetFetchedPath).toBe('/posture');
    expect(await spa.text()).toContain('id="root"');
  });
});
