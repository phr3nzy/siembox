import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { App } from '../App';
import type { APIKeyRecord, Integration, UserRecord } from '../types';

interface MockCall {
  method: string;
  path: string;
  search: string;
  body?: unknown;
}

interface MockV2Config {
  mode:
    | 'demo'
    | 'owner'
    | 'admin'
    | 'operator'
    | 'analyst'
    | 'viewer'
    | 'unauthenticated_multitenant';
  singleOrg?: boolean;
  onboardingCompleted?: boolean;
  auditValid?: boolean;
}

function createV2Mock(cfg: MockV2Config) {
  const calls: MockCall[] = [];
  let webhooks = [
    {
      id: 'wh-1',
      tenant_id: 'acme',
      name: 'SOC Slack',
      provider: 'slack',
      url: 'https://hooks.slack.com/services/T0000/B0000/****',
      events: ['attack_story', 'signal'],
      min_severity: 'high',
      enabled: true,
      has_secret: true,
      created_at: 1764350000000000000,
    },
  ];
  let integrations: Integration[] = [
    {
      id: 'int-gh-1',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      provider: 'github',
      name: 'Acme GitHub Org',
      status: 'connected',
      config: { org: 'acme' },
      selected: [
        {
          id: 'repo-1',
          kind: 'repo',
          name: 'acme/checkout-api',
          target_asset_id: 'checkout-api',
        },
      ],
      discovered: [],
      has_secret: true,
      has_r2_keys: false,
      created_at: 1764350000000000000,
      updated_at: 1764350000000000000,
    },
    {
      id: 'int-cf-1',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      provider: 'cloudflare',
      name: 'Cloudflare Edge',
      status: 'connected',
      config: { account_id: 'cf-acc-001' },
      selected: [],
      discovered: [],
      has_secret: true,
      has_r2_keys: true,
      created_at: 1764350000000000000,
      updated_at: 1764350000000000000,
    },
  ];
  let users: UserRecord[] = [
    {
      id: 'usr-owner',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      email: 'owner@acme.dev',
      role: 'owner',
      created_at: 1764350000000000000,
      last_login_at: 1764350100000000000,
    },
    {
      id: 'usr-analyst',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      email: 'analyst@acme.dev',
      role: 'analyst',
      created_at: 1764350000000000000,
      last_login_at: 1764350100000000000,
      disabled_at: 0,
    },
  ];
  let keys: APIKeyRecord[] = [
    {
      id: 'key-ing-1',
      tenant_id: 'acme',
      name: 'prod-otel-collector',
      prefix: 'sbx_ing_a1b2',
      scope: 'ingest',
      created_at: 1764350000000000000,
    },
  ];
  let settingsState = {
    tenant_settings: {
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      workspace_name: cfg.mode === 'demo' ? 'Demo Workspace' : 'Acme Production',
      onboarding_completed: cfg.onboardingCompleted ?? true,
      retention_logs_days: 30,
      retention_spans_days: 30,
      retention_metrics_days: 90,
      quota_bytes: 10 * 1024 * 1024 * 1024,
      platform_quota_bytes: 50 * 1024 * 1024 * 1024,
      k2_consume_enabled: false,
      k2_stream_id: '',
      k2_start_at: 'latest',
      updated_at: 1764350000000000000,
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
      updated_at: 1764350000000000000,
    },
    can_manage_storage: cfg.mode === 'owner',
    active_backend: 'local',
  };
  const auditEntries = [
    {
      id: 'aud-2',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      seq: 2,
      timestamp: 1764350200000000000,
      actor_type: 'agent',
      actor_id: 'key-agt-1',
      actor_name: 'secops-triage-bot',
      action: 'mcp.tool.query_siql',
      resource_type: 'siql',
      resource_id: 'logs',
      status: 'ok',
      prev_hash: 'aaa111',
      entry_hash: 'bbb222ccc333ddd444',
    },
    {
      id: 'aud-1',
      tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
      seq: 1,
      timestamp: 1764350100000000000,
      actor_type: 'user',
      actor_id: 'usr-owner',
      actor_name: 'owner@acme.dev',
      action: 'settings.update',
      resource_type: 'settings',
      resource_id: 'retention',
      status: 'ok',
      prev_hash: '',
      entry_hash: 'aaa111222333444555',
    },
  ];

  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, 'http://localhost');
    const path = url.pathname;
    const method = (init?.method ?? 'GET').toUpperCase();
    let parsedBody: unknown = undefined;
    if (typeof init?.body === 'string' && init.body.length > 0) {
      try {
        parsedBody = JSON.parse(init.body);
      } catch {
        parsedBody = init.body;
      }
    }
    calls.push({ method, path, search: url.search, body: parsedBody });

    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (path === '/api/v1/auth/status') {
      if (cfg.mode === 'unauthenticated_multitenant') {
        return json({
          demo_enabled: false,
          single_org: cfg.singleOrg ?? false,
          principal: null,
        });
      }
      if (cfg.mode === 'demo') {
        return json({
          demo_enabled: true,
          demo_api_key: 'sbx_dem_key',
          single_org: cfg.singleOrg ?? true,
          principal: {
            tenant_id: 'demo',
            scope: 'readonly_demo',
            is_demo: true,
          },
        });
      }
      const roleScope =
        cfg.mode === 'owner' || cfg.mode === 'admin'
          ? 'admin'
          : cfg.mode === 'operator'
          ? 'write'
          : 'read';
      return json({
        demo_enabled: false,
        single_org: cfg.singleOrg ?? true,
        principal: {
          tenant_id: 'acme',
          scope: roleScope,
          user_id: `usr-${cfg.mode}`,
          email: `${cfg.mode}@acme.dev`,
          role: cfg.mode,
          is_demo: false,
          bootstrap_owner: cfg.mode === 'owner',
        },
      });
    }

    if (path === '/api/v1/auth/login' && method === 'POST') {
      const b = (parsedBody ?? {}) as { email?: string; tenant_slug?: string };
      return json({
        principal: {
          tenant_id: b.tenant_slug || 'acme',
          scope: 'admin',
          user_id: 'usr-owner',
          email: b.email || 'owner@acme.dev',
          role: 'owner',
          is_demo: false,
        },
      });
    }

    if (path === '/api/v1/command/sitrep') {
      return json({
        tenant_id: cfg.mode === 'demo' ? 'demo' : 'acme',
        window_seconds: 3600,
        generated_at: 1764350300000000000,
        risk_score: 42,
        risk_band: 'MEDIUM',
        active_stories: 0,
        toxic_combos: 0,
        drifting_images: 0,
        baseline_anomalies: 0,
        exposed_assets: 1,
        ci_gate_failures: 0,
        ingest_eps: 50,
        stories: [],
        nodes: [],
        edges: [],
      });
    }

    if (path === '/api/v1/settings') {
      if (method === 'GET') {
        return json(settingsState);
      }
      if (method === 'PATCH') {
        const b = (parsedBody ?? {}) as Record<string, unknown>;
        settingsState = {
          ...settingsState,
          tenant_settings: {
            ...settingsState.tenant_settings,
            ...(typeof b.workspace_name === 'string' ? { workspace_name: b.workspace_name } : {}),
            ...(typeof b.onboarding_completed === 'boolean'
              ? { onboarding_completed: b.onboarding_completed }
              : {}),
            ...(typeof b.retention_logs_days === 'number'
              ? { retention_logs_days: b.retention_logs_days }
              : {}),
            ...(typeof b.retention_spans_days === 'number'
              ? { retention_spans_days: b.retention_spans_days }
              : {}),
            ...(typeof b.retention_metrics_days === 'number'
              ? { retention_metrics_days: b.retention_metrics_days }
              : {}),
            ...(typeof b.k2_consume_enabled === 'boolean'
              ? { k2_consume_enabled: b.k2_consume_enabled }
              : {}),
            ...(typeof b.k2_stream_id === 'string' ? { k2_stream_id: b.k2_stream_id } : {}),
          },
          instance_settings: {
            ...settingsState.instance_settings,
            ...(typeof b.storage_backend === 'string'
              ? { storage_backend: b.storage_backend }
              : {}),
            ...(typeof b.s3_endpoint === 'string' ? { s3_endpoint: b.s3_endpoint } : {}),
            ...(typeof b.s3_bucket === 'string' ? { s3_bucket: b.s3_bucket } : {}),
          },
          active_backend:
            typeof b.storage_backend === 'string'
              ? b.storage_backend
              : settingsState.active_backend,
        };
        return json(settingsState);
      }
    }

    const canOperateRole = cfg.mode === 'owner' || cfg.mode === 'admin' || cfg.mode === 'operator';
    const canAdminRole = cfg.mode === 'owner' || cfg.mode === 'admin';
    const canAuditRole = cfg.mode === 'owner' || cfg.mode === 'admin' || cfg.mode === 'analyst';

    if (path === '/api/v1/settings/cleanup' && method === 'POST') {
      if (cfg.mode === 'demo' || !canOperateRole) {
        return json({ error: 'operator, admin, or owner role required' }, 403);
      }
      const b = (parsedBody ?? {}) as { dry_run?: boolean; confirm_token?: string };
      if (b.dry_run) {
        return json({
          dry_run: true,
          plan: {
            tenant_id: 'acme',
            expired_segments: 7,
            reclaimable_bytes: 52428800,
            l0_compactable_segments: 3,
            audit_logs_preserved: true,
            confirm_token: 'tok-cleanup-999',
            expires_at: 1764359900000000000,
          },
          deleted_segments: 0,
          compacted_segments: 0,
          freed_bytes: 0,
        });
      }
      return json({
        dry_run: false,
        plan: {
          tenant_id: 'acme',
          expired_segments: 7,
          reclaimable_bytes: 52428800,
          l0_compactable_segments: 3,
          audit_logs_preserved: true,
          confirm_token: b.confirm_token || '',
          expires_at: 1764359900000000000,
        },
        deleted_segments: 7,
        compacted_segments: 3,
        freed_bytes: 52428800,
      });
    }

    if (path === '/api/v1/integrations') {
      if (method === 'GET') {
        if (cfg.mode !== 'demo' && !canOperateRole) {
          return json({ error: 'operator, admin, or owner role required' }, 403);
        }
        return json({ integrations, count: integrations.length });
      }
      if (method === 'POST') {
        if (cfg.mode === 'demo' || !canAdminRole) {
          return json({ error: 'admin role required' }, 403);
        }
        const b = (parsedBody ?? {}) as {
          provider: Integration['provider'];
          name: string;
          config?: Record<string, unknown>;
          secrets?: Record<string, string>;
        };
        const secs = b.secrets ?? {};
        const created: Integration = {
          id: `int-new-${integrations.length + 1}`,
          tenant_id: 'acme',
          provider: b.provider,
          name: b.name,
          status: 'connected',
          config: b.config ?? {},
          selected: [],
          discovered: [],
          has_secret: Object.keys(secs).length > 0,
          has_r2_keys: Boolean(secs.r2_access_key && secs.r2_secret_key),
          created_at: 1764350400000000000,
          updated_at: 1764350400000000000,
        };
        integrations = [created, ...integrations];
        return json({ integration: created }, 201);
      }
    }

    const intDiscoverMatch = path.match(/^\/api\/v1\/integrations\/([^/]+)\/discover$/);
    if (intDiscoverMatch && method === 'POST') {
      const id = intDiscoverMatch[1];
      const found = integrations.find((i) => i.id === id);
      if (found?.provider === 'cloudflare') {
        const discovery = {
          provider: 'cloudflare',
          synthetic_preview: cfg.mode === 'demo',
          resources: [
            {
              id: 'r2-cold-logs',
              kind: 'cf_r2_bucket',
              name: 'siembox-cold-prod',
              endpoint: 'https://cf-acc-001.r2.cloudflarestorage.com',
            },
            {
              id: 'k2-edge-waf',
              kind: 'cf_k2_stream',
              name: 'edge-waf-stream',
            },
          ],
          suggested_r2: {
            endpoint: 'https://cf-acc-001.r2.cloudflarestorage.com',
            bucket: 'siembox-cold-prod',
            region: 'auto',
          },
        };
        return json({ integration: found, discovery });
      }
      const discovery = {
        provider: found?.provider ?? 'github',
        synthetic_preview: cfg.mode === 'demo',
        resources: [
          {
            id: 'repo-1',
            kind: 'repo',
            name: 'acme/checkout-api',
            language: 'Go',
            default_branch: 'main',
          },
          {
            id: 'repo-2',
            kind: 'repo',
            name: 'acme/payments-worker',
            language: 'TypeScript',
            default_branch: 'main',
          },
        ],
        ci_snippet: 'siembox scan upload --service checkout-api trivy.json',
      };
      return json({ integration: found, discovery });
    }

    const intIdMatch = path.match(/^\/api\/v1\/integrations\/([^/]+)$/);
    if (intIdMatch) {
      const id = intIdMatch[1];
      if (method === 'PATCH') {
        const b = (parsedBody ?? {}) as { selected?: Array<{ id: string; kind: string; name: string; target_asset_id?: string }> };
        integrations = integrations.map((it) =>
          it.id === id ? { ...it, selected: b.selected ?? it.selected } : it
        );
        const updated = integrations.find((i) => i.id === id);
        return json({ integration: updated });
      }
      if (method === 'DELETE') {
        integrations = integrations.filter((it) => it.id !== id);
        return json({ deleted: true });
      }
    }

    if (path === '/api/v1/admin/webhooks') {
      if (cfg.mode === 'demo' || !canAdminRole) return json({ error: 'forbidden' }, 403);
      if (method === 'GET') return json({ webhooks, count: webhooks.length });
      if (method === 'POST') {
        const b = (parsedBody ?? {}) as { name: string; provider: string; url: string; min_severity: string; events: string[] };
        const created = {
          id: `wh-${webhooks.length + 1}`,
          tenant_id: 'acme',
          name: b.name,
          provider: b.provider,
          url: b.url,
          events: b.events,
          min_severity: b.min_severity,
          enabled: true,
          has_secret: false,
          created_at: 1764350500000000000,
        };
        webhooks = [created, ...webhooks];
        return json({ webhook: created }, 201);
      }
    }

    const whTestMatch = path.match(/^\/api\/v1\/admin\/webhooks\/([^/]+)\/test$/);
    if (whTestMatch && method === 'POST') {
      return json({ ok: true, status_code: 200 });
    }

    const whIdMatch = path.match(/^\/api\/v1\/admin\/webhooks\/([^/]+)$/);
    if (whIdMatch && method === 'DELETE') {
      webhooks = webhooks.filter((w) => w.id !== whIdMatch[1]);
      return json({ ok: true });
    }

    if (path === '/api/v1/admin/users') {
      if (method === 'GET') {
        if (cfg.mode !== 'demo' && !canAdminRole) return json({ error: 'forbidden' }, 403);
        return json({ users, count: users.length });
      }
      if (method === 'POST') {
        if (cfg.mode === 'demo' || !canAdminRole) return json({ error: 'forbidden' }, 403);
        const b = (parsedBody ?? {}) as { email: string; role: UserRecord['role'] };
        const created: UserRecord = {
          id: `usr-${users.length + 1}`,
          tenant_id: 'acme',
          email: b.email,
          role: b.role,
          created_at: 1764350600000000000,
          disabled_at: 0,
        };
        users = [...users, created];
        return json({ user: created }, 201);
      }
    }

    const userIdMatch = path.match(/^\/api\/v1\/admin\/users\/([^/]+)$/);
    if (userIdMatch) {
      if (cfg.mode === 'demo' || !canAdminRole) return json({ error: 'forbidden' }, 403);
      const id = userIdMatch[1];
      if (method === 'PATCH') {
        const b = (parsedBody ?? {}) as { role?: UserRecord['role']; disabled?: boolean };
        users = users.map((u) =>
          u.id === id
            ? {
                ...u,
                ...(b.role ? { role: b.role } : {}),
                ...(b.disabled !== undefined
                  ? { disabled_at: b.disabled ? 1764350700000000000 : 0 }
                  : {}),
              }
            : u
        );
        return json({ user: users.find((u) => u.id === id) });
      }
      if (method === 'DELETE') {
        users = users.filter((u) => u.id !== id);
        return json({ ok: true });
      }
    }

    if (path === '/api/v1/admin/keys') {
      if (cfg.mode === 'demo' || !canAdminRole) return json({ error: 'forbidden' }, 403);
      if (method === 'GET') return json({ keys, count: keys.length });
      if (method === 'POST') {
        const b = (parsedBody ?? {}) as {
          name: string;
          scope: APIKeyRecord['scope'];
          agent_name?: string;
          agent_permissions?: APIKeyRecord['agent_permissions'];
          rate_limit_rpm?: number;
        };
        const isAgent = b.scope === 'agent';
        const plain = isAgent ? 'sbx_agt_live_secret_token_001' : 'sbx_ing_live_secret_token_002';
        const record: APIKeyRecord = {
          id: `key-new-${keys.length + 1}`,
          tenant_id: 'acme',
          name: b.name,
          prefix: plain.slice(0, 12),
          scope: b.scope,
          agent_name: b.agent_name,
          agent_permissions: b.agent_permissions,
          rate_limit_rpm: b.rate_limit_rpm,
          created_at: 1764350800000000000,
        };
        keys = [record, ...keys];
        return json({ plain_key: plain, record }, 201);
      }
    }

    const keyIdMatch = path.match(/^\/api\/v1\/admin\/keys\/([^/]+)$/);
    if (keyIdMatch && method === 'DELETE') {
      if (cfg.mode === 'demo' || !canAdminRole) return json({ error: 'forbidden' }, 403);
      // Match real Go ListAPIKeysForTenant behavior: revoked keys stay in DB with revoked_at > 0.
      keys = keys.map((k) =>
        k.id === keyIdMatch[1] ? { ...k, revoked_at: 1764350900000000000 } : k
      );
      return json({ ok: true });
    }

    if (path === '/api/v1/admin/audit') {
      if (cfg.mode !== 'demo' && !canAuditRole) return json({ error: 'forbidden' }, 403);
      const actor = url.searchParams.get('actor_type');
      const filtered = actor
        ? auditEntries.filter((e) => e.actor_type === actor)
        : auditEntries;
      return json({ entries: filtered, count: filtered.length });
    }

    if (path === '/api/v1/admin/audit/verify') {
      if (cfg.mode !== 'demo' && !canAuditRole) return json({ error: 'forbidden' }, 403);
      if (cfg.auditValid === false) {
        return json({ valid: false, checked_entries: 2, broken_at_seq: 2, reason: 'hash mismatch' });
      }
      return json({ valid: true, checked_entries: 2 });
    }

    return json({});
  });

  return { fetchImpl, calls };
}

describe('SettingsModal (Ctrl+,), SetupWizardModal, and Multi-Tenant AuthModal', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/posture');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('opens centered SettingsModal via Ctrl+, in demo mode across all 7 tabs with zero 403 calls, live Discover preview, and live Audit Chain Verify', async () => {
    const mock = createV2Mock({ mode: 'demo' });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Ctrl+, opens centered SettingsModal
    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    expect(dialog).toBeInTheDocument();

    // 1. Alerts tab shows Read-only demo notice without firing /api/v1/admin/webhooks
    expect(await within(dialog).findByTestId('settings-alerts-readonly')).toHaveTextContent(
      /Read-only demo/i
    );

    // 2. Connected Repos tab: seeded GitHub integration + zero-network Discover preview
    fireEvent.click(within(dialog).getByTestId('settings-tab-repos'));
    expect(await within(dialog).findByText('Acme GitHub Org')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /Discover/i }));
    expect(await within(dialog).findByText('acme/payments-worker')).toBeInTheDocument();
    expect(within(dialog).getByText('DEMO PREVIEW')).toBeInTheDocument();

    // 3. Cloud & Edge tab: seeded Cloudflare integration + Discover
    fireEvent.click(within(dialog).getByTestId('settings-tab-cloud'));
    expect(await within(dialog).findByText('Cloudflare Edge')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /Discover/i }));
    expect(await within(dialog).findByText('siembox-cold-prod')).toBeInTheDocument();

    // 4. Storage & Retention tab: backend badge + cost estimator + disabled cleanup
    fireEvent.click(within(dialog).getByTestId('settings-tab-storage'));
    expect(await within(dialog).findByText(/Monthly Object Storage Estimator/i)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Workspace Name')).toHaveValue('Demo Workspace');

    // 5. Users & Permissions tab: seeded 5-role RBAC users shown read-only
    fireEvent.click(within(dialog).getByTestId('settings-tab-users'));
    expect(await within(dialog).findByText('owner@acme.dev')).toBeInTheDocument();
    expect(within(dialog).getByText('analyst@acme.dev')).toBeInTheDocument();

    // 6. AI Agents & Audit Trail tab: seeded audit entries + live SHA-256 chain verify + MCP snippets
    fireEvent.click(within(dialog).getByTestId('settings-tab-agents'));
    expect(await within(dialog).findByText('secops-triage-bot')).toBeInTheDocument();
    expect(within(dialog).getByTestId('settings-agents-keys-readonly')).toHaveTextContent(
      /Read-only demo/i
    );
    fireEvent.click(within(dialog).getByRole('button', { name: /Verify Chain Integrity/i }));
    expect(await within(dialog).findByTestId('audit-verify-result')).toHaveTextContent(
      /SHA-256 hash chain verified · 2 entries intact/i
    );
    fireEvent.click(within(dialog).getByRole('tab', { name: /CLI Stdio/i }));
    const mcpPre = dialog.querySelector('pre.sbx-pre');
    expect(mcpPre?.textContent).toContain('"command": "siembox"');
    expect(mcpPre?.textContent).toContain('"mcp"');

    // 7. API Keys tab: read-only demo notice
    fireEvent.click(within(dialog).getByTestId('settings-tab-keys'));
    expect(await within(dialog).findByTestId('settings-keys-readonly')).toHaveTextContent(
      /Read-only demo/i
    );

    // Zero 403 admin-only endpoints fired in demo mode
    expect(mock.calls.some((c) => c.path === '/api/v1/admin/webhooks')).toBe(false);
    expect(mock.calls.some((c) => c.path === '/api/v1/admin/keys')).toBe(false);

    // Escape closes modal cleanly
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /Workspace Settings/i })).not.toBeInTheDocument();
    });
  });

  it('supports /settings/storage route alias and full owner CRUD across webhooks, repos, R2 pre-fill, cleanup confirmation, users, and agent keys', async () => {
    window.history.replaceState(null, '', '/settings/storage');
    const mock = createV2Mock({ mode: 'owner', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    expect(within(dialog).getByTestId('settings-pane-storage')).toBeInTheDocument();

    // Dry-Run -> Confirm Cleanup with confirm_token
    fireEvent.click(within(dialog).getByRole('button', { name: /Dry-Run Cleanup/i }));
    const preview = await within(dialog).findByTestId('cleanup-dryrun-preview');
    expect(preview).toHaveTextContent(/Expired segments: 7/i);
    expect(preview).toHaveTextContent(/Audit logs preserved: Yes/i);

    fireEvent.click(within(dialog).getByRole('button', { name: /Confirm Cleanup/i }));
    expect(await within(dialog).findByTestId('cleanup-executed-summary')).toHaveTextContent(
      /Deleted 7 segments/i
    );
    const confirmCall = mock.calls.find(
      (c) =>
        c.path === '/api/v1/settings/cleanup' &&
        (c.body as { dry_run?: boolean })?.dry_run === false
    );
    expect((confirmCall?.body as { confirm_token?: string })?.confirm_token).toBe('tok-cleanup-999');

    // Cloud & Edge: Discover Cloudflare -> Use for R2 pre-fills Storage tab
    fireEvent.click(within(dialog).getByTestId('settings-tab-cloud'));
    expect(await within(dialog).findByText('Cloudflare Edge')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /Discover/i }));
    const useR2Btn = await within(dialog).findByRole('button', { name: /Use for R2/i });
    fireEvent.click(useR2Btn);

    expect(await within(dialog).findByTestId('settings-pane-storage')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('S3 Bucket')).toHaveValue('siembox-cold-prod');
    expect(within(dialog).getByLabelText('S3 Endpoint')).toHaveValue(
      'https://cf-acc-001.r2.cloudflarestorage.com'
    );

    // Save Storage & Retention settings
    fireEvent.click(within(dialog).getByRole('button', { name: /Save Storage & Retention/i }));
    await waitFor(() => {
      const patch = mock.calls.find(
        (c) => c.method === 'PATCH' && c.path === '/api/v1/settings'
      );
      expect(patch).toBeTruthy();
      expect((patch?.body as { storage_backend?: string })?.storage_backend).toBe('r2');
    });

    // Alerts & Webhooks CRUD (test + create)
    fireEvent.click(within(dialog).getByTestId('settings-tab-alerts'));
    expect(await within(dialog).findByText('SOC Slack')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /^Test/i }));
    expect(await within(dialog).findByText(/HTTP 200/i)).toBeInTheDocument();

    fireEvent.change(within(dialog).getByLabelText('Settings Webhook Name'), {
      target: { value: 'Ops PagerDuty' },
    });
    fireEvent.change(within(dialog).getByLabelText('Settings Webhook URL'), {
      target: { value: 'https://events.pagerduty.com/v2/enqueue' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /Add Webhook/i }));
    expect(await within(dialog).findByText('Ops PagerDuty')).toBeInTheDocument();

    // Users & Permissions CRUD (create + disable + delete)
    fireEvent.click(within(dialog).getByTestId('settings-tab-users'));
    expect(await within(dialog).findByText('analyst@acme.dev')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText('New User Email'), {
      target: { value: 'sre@acme.dev' },
    });
    fireEvent.change(within(dialog).getByLabelText('New User Password'), {
      target: { value: 'S3curePass!23' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /Add User/i }));
    expect(await within(dialog).findByText('sre@acme.dev')).toBeInTheDocument();

    // AI Agents: mint sbx_agt_ key
    fireEvent.click(within(dialog).getByTestId('settings-tab-agents'));
    fireEvent.click(await within(dialog).findByRole('button', { name: /Mint AI Agent Key/i }));
    expect(await within(dialog).findByTestId('minted-agent-key-banner')).toHaveTextContent(
      'sbx_agt_live_secret_token_001'
    );

    // API Keys: mint ingest key
    fireEvent.click(within(dialog).getByTestId('settings-tab-keys'));
    fireEvent.click(await within(dialog).findByRole('button', { name: /Mint API Key/i }));
    expect(await within(dialog).findByText(/sbx_ing_live_secret_token_002/)).toBeInTheDocument();

    // Closing Settings opened from /settings/storage restores clean /posture URL
    fireEvent.click(within(dialog).getByRole('button', { name: /Close Settings/i }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/posture');
    });
  });

  it('enforces owner-guard in Users tab so non-owner admins cannot modify or delete owner accounts', async () => {
    const mock = createV2Mock({ mode: 'admin', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    await screen.findByText('admin@acme.dev');

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    fireEvent.click(within(dialog).getByTestId('settings-tab-users'));

    const ownerRow = await within(dialog).findByTestId('user-row-owner@acme.dev');
    expect(within(ownerRow).getByRole('button', { name: /Delete user owner@acme.dev/i })).toBeDisabled();

    const analystRow = within(dialog).getByTestId('user-row-analyst@acme.dev');
    expect(
      within(analystRow).getByRole('button', { name: /Delete user analyst@acme.dev/i })
    ).not.toBeDisabled();
  });

  it('auto-opens SetupWizardModal on first run when onboarding_completed === false and marks completion on Launch Posture', async () => {
    const mock = createV2Mock({ mode: 'owner', onboardingCompleted: false });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    const wizard = await screen.findByRole('dialog', { name: /Guided Setup Wizard/i });
    expect(within(wizard).getByText(/1\. Workspace & Storage/i)).toBeInTheDocument();

    // Step 1 -> Step 2 (saves workspace & retention)
    fireEvent.change(within(wizard).getByLabelText('Wizard Workspace Name'), {
      target: { value: 'Acme SecOps' },
    });
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));

    expect(
      await within(wizard).findByText(/2\. Connect GitHub, GitLab, AWS & Cloudflare/i)
    ).toBeInTheDocument();
    // Step 2 -> Step 3
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));
    expect(
      await within(wizard).findByText(/3\. Team RBAC & AI Agent MCP Key/i)
    ).toBeInTheDocument();

    // Mint agent key inside Step 3
    fireEvent.click(within(wizard).getByRole('button', { name: /Mint Key/i }));
    await waitFor(() => {
      expect(mock.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/admin/keys')).toBe(
        true
      );
    });

    // Step 3 -> Step 4
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));
    expect(await within(wizard).findByText(/4\. Verify & Launch/i)).toBeInTheDocument();
    expect(await within(wizard).findByText(/Valid \(2 entries\)/i)).toBeInTheDocument();

    // Finish marks onboarding_completed: true
    fireEvent.click(within(wizard).getByRole('button', { name: /Launch Posture/i }));
    await waitFor(() => {
      const completePatch = mock.calls.find(
        (c) =>
          c.method === 'PATCH' &&
          c.path === '/api/v1/settings' &&
          (c.body as { onboarding_completed?: boolean })?.onboarding_completed === true
      );
      expect(completePatch).toBeTruthy();
    });
  });

  it('shows conditional Workspace Slug input in AuthModal when single_org === false and submits tenant_slug', async () => {
    const mock = createV2Mock({
      mode: 'unauthenticated_multitenant',
      singleOrg: false,
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: /^Sign in$/i });

    const slugInput = within(dialog).getByLabelText('Workspace Slug');
    expect(slugInput).toBeInTheDocument();

    fireEvent.change(slugInput, { target: { value: 'acme-prod' } });
    fireEvent.change(within(dialog).getByLabelText('Email'), {
      target: { value: 'owner@acme.dev' },
    });
    fireEvent.change(within(dialog).getByLabelText('Password'), {
      target: { value: 'TopSecret123!' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /^Sign in$/i }));

    await waitFor(() => {
      const loginCall = mock.calls.find(
        (c) => c.method === 'POST' && c.path === '/api/v1/auth/login'
      );
      expect(loginCall).toBeTruthy();
      expect(loginCall?.body).toMatchObject({
        email: 'owner@acme.dev',
        tenant_slug: 'acme-prod',
      });
    });
  });

  it('hides Workspace Slug in single_org mode and allows launching Guided Setup on-demand in demo mode with zero write calls', async () => {
    const mock = createV2Mock({ mode: 'demo', singleOrg: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    // Open Sign in modal -> single_org=true hides Workspace Slug
    fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));
    const authDialog = await screen.findByRole('dialog', { name: /^Sign in$/i });
    expect(within(authDialog).queryByLabelText('Workspace Slug')).not.toBeInTheDocument();
    fireEvent.click(within(authDialog).getByRole('button', { name: /Continue in demo/i }));

    // Open Settings -> click Guided Setup -> step through 1 -> 2 -> 3 -> 4 -> Launch Posture
    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const settingsDialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    fireEvent.click(within(settingsDialog).getByRole('button', { name: /Guided Setup/i }));

    const wizard = await screen.findByRole('dialog', { name: /Guided Setup Wizard/i });
    expect(within(wizard).getByText(/1\. Workspace & Storage/i)).toBeInTheDocument();
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));
    expect(
      await within(wizard).findByText(/2\. Connect GitHub, GitLab, AWS & Cloudflare/i)
    ).toBeInTheDocument();
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));
    expect(
      await within(wizard).findByText(/3\. Team RBAC & AI Agent MCP Key/i)
    ).toBeInTheDocument();
    fireEvent.click(within(wizard).getByRole('button', { name: /^Next$/i }));
    expect(await within(wizard).findByText(/4\. Verify & Launch/i)).toBeInTheDocument();
    fireEvent.click(within(wizard).getByRole('button', { name: /Launch Posture/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /Guided Setup Wizard/i })).not.toBeInTheDocument();
    });
    expect(mock.calls.some((c) => c.method === 'PATCH' && c.path === '/api/v1/settings')).toBe(
      false
    );
  });

  it('sends r2_access_key and r2_secret_key for Cloudflare R2 and filters revoked keys across tab switches', async () => {
    window.history.replaceState(null, '', '/settings/cloud');
    const mock = createV2Mock({ mode: 'owner', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });

    // Switch Cloud provider select to Cloudflare and submit with R2 S3 keys
    const provSelect = within(dialog).getByRole('combobox', { name: /Cloud Integration Provider/i });
    fireEvent.click(provSelect);
    fireEvent.click(await screen.findByRole('option', { name: /Cloudflare/i }));

    fireEvent.change(within(dialog).getByLabelText('Cloud Integration Name'), {
      target: { value: 'CF Prod R2' },
    });
    fireEvent.change(within(dialog).getByLabelText(/Cloudflare Account ID/i), {
      target: { value: 'cf-acc-999' },
    });
    fireEvent.change(within(dialog).getByLabelText(/API Token/i), {
      target: { value: 'cf-tok-secret' },
    });
    fireEvent.change(within(dialog).getByLabelText(/R2 S3 Access Key ID/i), {
      target: { value: 'r2-ak-123' },
    });
    fireEvent.change(within(dialog).getByLabelText(/R2 S3 Secret Key/i), {
      target: { value: 'r2-sk-456' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /Connect Cloud Provider/i }));

    await waitFor(() => {
      const post = mock.calls.find(
        (c) => c.method === 'POST' && c.path === '/api/v1/integrations'
      );
      expect(post).toBeTruthy();
      expect((post?.body as { secrets?: Record<string, string> })?.secrets).toMatchObject({
        api_token: 'cf-tok-secret',
        r2_access_key: 'r2-ak-123',
        r2_secret_key: 'r2-sk-456',
      });
    });

    // Newly created CF card should display the R2 KEYS badge from backend has_r2_keys
    const createdCard = (await within(dialog).findByText('CF Prod R2')).closest(
      '[data-testid^="integration-card-"]'
    ) as HTMLElement;
    expect(within(createdCard).getByText('R2 KEYS')).toBeInTheDocument();

    // Switching tabs updates /settings/<section> URL when opened from /settings/*
    fireEvent.click(within(dialog).getByTestId('settings-tab-keys'));
    expect(window.location.pathname).toBe('/settings/keys');

    // Revoke existing API key -> switch away -> switch back -> revoked key must stay filtered out
    expect(await within(dialog).findByText('prod-otel-collector')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: /^Revoke/i }));
    await waitFor(() => {
      expect(within(dialog).queryByText('prod-otel-collector')).not.toBeInTheDocument();
    });

    fireEvent.click(within(dialog).getByTestId('settings-tab-storage'));
    expect(window.location.pathname).toBe('/settings/storage');
    fireEvent.click(within(dialog).getByTestId('settings-tab-keys'));
    await waitFor(() => {
      expect(
        mock.calls.filter((c) => c.method === 'GET' && c.path === '/api/v1/admin/keys').length
      ).toBeGreaterThanOrEqual(2);
    });
    expect(within(dialog).queryByText('prod-otel-collector')).not.toBeInTheDocument();
  });

  it('enforces 5-role RBAC across SettingsModal tabs with zero 403 requests for viewer, analyst, and operator', async () => {
    // 1. viewer: cannot fetch integrations, users, audit, webhooks, keys; cleanup disabled
    const viewerMock = createV2Mock({ mode: 'viewer', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(viewerMock.fetchImpl);
    const { unmount } = render(<App />);
    await screen.findByText('viewer@acme.dev');

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    expect(await within(dialog).findByTestId('settings-alerts-readonly')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByTestId('settings-tab-repos'));
    expect(await within(dialog).findByTestId('settings-repos-readonly')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByTestId('settings-tab-cloud'));
    expect(await within(dialog).findByTestId('settings-cloud-readonly')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByTestId('settings-tab-storage'));
    expect(
      await within(dialog).findByRole('button', { name: /Operator role required/i })
    ).toBeDisabled();

    fireEvent.click(within(dialog).getByTestId('settings-tab-users'));
    expect(await within(dialog).findByTestId('settings-users-readonly')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByTestId('settings-tab-agents'));
    expect(await within(dialog).findByTestId('settings-audit-readonly')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByTestId('settings-tab-keys'));
    expect(await within(dialog).findByTestId('settings-keys-readonly')).toBeInTheDocument();

    expect(viewerMock.calls.some((c) => c.path === '/api/v1/integrations')).toBe(false);
    expect(viewerMock.calls.some((c) => c.path === '/api/v1/admin/users')).toBe(false);
    expect(viewerMock.calls.some((c) => c.path === '/api/v1/admin/audit')).toBe(false);
    expect(viewerMock.calls.some((c) => c.path === '/api/v1/admin/webhooks')).toBe(false);
    expect(viewerMock.calls.some((c) => c.path === '/api/v1/admin/keys')).toBe(false);
    unmount();

    // 2. analyst: can view/verify audit trail, cannot fetch integrations/users, cleanup disabled
    const analystMock = createV2Mock({ mode: 'analyst', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(analystMock.fetchImpl);
    const { unmount: unmountAnalyst } = render(<App />);
    await screen.findByText('analyst@acme.dev');

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const aDialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    fireEvent.click(within(aDialog).getByTestId('settings-tab-agents'));
    expect(await within(aDialog).findByText('secops-triage-bot')).toBeInTheDocument();
    fireEvent.click(within(aDialog).getByRole('button', { name: /Verify Chain Integrity/i }));
    expect(await within(aDialog).findByTestId('audit-verify-result')).toHaveTextContent(
      /SHA-256 hash chain verified/i
    );
    fireEvent.click(within(aDialog).getByTestId('settings-tab-storage'));
    expect(
      await within(aDialog).findByRole('button', { name: /Operator role required/i })
    ).toBeDisabled();
    expect(analystMock.calls.some((c) => c.path === '/api/v1/integrations')).toBe(false);
    expect(analystMock.calls.some((c) => c.path === '/api/v1/admin/users')).toBe(false);
    unmountAnalyst();

    // 3. operator: can view/discover integrations and run cleanup dry-run, cannot view users/audit
    const opMock = createV2Mock({ mode: 'operator', onboardingCompleted: true });
    vi.spyOn(globalThis, 'fetch').mockImplementation(opMock.fetchImpl);
    render(<App />);
    await screen.findByText('operator@acme.dev');

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    const oDialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });
    fireEvent.click(within(oDialog).getByTestId('settings-tab-repos'));
    expect(await within(oDialog).findByText('Acme GitHub Org')).toBeInTheDocument();
    fireEvent.click(within(oDialog).getByTestId('settings-tab-storage'));
    expect(await within(oDialog).findByRole('button', { name: /Dry-Run Cleanup/i })).not.toBeDisabled();
    fireEvent.click(within(oDialog).getByTestId('settings-tab-agents'));
    expect(await within(oDialog).findByTestId('settings-audit-readonly')).toBeInTheDocument();
    expect(opMock.calls.some((c) => c.path === '/api/v1/admin/audit')).toBe(false);
    expect(opMock.calls.some((c) => c.path === '/api/v1/admin/users')).toBe(false);
  });

  it('blocks Ctrl+, and Ctrl+K and prevents unauthenticated background API fetches behind authRequiredGate', async () => {
    const mock = createV2Mock({
      mode: 'unauthenticated_multitenant',
      singleOrg: true,
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    expect(await screen.findByRole('dialog', { name: /^Sign in$/i })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: ',', ctrlKey: true });
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });

    expect(screen.queryByRole('dialog', { name: /Workspace Settings/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: /Command Palette/i })).not.toBeInTheDocument();
    expect(mock.calls.some((c) => c.path.startsWith('/api/v1/command/'))).toBe(false);
    expect(mock.calls.some((c) => c.path === '/api/v1/settings')).toBe(false);
  });

  it('supports AWS Secret Access Key, S3 Region, and Cloudflare K2 Attach in SetupWizardModal', async () => {
    const mock = createV2Mock({ mode: 'owner', onboardingCompleted: false });
    vi.spyOn(globalThis, 'fetch').mockImplementation(mock.fetchImpl);

    render(<App />);
    const wizard = await screen.findByRole('dialog', { name: /Guided Setup Wizard/i });

    // Step 1: Select AWS S3 -> verify Region field defaults to us-east-1 and can be edited
    const storageCombo = within(wizard).getByRole('combobox', { name: /Wizard Storage Engine/i });
    await waitFor(() => expect(storageCombo).not.toBeDisabled(), { timeout: 2500 });
    fireEvent.click(storageCombo);
    fireEvent.click(await screen.findByRole('option', { name: /AWS S3/i }, { timeout: 2500 }));
    const regionInput = within(wizard).getByLabelText('Wizard Storage Region');
    expect(regionInput).toHaveValue('us-east-1');
    fireEvent.change(regionInput, { target: { value: 'eu-west-1' } });
    fireEvent.change(within(wizard).getByLabelText('Wizard Storage Bucket'), {
      target: { value: 'acme-cold-bucket' },
    });

    // Step 2: Connect AWS with both Access Key ID and Secret Access Key
    fireEvent.click(within(wizard).getByTestId('wizard-step-tab-2'));
    fireEvent.click(within(wizard).getByRole('combobox', { name: /Wizard Integration Provider/i }));
    fireEvent.click(await screen.findByRole('option', { name: /^AWS$/i }));

    fireEvent.change(within(wizard).getByLabelText('Wizard Integration Name'), {
      target: { value: 'AWS Prod' },
    });
    fireEvent.change(within(wizard).getByLabelText('Wizard Integration Scope'), {
      target: { value: 'eu-west-1' },
    });
    fireEvent.change(within(wizard).getByLabelText('Wizard Integration Token'), {
      target: { value: 'AKIAEXAMPLE123' },
    });
    fireEvent.change(within(wizard).getByLabelText('Wizard AWS Secret Access Key'), {
      target: { value: 'aws-super-secret-xyz' },
    });
    fireEvent.click(within(wizard).getByRole('button', { name: /Add Connection/i }));

    await waitFor(() => {
      const post = mock.calls.find(
        (c) => c.method === 'POST' && c.path === '/api/v1/integrations'
      );
      expect(post).toBeTruthy();
      expect(post?.body).toMatchObject({
        provider: 'aws',
        name: 'AWS Prod',
        config: { region: 'eu-west-1' },
        secrets: {
          access_key_id: 'AKIAEXAMPLE123',
          secret_access_key: 'aws-super-secret-xyz',
        },
      });
    });

    // Discover Cloudflare card in Step 2 -> shows Attach K2 for cf_k2_stream instead of service link input
    const cfRow = (await within(wizard).findByText('Cloudflare Edge')).closest(
      '.sbx-settings-card'
    ) as HTMLElement;
    fireEvent.click(within(cfRow).getByRole('button', { name: /Discover/i }));
    expect(await within(cfRow).findByRole('button', { name: /Attach K2/i })).toBeInTheDocument();
  });

  it('qualifies repeated Revoke and Disable action buttons with unique accessible names across multiple keys and users', async () => {
    const baseMock = createV2Mock({ mode: 'owner', onboardingCompleted: true });
    const multiFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.pathname === '/api/v1/admin/keys' && method === 'GET') {
        return new Response(
          JSON.stringify({
            keys: [
              {
                id: 'key-1',
                tenant_id: 'acme',
                name: 'prod-otel-collector',
                prefix: 'sbx_ing_a1b2',
                scope: 'ingest',
                created_at: 1764350000000000000,
              },
              {
                id: 'key-2',
                tenant_id: 'acme',
                name: 'staging-ci-key',
                prefix: 'sbx_ing_c3d4',
                scope: 'query',
                created_at: 1764350000000000000,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.pathname === '/api/v1/admin/users' && method === 'GET') {
        return new Response(
          JSON.stringify({
            users: [
              {
                id: 'u-1',
                tenant_id: 'acme',
                email: 'owner@acme.dev',
                role: 'owner',
                created_at: 1764350000000000000,
              },
              {
                id: 'u-2',
                tenant_id: 'acme',
                email: 'admin@acme.dev',
                role: 'admin',
                created_at: 1764350000000000000,
              },
              {
                id: 'u-3',
                tenant_id: 'acme',
                email: 'analyst@acme.dev',
                role: 'analyst',
                created_at: 1764350000000000000,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return baseMock.fetchImpl(input, init);
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(multiFetch);

    window.history.replaceState(null, '', '/settings/keys');
    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: /Workspace Settings/i });

    await within(dialog).findByText('prod-otel-collector');
    const revokeBtns = within(dialog).getAllByRole('button', { name: /^Revoke/i });
    expect(revokeBtns).toHaveLength(2);
    const revokeNames = revokeBtns.map((b) => b.getAttribute('aria-label') || b.textContent?.trim());
    expect(new Set(revokeNames).size).toBe(2);
    expect(revokeNames).toEqual(
      expect.arrayContaining([
        'Revoke API key prod-otel-collector',
        'Revoke API key staging-ci-key',
      ]),
    );

    fireEvent.click(within(dialog).getByTestId('settings-tab-users'));
    await within(dialog).findByText('analyst@acme.dev');
    const disableBtns = within(dialog).getAllByRole('button', { name: /^Disable/i });
    expect(disableBtns.length).toBeGreaterThanOrEqual(2);
    const disableNames = disableBtns.map((b) => b.getAttribute('aria-label') || b.textContent?.trim());
    expect(new Set(disableNames).size).toBe(disableNames.length);
    expect(disableNames).toEqual(
      expect.arrayContaining(['Disable user admin@acme.dev', 'Disable user analyst@acme.dev']),
    );
  });
});
