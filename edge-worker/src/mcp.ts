import { randomHex, type SecretVault } from './crypto';
import {
  applyIntegrationSelections,
  listIntegrations,
  sanitizeIntegrationForAPI,
  saveIntegration,
} from './integrations';
import {
  getCommandAssetDossier,
  getCommandSitrep,
  getCommandStory,
  invalidateFleetCache,
  promoteCommandStory,
  trustCommandBaseline,
  updateCommandStoryStatus,
  upsertCommandMapping,
} from './posture';
import { updateScanFindingStatus } from './scans';
import { executeSiQL, parseSiQL } from './siql';
import { readRequestBodyBytes, type BlobStorage } from './storage';
import {
  getOverview,
  getTraceWaterfall,
  listAuditLogs,
  loadTenantSettings,
  patchSettings,
  recordPrincipalAudit,
  runTenantCleanup,
} from './telemetry';
import {
  asNum,
  canAdmin,
  canOperate,
  canUseMCP,
  firstNonEmpty,
  jsonError,
  normalizeAgentPermissions,
  nowNs,
  validIntegrationProvider,
  type Principal,
  type SelectedResource,
  type SqlAdapter,
} from './types';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
const MAX_MCP_BATCH_SIZE = 32;
const MAX_MCP_BODY_BYTES = 4 * 1024 * 1024;
const RATE_AUDIT_DEBOUNCE_MS = 10_000;
const MAX_MCP_RATE_BUCKETS = 4096;

interface JSONRPCRequest {
  jsonrpc?: string;
  id?: unknown;
  method: string;
  params?: unknown;
}

interface JSONRPCResponse {
  jsonrpc: '2.0';
  id?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface ToolDefinition {
  name: string;
  description: string;
  x_required_permission: 'read' | 'triage' | 'ops_admin';
  inputSchema: Record<string, unknown>;
}

const TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: 'siembox_query_siql',
    description:
      'Execute a SiQL query across logs, spans, traces, metrics, signals, scans, findings, stories, or audit.',
    x_required_permission: 'read',
    inputSchema: {
      type: 'object',
      required: ['query'],
      properties: {
        query: { type: 'string', description: 'SiQL query string' },
        range: { type: 'string', description: 'Optional lookback window (15m, 1h, 24h, 7d)' },
      },
    },
  },
  {
    name: 'siembox_get_posture_sitrep',
    description:
      'Retrieve live Attack Stories, Toxic Combinations, 7-pillar security posture, and container drift counts.',
    x_required_permission: 'read',
    inputSchema: {
      type: 'object',
      properties: { range: { type: 'string', description: 'Window: 1h, 24h, or 7d' } },
    },
  },
  {
    name: 'siembox_inspect_asset',
    description:
      'Inspect full Code-to-Runtime Asset Inspector dossier (containers, drift, LoC findings, egress/TLS, traces, stories).',
    x_required_permission: 'read',
    inputSchema: {
      type: 'object',
      required: ['asset_type', 'asset_id'],
      properties: {
        asset_type: { type: 'string' },
        asset_id: { type: 'string' },
        range: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_get_trace',
    description: 'Retrieve a distributed trace waterfall with spans and correlated logs.',
    x_required_permission: 'read',
    inputSchema: {
      type: 'object',
      required: ['trace_id'],
      properties: { trace_id: { type: 'string' } },
    },
  },
  {
    name: 'siembox_query_audit_log',
    description:
      'Query the immutable SHA-256 hash-chained audit trail (own actions for read keys, full tenant for triage/ops_admin).',
    x_required_permission: 'read',
    inputSchema: {
      type: 'object',
      properties: {
        actor_type: { type: 'string' },
        action: { type: 'string' },
        limit: { type: 'integer' },
      },
    },
  },
  {
    name: 'siembox_triage_story',
    description: 'Update an Attack Story status (investigating, contained, or false_positive).',
    x_required_permission: 'triage',
    inputSchema: {
      type: 'object',
      required: ['story_id', 'status'],
      properties: {
        story_id: { type: 'string' },
        status: { type: 'string', enum: ['investigating', 'contained', 'false_positive'] },
        note: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_promote_story_to_case',
    description: 'Promote an Attack Story into a tracked incident Case.',
    x_required_permission: 'triage',
    inputSchema: {
      type: 'object',
      required: ['story_id'],
      properties: {
        story_id: { type: 'string' },
        assignee: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_triage_finding',
    description:
      'Update a CI/CD security finding status (triaging, accepted_risk, false_positive, resolved).',
    x_required_permission: 'triage',
    inputSchema: {
      type: 'object',
      required: ['finding_id', 'status'],
      properties: {
        finding_id: { type: 'string' },
        status: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_trust_baseline',
    description: 'Approve a legitimate outbound egress destination or TLS CA issuer baseline.',
    x_required_permission: 'triage',
    inputSchema: {
      type: 'object',
      required: ['scope_key', 'kind', 'value'],
      properties: {
        scope_key: { type: 'string' },
        kind: { type: 'string' },
        value: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_link_repo_to_service',
    description: 'Bind a repository, WAF WebACL, host, or cloud ARN to a running service or datastore.',
    x_required_permission: 'ops_admin',
    inputSchema: {
      type: 'object',
      required: ['pattern', 'target_asset_id'],
      properties: {
        match_kind: { type: 'string' },
        pattern: { type: 'string' },
        target_asset_type: { type: 'string' },
        target_asset_id: { type: 'string' },
      },
    },
  },
  {
    name: 'siembox_configure_integration',
    description:
      'Configure monitored GitHub/GitLab/AWS/Cloudflare resources (metadata and selections only; never handles secret tokens).',
    x_required_permission: 'ops_admin',
    inputSchema: {
      type: 'object',
      required: ['provider', 'name', 'selected_resources'],
      properties: {
        provider: { type: 'string' },
        name: { type: 'string' },
        selected_resources: { type: 'array' },
      },
    },
  },
  {
    name: 'siembox_update_retention',
    description:
      'Tune per-signal retention days and storage quota guardrail (strictly clamped <= platform ceiling).',
    x_required_permission: 'ops_admin',
    inputSchema: {
      type: 'object',
      properties: {
        logs_days: { type: 'integer' },
        spans_days: { type: 'integer' },
        metrics_days: { type: 'integer' },
        quota_bytes: { type: 'integer' },
      },
    },
  },
  {
    name: 'siembox_run_cleanup',
    description:
      'Safety-gated storage compaction and retention pruning. Run with dry_run=true to obtain a 5m single-use confirm_token before dry_run=false. Never prunes audit_logs.',
    x_required_permission: 'ops_admin',
    inputSchema: {
      type: 'object',
      properties: {
        dry_run: { type: 'boolean' },
        confirm_token: { type: 'string' },
      },
    },
  },
];

const TOOL_PERM_MAP = new Map<string, 'read' | 'triage' | 'ops_admin'>(
  TOOL_DEFINITIONS.map((t) => [t.name, t.x_required_permission])
);

function permRank(perm?: string): number {
  const n = normalizeAgentPermissions(perm);
  if (n === 'ops_admin') return 3;
  if (n === 'triage') return 2;
  return 1;
}

function principalHasToolPermission(p: Principal, required: 'read' | 'triage' | 'ops_admin'): boolean {
  if (p.is_demo) return false;
  if (p.scope !== 'agent') return canAdmin(p);
  return permRank(p.agent_permissions) >= permRank(required);
}

function isReadOnlyAgent(p: Principal): boolean {
  return p.scope === 'agent' && permRank(p.agent_permissions) < 2;
}

function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '::1';
}

function isAllowedMCPOrigin(origin: string, reqHostname: string, allowedOrigins: string[]): boolean {
  try {
    const u = new URL(origin);
    if (isLoopbackHost(u.hostname)) {
      return isLoopbackHost(reqHostname);
    }
    const norm = origin.replace(/\/+$/, '').toLowerCase();
    return allowedOrigins.some((a) => a.trim().replace(/\/+$/, '').toLowerCase() === norm);
  } catch {
    return false;
  }
}

function parseOptionalRangeNs(raw?: string): number {
  const s = (raw ?? '').trim().toLowerCase();
  if (s === '15m') return 15 * 60 * 1e9;
  if (s === '1h') return 3600 * 1e9;
  if (s === '6h') return 6 * 3600 * 1e9;
  if (s === '24h') return 24 * 3600 * 1e9;
  if (s === '7d') return 7 * 24 * 3600 * 1e9;
  if (s === '30d') return 30 * 24 * 3600 * 1e9;
  return 0;
}

// Per-key token bucket rate limiter (stateful per DO isolate)
interface RateBucket {
  tokens: number;
  lastRefillMs: number;
  rpm: number;
}

export class MCPHandler {
  private readonly sql: SqlAdapter;
  private readonly blobs: BlobStorage;
  private readonly vault: SecretVault;
  private readonly allowedOrigins: string[];
  private readonly allowPrivateUrls: boolean;
  private readonly buckets = new Map<string, RateBucket>();
  private readonly lastRateAuditMs = new Map<string, number>();

  constructor(opts: {
    sql: SqlAdapter;
    blobs: BlobStorage;
    vault: SecretVault;
    allowedOrigins: string[];
    allowPrivateUrls?: boolean;
  }) {
    this.sql = opts.sql;
    this.blobs = opts.blobs;
    this.vault = opts.vault;
    this.allowedOrigins = opts.allowedOrigins;
    this.allowPrivateUrls = opts.allowPrivateUrls ?? false;
  }

  private allowKeyRequest(keyId: string, rpm: number): boolean {
    const effectiveRpm = Math.max(1, rpm || 120);
    const now = Date.now();
    let b = this.buckets.get(keyId);
    if (!b || b.rpm !== effectiveRpm) {
      if (!b && this.buckets.size >= MAX_MCP_RATE_BUCKETS) {
        for (const [k, v] of this.buckets) {
          if (now - v.lastRefillMs > 10 * 60_000) this.buckets.delete(k);
        }
        if (this.buckets.size >= MAX_MCP_RATE_BUCKETS) {
          const oldest = this.buckets.keys().next().value;
          if (oldest !== undefined) this.buckets.delete(oldest);
        }
      }
      b = { tokens: effectiveRpm, lastRefillMs: now, rpm: effectiveRpm };
      this.buckets.set(keyId, b);
    }
    const elapsedMin = Math.max(0, (now - b.lastRefillMs) / 60_000);
    b.tokens = Math.min(effectiveRpm, b.tokens + elapsedMin * effectiveRpm);
    b.lastRefillMs = now;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  private async maybeAuditRateLimit(request: Request, p: Principal): Promise<void> {
    if (!p.key_id) return;
    const now = Date.now();
    const prev = this.lastRateAuditMs.get(p.key_id) ?? 0;
    if (now - prev < RATE_AUDIT_DEBOUNCE_MS) return;
    if (!this.lastRateAuditMs.has(p.key_id) && this.lastRateAuditMs.size >= MAX_MCP_RATE_BUCKETS) {
      for (const [k, ts] of this.lastRateAuditMs) {
        if (now - ts >= RATE_AUDIT_DEBOUNCE_MS) this.lastRateAuditMs.delete(k);
      }
      if (this.lastRateAuditMs.size >= MAX_MCP_RATE_BUCKETS) {
        const oldest = this.lastRateAuditMs.keys().next().value;
        if (oldest !== undefined) this.lastRateAuditMs.delete(oldest);
      }
    }
    this.lastRateAuditMs.set(p.key_id, now);
    await recordPrincipalAudit(
      this.sql,
      p,
      request,
      'mcp.rate_limited',
      'mcp',
      p.key_id,
      'denied',
      null,
      { rate_limit_rpm: p.rate_limit_rpm ?? 120 }
    );
  }

  async handle(
    request: Request,
    authenticateBearer: (token: string) => Promise<Principal | null>
  ): Promise<Response> {
    const baseHeaders: Record<string, string> = {
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers':
        'Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version',
      'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version',
      'MCP-Protocol-Version': MCP_PROTOCOL_VERSION,
    };

    const origin = (request.headers.get('Origin') ?? '').trim();
    if (origin) {
      const hostname = new URL(request.url).hostname;
      if (!isAllowedMCPOrigin(origin, hostname, this.allowedOrigins)) {
        return jsonError(403, 'origin not allowed for /mcp', baseHeaders);
      }
      baseHeaders['Access-Control-Allow-Origin'] = origin;
      baseHeaders['Vary'] = 'Origin';
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: baseHeaders });
    }
    if (request.method !== 'POST') {
      return jsonError(405, 'POST required for /mcp', baseHeaders);
    }

    const authHdr = (request.headers.get('Authorization') ?? '').trim();
    const token = authHdr.toLowerCase().startsWith('bearer ')
      ? authHdr.slice(7).trim()
      : authHdr;
    if (!token) {
      return jsonError(401, 'missing Authorization Bearer token', baseHeaders);
    }

    const principal = await authenticateBearer(token);
    if (!principal) {
      return jsonError(401, 'unauthorized', baseHeaders);
    }
    if (!canUseMCP(principal)) {
      return jsonError(403, 'token scope cannot access /mcp', baseHeaders);
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = await readRequestBodyBytes(request, MAX_MCP_BODY_BYTES);
    } catch (e) {
      const msg = (e as Error).message;
      const status = msg.includes('exceeds') ? 413 : 400;
      return jsonError(status, msg, baseHeaders);
    }
    const rawText = new TextDecoder().decode(rawBytes).trim();
    if (!rawText) {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32700, message: 'parse error: empty request body' },
        }),
        { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (e) {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32700, message: `parse error: ${(e as Error).message}` },
        }),
        { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
      );
    }

    if (parsed === null || typeof parsed !== 'object') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32600, message: 'invalid request: expected JSON-RPC object or array' },
        }),
        { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
      );
    }

    let sessionId = (request.headers.get('Mcp-Session-Id') ?? '').trim();

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32600, message: 'invalid request: empty batch' },
          }),
          { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
        );
      }
      if (parsed.length > MAX_MCP_BATCH_SIZE) {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            error: {
              code: -32600,
              message: `invalid request: batch exceeds max size ${MAX_MCP_BATCH_SIZE}`,
            },
          }),
          { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
        );
      }
      if (principal.scope === 'agent' && principal.key_id) {
        for (let i = 0; i < parsed.length; i++) {
          if (!this.allowKeyRequest(principal.key_id, principal.rate_limit_rpm ?? 120)) {
            await this.maybeAuditRateLimit(request, principal);
            return jsonError(429, 'agent key rate limit exceeded', {
              ...baseHeaders,
              'Retry-After': '1',
            });
          }
        }
      }
      if (
        !sessionId &&
        parsed.some(
          (b) => b && typeof b === 'object' && !Array.isArray(b) && (b as JSONRPCRequest).method === 'initialize'
        )
      ) {
        sessionId = `mcp_${randomHex(16)}`;
      }
      if (sessionId) baseHeaders['Mcp-Session-Id'] = sessionId;

      const responses: JSONRPCResponse[] = [];
      for (const rawItem of parsed) {
        if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
          responses.push({
            jsonrpc: '2.0',
            error: { code: -32600, message: 'invalid request object in batch' },
          });
          continue;
        }
        const item = rawItem as JSONRPCRequest;
        if (typeof item.method !== 'string' || !item.method) {
          responses.push({
            jsonrpc: '2.0',
            id: item.id,
            error: { code: -32600, message: 'invalid request: missing method' },
          });
          continue;
        }
        if (item.id === undefined) continue;
        responses.push(await this.dispatchRPC(request, principal, item));
      }
      if (responses.length === 0) {
        return new Response(null, { status: 202, headers: baseHeaders });
      }
      return new Response(JSON.stringify(responses), {
        status: 200,
        headers: { ...baseHeaders, 'Content-Type': 'application/json' },
      });
    }

    if (principal.scope === 'agent' && principal.key_id) {
      if (!this.allowKeyRequest(principal.key_id, principal.rate_limit_rpm ?? 120)) {
        await this.maybeAuditRateLimit(request, principal);
        return jsonError(429, 'agent key rate limit exceeded', {
          ...baseHeaders,
          'Retry-After': '1',
        });
      }
    }

    const req = parsed as JSONRPCRequest;
    if (typeof req.method !== 'string' || !req.method) {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32600, message: 'invalid request: missing method' },
        }),
        { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json' } }
      );
    }
    if (!sessionId && req.method === 'initialize') {
      sessionId = `mcp_${randomHex(16)}`;
    }
    if (sessionId) baseHeaders['Mcp-Session-Id'] = sessionId;

    if (req.id === undefined) {
      return new Response(null, { status: 202, headers: baseHeaders });
    }

    const resp = await this.dispatchRPC(request, principal, req);
    return new Response(JSON.stringify(resp), {
      status: 200,
      headers: { ...baseHeaders, 'Content-Type': 'application/json' },
    });
  }

  private async dispatchRPC(
    request: Request,
    p: Principal,
    req: JSONRPCRequest
  ): Promise<JSONRPCResponse> {
    switch (req.method) {
      case 'initialize':
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: { name: 'siembox-mcp', version: '3.2.1' },
          },
        };

      case 'ping':
        return { jsonrpc: '2.0', id: req.id, result: {} };

      case 'tools/list':
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: { tools: TOOL_DEFINITIONS },
        };

      case 'tools/call': {
        const params = (req.params as Record<string, unknown> | undefined) ?? {};
        const name = typeof params.name === 'string' ? params.name.trim() : '';
        if (!name) {
          return {
            jsonrpc: '2.0',
            id: req.id,
            error: { code: -32602, message: 'invalid tools/call params' },
          };
        }
        const args =
          params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {};
        return this.handleToolCall(request, p, req.id, name, args);
      }

      case 'resources/list':
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            resources: [
              {
                uri: 'siembox://posture/sitrep',
                name: 'Live Posture Sitrep',
                description:
                  'Active attack stories, toxic combinations, and 7-pillar security posture',
                mimeType: 'application/json',
              },
              {
                uri: 'siembox://overview',
                name: 'Tenant Storage & Signal Overview',
                description: 'Storage bytes, quota utilization, and ingestion rates',
                mimeType: 'application/json',
              },
              {
                uri: 'siembox://integrations',
                name: 'Connected Integrations',
                description:
                  'Configured GitHub, GitLab, AWS, and Cloudflare integrations (secrets excluded)',
                mimeType: 'application/json',
              },
              {
                uri: 'siembox://audit/recent',
                name: 'Recent Audit Trail',
                description: 'Hash-chained governance & AI-agent audit log entries',
                mimeType: 'application/json',
              },
            ],
          },
        };

      case 'resources/read': {
        const params = (req.params as Record<string, unknown> | undefined) ?? {};
        const uri = typeof params.uri === 'string' ? params.uri.trim() : '';
        if (!uri) {
          return {
            jsonrpc: '2.0',
            id: req.id,
            error: { code: -32602, message: 'uri is required' },
          };
        }
        return this.handleResourceRead(request, p, req.id, uri);
      }

      default:
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32601, message: `method not found: ${req.method}` },
        };
    }
  }

  private async handleResourceRead(
    request: Request,
    p: Principal,
    id: unknown,
    uri: string
  ): Promise<JSONRPCResponse> {
    let data: unknown;
    switch (uri) {
      case 'siembox://posture/sitrep':
        data = getCommandSitrep(this.sql, p.tenant_id, '24h');
        break;
      case 'siembox://overview':
        data = getOverview(this.sql, this.blobs, p.tenant_id);
        break;
      case 'siembox://integrations': {
        const allowed =
          principalHasToolPermission(p, 'ops_admin') || (p.scope !== 'agent' && canOperate(p));
        if (!allowed) {
          await recordPrincipalAudit(
            this.sql,
            p,
            request,
            'mcp.resources.read',
            'mcp_resource',
            uri,
            'denied',
            null,
            { required_permission: 'ops_admin', caller_permission: p.agent_permissions ?? p.role ?? p.scope }
          );
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32003,
              message: 'permission denied: siembox://integrations requires operator+ or ops_admin permission',
            },
          };
        }
        const list = await listIntegrations(this.sql, this.vault, p.tenant_id, false);
        data = { integrations: list.map(sanitizeIntegrationForAPI) };
        break;
      }
      case 'siembox://audit/recent': {
        const entries = listAuditLogs(this.sql, p.tenant_id, {
          actor_id: isReadOnlyAgent(p) ? p.key_id : undefined,
          limit: 50,
        });
        data = { entries };
        break;
      }
      default:
        await recordPrincipalAudit(
          this.sql,
          p,
          request,
          'mcp.resources.read',
          'mcp_resource',
          uri,
          'error',
          null,
          { reason: 'unknown_resource' }
        );
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32002, message: `unknown resource uri: ${uri}` },
        };
    }
    await recordPrincipalAudit(
      this.sql,
      p,
      request,
      'mcp.resources.read',
      'mcp_resource',
      uri,
      'ok'
    );
    return {
      jsonrpc: '2.0',
      id,
      result: {
        contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(data) }],
      },
    };
  }

  private async handleToolCall(
    request: Request,
    p: Principal,
    id: unknown,
    toolName: string,
    args: Record<string, unknown>
  ): Promise<JSONRPCResponse> {
    const reqPerm = TOOL_PERM_MAP.get(toolName);
    if (!reqPerm) {
      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        `mcp.${toolName}`,
        'mcp_tool',
        toolName,
        'denied',
        null,
        { reason: 'unknown_tool' }
      );
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `unknown tool: ${toolName}` },
      };
    }

    if (!principalHasToolPermission(p, reqPerm)) {
      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        `mcp.${toolName}`,
        'mcp_tool',
        toolName,
        'denied',
        null,
        {
          required_permission: reqPerm,
          caller_permission: p.agent_permissions ?? p.role ?? p.scope,
          arguments: args,
        }
      );
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32003,
          message: `permission denied: tool ${toolName} requires ${reqPerm} permission`,
        },
      };
    }

    let resType = 'mcp_tool';
    let resId = toolName;
    let before: unknown = null;

    try {
      let out: unknown;
      switch (toolName) {
        case 'siembox_query_siql': {
          const query = typeof args.query === 'string' ? args.query.trim() : '';
          if (!query) throw new Error('query is required');
          const ast = parseSiQL(query);
          const durNs = parseOptionalRangeNs(
            typeof args.range === 'string' ? args.range : undefined
          );
          const endNs = durNs > 0 ? nowNs() : 0;
          const startNs = durNs > 0 ? endNs - durNs : 0;
          const res = executeSiQL(
            this.sql,
            p.tenant_id,
            { query, start_ns: startNs, end_ns: endNs },
            {
              auditActorId:
                ast.source === 'audit' && isReadOnlyAgent(p) ? p.key_id : undefined,
            }
          );
          resType = 'siql';
          resId = res.signal;
          out = res;
          break;
        }

        case 'siembox_get_posture_sitrep': {
          const rng = typeof args.range === 'string' && args.range.trim() ? args.range : '24h';
          resType = 'posture';
          resId = `range:${rng}`;
          out = getCommandSitrep(this.sql, p.tenant_id, rng);
          break;
        }

        case 'siembox_inspect_asset': {
          const assetType = typeof args.asset_type === 'string' ? args.asset_type.trim() : '';
          const assetId = typeof args.asset_id === 'string' ? args.asset_id.trim() : '';
          if (!assetType || !assetId) throw new Error('asset_type and asset_id are required');
          const rng = typeof args.range === 'string' && args.range.trim() ? args.range : '24h';
          resType = assetType;
          resId = assetId;
          out = getCommandAssetDossier(this.sql, p.tenant_id, assetType, assetId, rng);
          break;
        }

        case 'siembox_get_trace': {
          const traceId = typeof args.trace_id === 'string' ? args.trace_id.trim() : '';
          if (!traceId) throw new Error('trace_id is required');
          resType = 'trace';
          resId = traceId;
          const wf = getTraceWaterfall(this.sql, p.tenant_id, traceId);
          if (!wf) throw new Error('trace not found');
          out = wf;
          break;
        }

        case 'siembox_query_audit_log': {
          resType = 'audit_log';
          resId = p.tenant_id;
          const entries = listAuditLogs(this.sql, p.tenant_id, {
            actor_type: typeof args.actor_type === 'string' ? args.actor_type : undefined,
            actor_id: isReadOnlyAgent(p) ? p.key_id : undefined,
            action: typeof args.action === 'string' ? args.action : undefined,
            limit: asNum(args.limit, 100),
          });
          out = { entries };
          break;
        }

        case 'siembox_triage_story': {
          const storyId = typeof args.story_id === 'string' ? args.story_id.trim() : '';
          const status = typeof args.status === 'string' ? args.status.trim() : '';
          if (!storyId || !status) throw new Error('story_id and status are required');
          resType = 'attack_story';
          resId = storyId;
          const prev = getCommandStory(this.sql, p.tenant_id, storyId);
          if (prev) before = { status: prev.status };
          const updated = updateCommandStoryStatus(this.sql, p.tenant_id, storyId, status);
          if (!updated) throw new Error('attack story not found');
          out = { story: updated, note: typeof args.note === 'string' ? args.note.trim() : '' };
          break;
        }

        case 'siembox_promote_story_to_case': {
          const storyId = typeof args.story_id === 'string' ? args.story_id.trim() : '';
          if (!storyId) throw new Error('story_id is required');
          resType = 'attack_story';
          resId = storyId;
          const prev = getCommandStory(this.sql, p.tenant_id, storyId);
          if (prev) before = { status: prev.status, case_id: prev.case_id };
          const assignee = firstNonEmpty(
            typeof args.assignee === 'string' ? args.assignee : '',
            p.agent_name,
            p.email,
            p.key_id
          );
          const promoted = promoteCommandStory(this.sql, p.tenant_id, storyId, assignee);
          if (!promoted) throw new Error('attack story not found');
          out = { case: promoted.caseRecord, story: promoted.story };
          break;
        }

        case 'siembox_triage_finding': {
          const findingId = typeof args.finding_id === 'string' ? args.finding_id.trim() : '';
          const status = typeof args.status === 'string' ? args.status.trim() : '';
          if (!findingId || !status) throw new Error('finding_id and status are required');
          resType = 'scan_finding';
          resId = findingId;
          const prevRow = this.sql.exec<{ status: string }>(
            `SELECT status FROM scan_findings WHERE tenant_id = ? AND id = ?`,
            p.tenant_id,
            findingId
          )[0];
          if (prevRow) before = { status: prevRow.status };
          const ok = updateScanFindingStatus(this.sql, p.tenant_id, findingId, status);
          if (!ok) throw new Error('finding not found');
          invalidateFleetCache(this.sql, p.tenant_id);
          out = { finding_id: findingId, status, ok: true };
          break;
        }

        case 'siembox_trust_baseline': {
          const scopeKey = typeof args.scope_key === 'string' ? args.scope_key.trim() : '';
          const kind = typeof args.kind === 'string' ? args.kind.trim() : '';
          const value = typeof args.value === 'string' ? args.value.trim() : '';
          const b = trustCommandBaseline(this.sql, p.tenant_id, {
            scope_key: scopeKey,
            kind,
            value,
          });
          resType = 'tenant_baseline';
          resId = `${b.scope_key}/${b.kind}`;
          out = { baseline: b };
          break;
        }

        case 'siembox_link_repo_to_service': {
          const m = upsertCommandMapping(this.sql, p.tenant_id, {
            match_kind: typeof args.match_kind === 'string' && args.match_kind.trim()
              ? args.match_kind
              : 'repo',
            pattern: typeof args.pattern === 'string' ? args.pattern : '',
            target_asset_type:
              typeof args.target_asset_type === 'string' && args.target_asset_type.trim()
                ? args.target_asset_type
                : 'service',
            target_asset_id:
              typeof args.target_asset_id === 'string' ? args.target_asset_id : '',
          });
          resType = 'asset_mapping';
          resId = m.id;
          out = { mapping: m };
          break;
        }

        case 'siembox_configure_integration': {
          const prov = typeof args.provider === 'string' ? args.provider.trim().toLowerCase() : '';
          const name = typeof args.name === 'string' ? args.name.trim() : '';
          if (!validIntegrationProvider(prov)) throw new Error(`invalid provider "${prov}"`);
          if (!name) throw new Error('name is required');
          const selected = Array.isArray(args.selected_resources)
            ? (args.selected_resources as SelectedResource[])
            : [];
          const existingList = await listIntegrations(this.sql, this.vault, p.tenant_id, false);
          const existing = existingList.find(
            (i) => i.provider === prov && i.name.toLowerCase() === name.toLowerCase()
          );
          if (existing) before = { selected_count: existing.selected.length };
          const saved = await saveIntegration(this.sql, this.vault, {
            id: existing?.id ?? '',
            tenant_id: p.tenant_id,
            provider: prov,
            name,
            config: existing?.config ?? {},
            has_secret: existing?.has_secret ?? false,
            has_r2_keys: existing?.has_r2_keys ?? false,
            status: existing?.status ?? 'pending',
            last_sync_ts: existing?.last_sync_ts,
            last_error: existing?.last_error,
            discovered: existing?.discovered ?? [],
            selected,
            created_at: existing?.created_at ?? 0,
            updated_at: 0,
          });
          const { syncedMappings } = await applyIntegrationSelections(
            this.sql,
            this.vault,
            saved,
            this.allowPrivateUrls
          );
          invalidateFleetCache(this.sql, p.tenant_id);
          resType = 'integration';
          resId = saved.id;
          out = { integration: sanitizeIntegrationForAPI(saved), synced_mappings: syncedMappings };
          break;
        }

        case 'siembox_update_retention': {
          resType = 'tenant_settings';
          resId = p.tenant_id;
          const prev = loadTenantSettings(this.sql, p.tenant_id);
          before = {
            logs_days: prev.retention_logs_days,
            spans_days: prev.retention_spans_days,
            metrics_days: prev.retention_metrics_days,
            quota_bytes: prev.quota_bytes,
          };
          const patchBody: Record<string, unknown> = {};
          if (args.logs_days !== undefined) patchBody.retention_logs_days = args.logs_days;
          if (args.spans_days !== undefined) patchBody.retention_spans_days = args.spans_days;
          if (args.metrics_days !== undefined) patchBody.retention_metrics_days = args.metrics_days;
          if (args.quota_bytes !== undefined) patchBody.quota_bytes = args.quota_bytes;
          const patched = await patchSettings(this.sql, this.blobs, this.vault, p, patchBody);
          if (patched.error) throw new Error(patched.error);
          out = {
            tenant_settings: patched.response.tenant_settings,
            quota_clamped: patched.response.quota_clamped,
          };
          break;
        }

        case 'siembox_run_cleanup': {
          resType = 'storage';
          resId = p.tenant_id;
          const dryRun = args.dry_run !== undefined ? Boolean(args.dry_run) : true;
          const confirmToken =
            typeof args.confirm_token === 'string' ? args.confirm_token : undefined;
          const actorId = p.user_id
            ? `user:${p.user_id}`
            : p.key_id
              ? `key:${p.key_id}`
              : `scope:${p.scope}`;
          out = await runTenantCleanup(
            this.sql,
            this.blobs,
            p.tenant_id,
            actorId,
            dryRun,
            confirmToken
          );
          if (!dryRun) invalidateFleetCache(this.sql, p.tenant_id);
          break;
        }

        default:
          throw new Error(`unknown tool: ${toolName}`);
      }

      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        `mcp.${toolName}`,
        resType,
        resId,
        'ok',
        before,
        { arguments: args }
      );
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(out) }],
        },
      };
    } catch (e) {
      const msg = (e as Error).message;
      await recordPrincipalAudit(
        this.sql,
        p,
        request,
        `mcp.${toolName}`,
        resType,
        resId,
        'error',
        before,
        { arguments: args, error: msg }
      );
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: msg }) }],
        },
      };
    }
  }
}
