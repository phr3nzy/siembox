import type {
  APIKeyRecord,
  AgentPermissions,
  AlertWebhook,
  AssetMapping,
  AttackStory,
  AuditLogEntry,
  AuditVerifyResult,
  AuthStatusResponse,
  CaseComment,
  CaseDetailResponse,
  CaseRecord,
  CaseStatus,
  CleanupResult,
  CommandAssetDossier,
  CommandGraphResponse,
  CommandRange,
  CommandSitrepResponse,
  CreateKeyResponse,
  DiscoveryResult,
  EntityRisk,
  FindingStatus,
  Integration,
  IntegrationProvider,
  KeyScope,
  LoginRequest,
  LoginResponse,
  MITREResponse,
  MappingKind,
  MetricSeriesResponse,
  OverviewResponse,
  PatchSettingsRequest,
  PatchSettingsResponse,
  QueryRequest,
  QueryResult,
  ReplayRequest,
  ReplayResponse,
  RoleType,
  ScanFinding,
  ScanRun,
  ScanSummaryResponse,
  SecuritySignal,
  SelectedResource,
  SettingsResponse,
  SiemRule,
  SignalStatus,
  SignalType,
  StoryStatus,
  TailFrame,
  TenantBaseline,
  TopologyResponse,
  TraceDetailResponse,
  TraceSummary,
  UserRecord,
  WebhookProvider,
} from '../types';

const TOKEN_STORAGE_KEY = 'siembox_session_token';
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const TAIL_RECONNECT_BASE_MS = 1_000;
const TAIL_RECONNECT_MAX_MS = 15_000;
const TAIL_RECONNECT_MAX_ATTEMPTS = 5;

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export class SiemboxApiClient {
  private sessionToken: string | null;
  private demoEnabled = false;
  private demoApiKey: string | null = null;
  private onUnauthorized: (() => void) | null = null;

  constructor() {
    try {
      this.sessionToken = window.localStorage.getItem(TOKEN_STORAGE_KEY);
    } catch {
      this.sessionToken = null;
    }
  }

  setOnUnauthorized(cb: (() => void) | null): void {
    this.onUnauthorized = cb;
  }

  getSessionToken(): string | null {
    return this.sessionToken;
  }

  setSessionToken(token: string | null): void {
    this.sessionToken = token;
    try {
      if (token) {
        window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
      } else {
        window.localStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota/privacy mode errors
    }
  }

  configureDemo(enabled: boolean, demoKey?: string): void {
    this.demoEnabled = enabled;
    this.demoApiKey = demoKey ?? null;
  }

  isUsingDemo(): boolean {
    return !this.sessionToken && this.demoEnabled;
  }

  private buildHeaders(hasJsonBody: boolean): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (hasJsonBody) {
      headers['Content-Type'] = 'application/json';
    }
    if (this.sessionToken) {
      headers['Authorization'] = `Bearer ${this.sessionToken}`;
    } else if (this.demoEnabled) {
      headers['X-Siembox-Demo'] = '1';
      if (this.demoApiKey) {
        headers['Authorization'] = `Bearer ${this.demoApiKey}`;
      }
    }
    return headers;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const hasBody = init?.body !== undefined;
    const mergedHeaders: Record<string, string> = {
      ...this.buildHeaders(hasBody),
      ...(init?.headers as Record<string, string> | undefined),
    };
    const controller = new AbortController();
    const callerSignal = init?.signal;
    const onCallerAbort = () => {
      controller.abort(callerSignal?.reason);
    };
    if (callerSignal) {
      if (callerSignal.aborted) {
        controller.abort(callerSignal.reason);
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }
    const timeoutId = setTimeout(() => {
      controller.abort(new DOMException('Request timed out', 'TimeoutError'));
    }, DEFAULT_REQUEST_TIMEOUT_MS);

    try {
      const response = await fetch(path, {
        ...init,
        signal: controller.signal,
        headers: mergedHeaders,
      });
      if (!response.ok) {
        let message = `HTTP ${response.status}`;
        try {
          const errPayload = (await response.json()) as { error?: string };
          if (errPayload?.error) {
            message = errPayload.error;
          }
        } catch {
          // Keep HTTP status fallback
        }
        if (response.status === 401) {
          this.onUnauthorized?.();
        }
        throw new ApiError(response.status, message);
      }
      return (await response.json()) as T;
    } finally {
      clearTimeout(timeoutId);
      callerSignal?.removeEventListener('abort', onCallerAbort);
    }
  }

  async getAuthStatus(): Promise<AuthStatusResponse> {
    return this.request<AuthStatusResponse>('/api/v1/auth/status');
  }

  async login(payload: LoginRequest): Promise<LoginResponse> {
    const res = await this.request<LoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    this.setSessionToken(res.token);
    return res;
  }

  async logout(): Promise<void> {
    try {
      await this.request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' });
    } finally {
      this.setSessionToken(null);
    }
  }

  async getOverview(params?: {
    section?: 'posture' | 'entities' | 'services';
    limit?: number;
    signal?: AbortSignal;
  }): Promise<OverviewResponse> {
    const qs = new URLSearchParams();
    if (params?.section) qs.set('section', params.section);
    if (params?.limit && params.limit > 0) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<OverviewResponse>(
      `/api/v1/overview${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async query(req: QueryRequest, opts?: { signal?: AbortSignal }): Promise<QueryResult> {
    return this.request<QueryResult>('/api/v1/query', {
      method: 'POST',
      body: JSON.stringify(req),
      ...(opts?.signal ? { signal: opts.signal } : {}),
    });
  }

  openTailSocket(opts: {
    signal: SignalType;
    filter?: string;
    onFrame: (frame: TailFrame) => void;
    onStateChange?: (connected: boolean) => void;
    onError?: (message: string) => void;
  }): () => void {
    if (typeof WebSocket === 'undefined') {
      opts.onError?.('WebSocket is unavailable in this environment');
      return () => undefined;
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const params = new URLSearchParams({ signal: opts.signal });
    if (opts.filter?.trim()) {
      params.set('filter', opts.filter.trim());
    }
    const activeToken = this.sessionToken ?? (this.demoEnabled ? this.demoApiKey : null);
    if (activeToken) {
      params.set('token', activeToken);
    }
    const wsUrl = `${proto}//${window.location.host}/api/v1/tail?${params.toString()}`;

    let closed = false;
    let reconnectAttempt = 0;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let socket: WebSocket | null = null;

    const connect = () => {
      if (closed) return;
      const ws = new WebSocket(wsUrl);
      socket = ws;

      ws.onopen = () => {
        if (closed) {
          ws.close();
          return;
        }
        reconnectAttempt = 0;
        opts.onStateChange?.(true);
      };
      ws.onclose = () => {
        opts.onStateChange?.(false);
        if (closed) return;
        if (reconnectAttempt >= TAIL_RECONNECT_MAX_ATTEMPTS) {
          opts.onError?.('Live tail WebSocket disconnected after max reconnect attempts');
          return;
        }
        const delayMs = Math.min(
          TAIL_RECONNECT_MAX_MS,
          TAIL_RECONNECT_BASE_MS * Math.pow(2, reconnectAttempt)
        );
        reconnectAttempt += 1;
        reconnectTimer = setTimeout(connect, delayMs);
      };
      ws.onerror = () => {
        if (!closed) {
          opts.onError?.('Live tail WebSocket disconnected');
        }
      };
      ws.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as TailFrame;
          opts.onFrame(parsed);
        } catch {
          // Ignore malformed frame
        }
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      socket?.close();
    };
  }

  async listTraces(params?: {
    service?: string;
    min_duration_ms?: number;
    status?: string;
    start_ns?: number;
    end_ns?: number;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ traces: TraceSummary[] }> {
    const qs = new URLSearchParams();
    if (params?.service) qs.set('service', params.service);
    if (params?.min_duration_ms && params.min_duration_ms > 0) {
      qs.set('min_duration_ms', String(params.min_duration_ms));
    }
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    if (params?.start_ns) qs.set('start_ns', String(params.start_ns));
    if (params?.end_ns) qs.set('end_ns', String(params.end_ns));
    qs.set('limit', String(params?.limit ?? 50));
    return this.request<{ traces: TraceSummary[] }>(
      `/api/v1/traces?${qs.toString()}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async getTrace(traceId: string, opts?: { signal?: AbortSignal }): Promise<TraceDetailResponse> {
    return this.request<TraceDetailResponse>(
      `/api/v1/traces/${encodeURIComponent(traceId)}`,
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async getTopology(params?: {
    start_ns?: number;
    end_ns?: number;
    signal?: AbortSignal;
  }): Promise<TopologyResponse> {
    const qs = new URLSearchParams();
    if (params?.start_ns) qs.set('start_ns', String(params.start_ns));
    if (params?.end_ns) qs.set('end_ns', String(params.end_ns));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<TopologyResponse>(
      `/api/v1/topology${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async listMetricNames(opts?: { signal?: AbortSignal }): Promise<{ names: string[] }> {
    return this.request<{ names: string[] }>(
      '/api/v1/metrics/names',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async getMetricSeries(params: {
    name: string;
    start_ns?: number;
    end_ns?: number;
    step?: string;
    signal?: AbortSignal;
  }): Promise<MetricSeriesResponse> {
    const qs = new URLSearchParams({ name: params.name, step: params.step ?? '1m' });
    if (params.start_ns) qs.set('start_ns', String(params.start_ns));
    if (params.end_ns) qs.set('end_ns', String(params.end_ns));
    return this.request<MetricSeriesResponse>(
      `/api/v1/metrics/series?${qs.toString()}`,
      params.signal ? { signal: params.signal } : undefined
    );
  }

  async listSignals(params?: {
    status?: string;
    severity?: string;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ signals: SecuritySignal[] }> {
    const qs = new URLSearchParams();
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
    qs.set('limit', String(params?.limit ?? 100));
    return this.request<{ signals: SecuritySignal[] }>(
      `/api/v1/siem/signals?${qs.toString()}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async updateSignalStatus(id: string, status: SignalStatus): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/siem/signals/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
  }

  async getMitre(opts?: { signal?: AbortSignal }): Promise<MITREResponse> {
    return this.request<MITREResponse>(
      '/api/v1/siem/mitre',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async listEntities(
    limit = 50,
    opts?: { signal?: AbortSignal }
  ): Promise<{ entities: EntityRisk[] }> {
    return this.request<{ entities: EntityRisk[] }>(
      `/api/v1/siem/entities?limit=${limit}`,
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async listRules(opts?: { signal?: AbortSignal }): Promise<{ rules: SiemRule[] }> {
    return this.request<{ rules: SiemRule[] }>(
      '/api/v1/siem/rules',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async saveRule(yamlBody: string, enabled = true): Promise<{ rule: SiemRule }> {
    return this.request<{ rule: SiemRule }>('/api/v1/siem/rules', {
      method: 'POST',
      body: JSON.stringify({ yaml_body: yamlBody, enabled }),
    });
  }

  async replayRule(payload: ReplayRequest): Promise<ReplayResponse> {
    return this.request<ReplayResponse>('/api/v1/siem/replay', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async listCases(opts?: { signal?: AbortSignal }): Promise<{ cases: CaseRecord[] }> {
    return this.request<{ cases: CaseRecord[] }>(
      '/api/v1/siem/cases',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createCase(payload: {
    title: string;
    description: string;
    severity: string;
    assignee?: string;
    signal_ids?: string[];
    trace_ids?: string[];
    ioc_tags?: string[];
  }): Promise<{ case: CaseRecord }> {
    return this.request<{ case: CaseRecord }>('/api/v1/siem/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async getCase(id: string, opts?: { signal?: AbortSignal }): Promise<CaseDetailResponse> {
    return this.request<CaseDetailResponse>(
      `/api/v1/siem/cases/${encodeURIComponent(id)}`,
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async updateCaseStatus(id: string, status: CaseStatus): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/siem/cases/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
  }

  async addCaseComment(
    id: string,
    author: string,
    body: string
  ): Promise<{ comment: CaseComment }> {
    return this.request<{ comment: CaseComment }>(
      `/api/v1/siem/cases/${encodeURIComponent(id)}/comments`,
      {
        method: 'POST',
        body: JSON.stringify({ author, body }),
      }
    );
  }

  async listKeys(opts?: { signal?: AbortSignal }): Promise<{ keys: APIKeyRecord[] }> {
    return this.request<{ keys: APIKeyRecord[] }>(
      '/api/v1/admin/keys',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createKey(
    name: string,
    scope: KeyScope,
    options?: {
      agent_name?: string;
      agent_permissions?: AgentPermissions;
      expires_in_days?: number;
      rate_limit_rpm?: number;
    }
  ): Promise<CreateKeyResponse> {
    return this.request<CreateKeyResponse>('/api/v1/admin/keys', {
      method: 'POST',
      body: JSON.stringify({
        name,
        scope,
        ...(options?.agent_name ? { agent_name: options.agent_name } : {}),
        ...(options?.agent_permissions ? { agent_permissions: options.agent_permissions } : {}),
        ...(options?.expires_in_days ? { expires_in_days: options.expires_in_days } : {}),
        ...(options?.rate_limit_rpm ? { rate_limit_rpm: options.rate_limit_rpm } : {}),
      }),
    });
  }

  async revokeKey(id: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/admin/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async getScanSummary(opts?: {
    branch?: string;
    signal?: AbortSignal;
  }): Promise<ScanSummaryResponse> {
    const qs = new URLSearchParams();
    if (opts?.branch) qs.set('branch', opts.branch);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<ScanSummaryResponse>(
      `/api/v1/scans/summary${suffix}`,
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async listScanRuns(params?: {
    repo?: string;
    scanner?: string;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ runs: ScanRun[] }> {
    const qs = new URLSearchParams();
    if (params?.repo && params.repo !== 'all') qs.set('repo', params.repo);
    if (params?.scanner && params.scanner !== 'all') qs.set('scanner', params.scanner);
    qs.set('limit', String(params?.limit ?? 50));
    return this.request<{ runs: ScanRun[] }>(
      `/api/v1/scans/runs?${qs.toString()}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async listScanFindings(params?: {
    status?: string;
    severity?: string;
    scanner?: string;
    category?: string;
    repo?: string;
    branch?: string;
    service?: string;
    search?: string;
    offset?: number;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ findings: ScanFinding[]; total?: number }> {
    const qs = new URLSearchParams();
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
    if (params?.scanner && params.scanner !== 'all') qs.set('scanner', params.scanner);
    if (params?.category && params.category !== 'all') qs.set('category', params.category);
    if (params?.repo && params.repo !== 'all') qs.set('repo', params.repo);
    if (params?.branch) qs.set('branch', params.branch);
    if (params?.service && params.service !== 'all') qs.set('service', params.service);
    if (params?.search) qs.set('search', params.search);
    if (params?.offset && params.offset > 0) qs.set('offset', String(params.offset));
    qs.set('limit', String(params?.limit ?? 200));
    return this.request<{ findings: ScanFinding[]; total?: number }>(
      `/api/v1/scans/findings?${qs.toString()}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async updateScanFindingStatus(id: string, status: FindingStatus): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/scans/findings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
  }

  // --- Virtual Commander Command Center APIs (v1.6.0) ---

  async getCommandSitrep(params?: {
    range?: CommandRange;
    section?: 'summary' | 'stories' | 'graph' | 'toxic';
    signal?: AbortSignal;
  }): Promise<CommandSitrepResponse> {
    const qs = new URLSearchParams();
    if (params?.range) qs.set('range', params.range);
    if (params?.section) qs.set('section', params.section);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<CommandSitrepResponse>(
      `/api/v1/command/sitrep${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async getCommandGraph(params?: {
    range?: CommandRange;
    signal?: AbortSignal;
  }): Promise<CommandGraphResponse> {
    const qs = new URLSearchParams();
    if (params?.range) qs.set('range', params.range);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<CommandGraphResponse>(
      `/api/v1/command/graph${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async getCommandAssetDossier(
    assetType: string,
    assetId: string,
    params?: { range?: CommandRange; signal?: AbortSignal }
  ): Promise<CommandAssetDossier> {
    const qs = new URLSearchParams();
    if (params?.range) qs.set('range', params.range);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const encodedId = assetId
      .split('/')
      .map((seg) => encodeURIComponent(seg).replace(/%3A/gi, ':'))
      .join('/');
    return this.request<CommandAssetDossier>(
      `/api/v1/command/assets/${encodeURIComponent(assetType)}/${encodedId}${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async listCommandStories(params?: {
    status?: string;
    severity?: string;
    service?: string;
    actor?: string;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ stories: AttackStory[] }> {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.service) qs.set('service', params.service);
    if (params?.actor) qs.set('actor', params.actor);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<{ stories: AttackStory[] }>(
      `/api/v1/command/stories${suffix}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async getCommandStory(
    id: string,
    opts?: { signal?: AbortSignal }
  ): Promise<{ story: AttackStory }> {
    return this.request<{ story: AttackStory }>(
      `/api/v1/command/stories/${encodeURIComponent(id)}`,
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async updateCommandStoryStatus(
    id: string,
    status: StoryStatus
  ): Promise<{ story: AttackStory }> {
    return this.request<{ story: AttackStory }>(
      `/api/v1/command/stories/${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      }
    );
  }

  async promoteCommandStory(
    id: string,
    assignee?: string
  ): Promise<{ case: CaseRecord; story: AttackStory }> {
    return this.request<{ case: CaseRecord; story: AttackStory }>(
      `/api/v1/command/stories/${encodeURIComponent(id)}/promote`,
      {
        method: 'POST',
        body: JSON.stringify(assignee ? { assignee } : {}),
      }
    );
  }

  async trustCommandBaseline(payload: {
    scope_key: string;
    kind: string;
    value: string;
  }): Promise<{ baseline: TenantBaseline }> {
    return this.request<{ baseline: TenantBaseline }>('/api/v1/command/baselines/trust', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async listCommandMappings(opts?: {
    signal?: AbortSignal;
  }): Promise<{ mappings: AssetMapping[] }> {
    return this.request<{ mappings: AssetMapping[] }>(
      '/api/v1/command/mappings',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createCommandMapping(payload: {
    match_kind: MappingKind | string;
    pattern: string;
    target_asset_type: string;
    target_asset_id: string;
  }): Promise<{ mapping: AssetMapping }> {
    return this.request<{ mapping: AssetMapping }>('/api/v1/command/mappings', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async deleteCommandMapping(id: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/command/mappings/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  // --- Admin-only Alert Webhooks APIs (v1.6.0) ---

  async listAlertWebhooks(opts?: {
    signal?: AbortSignal;
  }): Promise<{ webhooks: AlertWebhook[] }> {
    return this.request<{ webhooks: AlertWebhook[] }>(
      '/api/v1/admin/webhooks',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createAlertWebhook(payload: {
    name: string;
    provider: WebhookProvider | string;
    url: string;
    secret?: string;
    min_severity?: string;
    events?: string[];
    enabled?: boolean;
  }): Promise<{ webhook: AlertWebhook }> {
    return this.request<{ webhook: AlertWebhook }>('/api/v1/admin/webhooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async deleteAlertWebhook(id: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/admin/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async testAlertWebhook(
    id: string
  ): Promise<{ ok: boolean; status_code: number; error?: string }> {
    return this.request<{ ok: boolean; status_code: number; error?: string }>(
      `/api/v1/admin/webhooks/${encodeURIComponent(id)}/test`,
      { method: 'POST' }
    );
  }

  // --- v2.0.0 Native Integrations, Settings, Cleanup, Users & Audit Log APIs ---

  async listIntegrations(opts?: {
    signal?: AbortSignal;
  }): Promise<{ integrations: Integration[] }> {
    return this.request<{ integrations: Integration[] }>(
      '/api/v1/integrations',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createIntegration(payload: {
    provider: IntegrationProvider | string;
    name: string;
    config?: Record<string, unknown>;
    secrets?: Record<string, string>;
    selected?: SelectedResource[];
  }): Promise<{ integration: Integration; synced_mappings: number }> {
    return this.request<{
      integration: Integration;
      synced_mappings: number;
    }>('/api/v1/integrations', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async updateIntegration(
    id: string,
    payload: {
      name?: string;
      config?: Record<string, unknown>;
      secrets?: Record<string, string>;
      selected?: SelectedResource[];
    }
  ): Promise<{ integration: Integration; synced_mappings: number }> {
    return this.request<{
      integration: Integration;
      synced_mappings: number;
    }>(`/api/v1/integrations/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  }

  async deleteIntegration(id: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/integrations/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async discoverIntegration(
    id: string
  ): Promise<{ integration: Integration; discovery: DiscoveryResult }> {
    return this.request<{ integration: Integration; discovery: DiscoveryResult }>(
      `/api/v1/integrations/${encodeURIComponent(id)}/discover`,
      { method: 'POST' }
    );
  }

  async getSettings(opts?: { signal?: AbortSignal }): Promise<SettingsResponse> {
    return this.request<SettingsResponse>(
      '/api/v1/settings',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async patchSettings(payload: PatchSettingsRequest): Promise<PatchSettingsResponse> {
    return this.request<PatchSettingsResponse>('/api/v1/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  }

  async runCleanup(payload: {
    dry_run: boolean;
    confirm_token?: string;
  }): Promise<CleanupResult> {
    return this.request<CleanupResult>('/api/v1/settings/cleanup', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async listUsers(opts?: { signal?: AbortSignal }): Promise<{ users: UserRecord[] }> {
    return this.request<{ users: UserRecord[] }>(
      '/api/v1/admin/users',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }

  async createUser(payload: {
    email: string;
    password: string;
    role: RoleType | string;
  }): Promise<{ user: UserRecord }> {
    return this.request<{ user: UserRecord }>('/api/v1/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async updateUser(
    id: string,
    payload: {
      role?: RoleType | string;
      disabled?: boolean;
      password?: string;
    }
  ): Promise<{ user: UserRecord }> {
    return this.request<{ user: UserRecord }>(`/api/v1/admin/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  }

  async deleteUser(id: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>(`/api/v1/admin/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async listAuditLogs(params?: {
    actor_type?: string;
    actor_id?: string;
    action?: string;
    resource_type?: string;
    status?: string;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<{ entries: AuditLogEntry[] }> {
    const qs = new URLSearchParams();
    if (params?.actor_type && params.actor_type !== 'all') qs.set('actor_type', params.actor_type);
    if (params?.actor_id) qs.set('actor_id', params.actor_id);
    if (params?.action) qs.set('action', params.action);
    if (params?.resource_type) qs.set('resource_type', params.resource_type);
    if (params?.status) qs.set('status', params.status);
    qs.set('limit', String(params?.limit ?? 100));
    return this.request<{ entries: AuditLogEntry[] }>(
      `/api/v1/admin/audit?${qs.toString()}`,
      params?.signal ? { signal: params.signal } : undefined
    );
  }

  async verifyAuditChain(opts?: { signal?: AbortSignal }): Promise<AuditVerifyResult> {
    return this.request<AuditVerifyResult>(
      '/api/v1/admin/audit/verify',
      opts?.signal ? { signal: opts.signal } : undefined
    );
  }
}
