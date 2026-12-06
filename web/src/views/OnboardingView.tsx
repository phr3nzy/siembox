import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import type { SiemboxApiClient } from '../api/client';
import type { APIKeyRecord, KeyScope, Principal, SettingsSectionId } from '../types';
import type { OnboardingSnippetTab } from '../utils/router';
import { formatNsTimestamp } from '../utils/format';
import { highlightCode } from '../utils/highlight';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import { toast } from '../components/ToastHost';
import { IconCheck, IconChevronDown, IconClose, IconCopy, IconLock, IconSettings, IconTrash, IconZap } from '../components/Icons';
import { ExpandableSegment } from '../components/ExpandableSegment';
import { Select } from '../components/Select';
import { Tooltip } from '../components/Tooltip';
import { SectionSpinner, TableSkeleton } from '../components/Skeleton';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
} from '../components/Dialog';
import {
  HoverCard,
  HoverCardArrow,
  HoverCardContent,
  HoverCardTrigger,
  Menu,
  MenuContent,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuShortcut,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '../components/ui';
import '../styles/views-m3b.css';

interface OnboardingViewProps {
  api: SiemboxApiClient;
  principal: Principal | null;
  isDemo: boolean;
  initialSnippet?: OnboardingSnippetTab;
  onSyncRoute?: (snippet: OnboardingSnippetTab) => void;
  onOpenAuthModal: () => void;
  onOpenWizard?: () => void;
  onOpenSettings?: (section?: SettingsSectionId) => void;
}

type PendingKeyAction =
  | { kind: 'mint'; name: string; scope: KeyScope }
  | { kind: 'revoke'; record: APIKeyRecord };

const SNIPPET_TABS: Array<{ id: OnboardingSnippetTab; label: string }> = [
  { id: 'otel', label: 'OTel Collector' },
  { id: 'sdk', label: 'Go / Node OTLP' },
  { id: 'ci_scans', label: 'CI Scans' },
  { id: 'curl', label: 'cURL NDJSON' },
  { id: 'vector', label: 'Vector' },
  { id: 'rsyslog', label: 'Syslog (rsyslog)' },
];

const SCOPE_DESCRIPTIONS: Record<KeyScope, { summary: string; permissions: string[] }> = {
  ingest: {
    summary: 'Write-only telemetry & scan ingestion token for collectors and CI runners.',
    permissions: ['OTLP logs/traces/metrics', 'NDJSON & syslog ingest', 'CI SARIF/Trivy upload'],
  },
  query: {
    summary: 'Read-only SiQL search, posture inspection, and trace/metric query access.',
    permissions: ['SiQL Explorer queries', 'Posture & trace lookup', 'Metrics series read'],
  },
  admin: {
    summary: 'Full workspace administration including SIEM rules, integrations, and API keys.',
    permissions: ['Manage SIEM rules & cases', 'Mint & revoke API keys', 'Modify retention & cloud'],
  },
  agent: {
    summary: 'Scoped MCP server token for automated AI triage and read/ops workflows.',
    permissions: ['MCP Streamable HTTP', 'SiQL & posture tools', 'Rate-limited by RPM'],
  },
  readonly_demo: {
    summary: 'Read-only exploratory demo session token with zero mutation rights.',
    permissions: ['Read telemetry', 'Inspect posture & traces', 'No key or config writes'],
  },
};

export function OnboardingView({
  api,
  principal,
  isDemo,
  initialSnippet = 'otel',
  onSyncRoute,
  onOpenAuthModal,
  onOpenWizard,
  onOpenSettings,
}: OnboardingViewProps) {
  const [keys, setKeys] = useState<APIKeyRecord[] | null>(null);
  const [keysLoading, setKeysLoading] = useState(true);
  const [keysError, setKeysError] = useState<string | null>(null);
  const [keyName, setKeyName] = useState('prod-otel-collector');
  const [keyScope, setKeyScope] = useState<KeyScope>('ingest');
  const [mintedPlainKey, setMintedPlainKey] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<OnboardingSnippetTab>(initialSnippet);
  const [error, setError] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingKeyAction | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const mintSourceRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    setSnippetTab(initialSnippet);
  }, [initialSnippet]);

  useEffect(() => {
    updateConsoleAgentContext({
      view: 'onboarding',
      tenantId: principal?.tenant_id ?? 'demo',
      isDemo,
      scope: principal?.scope ?? 'readonly_demo',
      role: principal?.role,
    });
    recordAgentTelemetry({
      kind: 'view',
      name: 'onboarding.active',
      detail: { snippetTab, isDemo },
    });
  }, [principal?.tenant_id, principal?.scope, principal?.role, isDemo, snippetTab]);

  const loadKeys = useCallback(async () => {
    setKeysLoading(true);
    setKeysError(null);
    try {
      const res = await api.listKeys();
      setKeys(res.keys ?? []);
    } catch (err) {
      setKeysError(err instanceof Error ? err.message : 'Unable to load API keys.');
    } finally {
      setKeysLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  const executeMintKey = async (name: string, scope: KeyScope) => {
    setError(null);
    setConfirmBusy(true);
    try {
      const res = await api.createKey(name, scope);
      setMintedPlainKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
      toast.success(`Generated ${scope} API key`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'onboarding.key_minted',
        detail: { scope, name },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create API key.');
    } finally {
      setConfirmBusy(false);
    }
  };

  const executeRevokeKey = async (record: APIKeyRecord) => {
    setError(null);
    setConfirmBusy(true);
    try {
      await api.revokeKey(record.id);
      setKeys((prev) => (prev ?? []).filter((k) => k.id !== record.id));
      toast.info(`Revoked ${record.name}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'onboarding.key_revoked',
        detail: { id: record.id, name: record.name, scope: record.scope },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke API key.');
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleCreateKeySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (isDemo) return;
    setError(null);
    const resolvedName = keyName.trim() || 'ingest-agent';
    const source = mintSourceRef.current;
    mintSourceRef.current = undefined;
    if (source === 'agent') {
      guardAgentChange(
        { source: 'agent', reason: 'mint_api_key' },
        {
          requireConfirm: true,
          confirmed: false,
          isDemo,
          label: `Mint ${keyScope} API key ${resolvedName}`,
        }
      );
      setPendingAction({ kind: 'mint', name: resolvedName, scope: keyScope });
      return;
    }
    void executeMintKey(resolvedName, keyScope);
  };

  const copyText = async (id: string, text: string) => {
    if (!navigator.clipboard?.writeText) {
      toast.error('Clipboard access unavailable in this browser.');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      toast.success('Copied to clipboard');
      recordAgentTelemetry({
        kind: 'action',
        name: 'onboarding.copy',
        detail: { target: id },
      });
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      toast.error('Unable to copy to clipboard.');
    }
  };

  const tokenPlaceholder = mintedPlainKey ?? 'sbx_ing_YOUR_SCOPED_INGEST_KEY';

  const snippets: Record<OnboardingSnippetTab, { title: string; lang: string; code: string }> =
    useMemo(
      () => ({
        otel: {
          title: 'otel-collector-config.yaml',
          lang: 'yaml',
          code: `exporters:
  otlphttp/siembox:
    endpoint: https://ingest.siembox.com
    compression: gzip
    headers:
      Authorization: "Bearer ${tokenPlaceholder}"

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/siembox]
    logs:
      receivers: [otlp, filelog]
      processors: [batch]
      exporters: [otlphttp/siembox]
    metrics:
      receivers: [otlp, hostmetrics]
      processors: [batch]
      exporters: [otlphttp/siembox]`,
        },
        sdk: {
          title: 'OpenTelemetry SDK environment',
          lang: 'bash',
          code: `# Standard OpenTelemetry SDK environment variables (Go, Node.js, Python, Rust)
export OTEL_SERVICE_NAME="checkout-api"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf"
export OTEL_EXPORTER_OTLP_ENDPOINT="https://ingest.siembox.com"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer ${tokenPlaceholder}"

# Go Siembox SDK quick client
# import "github.com/phr3nzy/siembox/pkg/sdk"
# cli := sdk.New("https://ingest.siembox.com", "${tokenPlaceholder}")`,
        },
        ci_scans: {
          title: 'CI security scan upload (Trivy, Semgrep, Gitleaks, SARIF)',
          lang: 'bash',
          code: `# CLI upload (auto-detects GitHub Actions & GitLab CI repo/branch/commit)
export SIEMBOX_TOKEN="${tokenPlaceholder}"
siembox --url https://ingest.siembox.com scan upload \\
  --service checkout-api \\
  --fail-on critical \\
  trivy.json semgrep.json gitleaks.json

# Or zero-dependency cURL in CI pipelines
curl -fsSL -X POST "https://ingest.siembox.com/api/v1/ingest/scan?service=checkout-api" \\
  -H "Authorization: Bearer ${tokenPlaceholder}" \\
  -H "X-Siembox-Repo: acme/checkout-api" \\
  -H "X-Siembox-Branch: main" \\
  -H "X-Siembox-Commit: $(git rev-parse HEAD)" \\
  -H "Content-Type: application/json" \\
  --data-binary @trivy.json`,
        },
        curl: {
          title: 'NDJSON HTTP ingest',
          lang: 'bash',
          code: `curl -fsSL -X POST "https://ingest.siembox.com/api/v1/ingest/ndjson" \\
  -H "Authorization: Bearer ${tokenPlaceholder}" \\
  -H "Content-Type: application/x-ndjson" \\
  --data-binary $'{"service":"edge-waf","severity":"WARN","body":"Blocked SQLi probe","src_ip":"198.51.100.7"}\\n'`,
        },
        vector: {
          title: 'vector.toml',
          lang: 'toml',
          code: `[sinks.siembox]
type = "http"
inputs = ["host_logs", "kubernetes_logs"]
uri = "https://ingest.siembox.com/api/v1/ingest/ndjson"
encoding.codec = "json"
framing.method = "newline_delimited"
compression = "gzip"
request.headers.Authorization = "Bearer ${tokenPlaceholder}"`,
        },
        rsyslog: {
          title: '/etc/rsyslog.d/60-siembox.conf',
          lang: 'bash',
          code: `module(load="omhttp")

action(
  type="omhttp"
  server="ingest.siembox.com"
  serverport="443"
  usehttps="on"
  restpath="api/v1/ingest/syslog"
  httpheaders=["Authorization: Bearer ${tokenPlaceholder}"]
  template="RSYSLOG_SyslogProtocol23Format"
)`,
        },
      }),
      [tokenPlaceholder]
    );

  const keyList = (keys ?? []).filter((k) => !k.revoked_at);
  const wsOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://app.siembox.com';
  const wsUrl = `${wsOrigin.replace(/^http/, 'ws')}/api/v1/stream`;
  const curlQuickPreview = `curl -fsSL -X POST "https://ingest.siembox.com/api/v1/ingest/ndjson" \\\n  -H "Authorization: Bearer ${tokenPlaceholder}" \\\n  -H "Content-Type: application/x-ndjson" \\\n  --data-binary '{"service":"checkout-api","severity":"INFO","body":"health ok"}'`;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Onboarding</h1>
        </div>
        <div className="sbx-view-actions">
          {onOpenWizard && (
            <Tooltip content="4-step guided workspace, storage, integration & MCP setup">
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={onOpenWizard}
              >
                <IconZap size={12} /> Guided Setup
              </button>
            </Tooltip>
          )}
          {onOpenSettings && (
            <Tooltip content="Alerts, storage, RBAC, audit trail & API keys">
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                onClick={() => onOpenSettings('alerts')}
              >
                <IconSettings size={12} /> Settings
              </button>
            </Tooltip>
          )}
          {isDemo && (
            <button
              type="button"
              className="sbx-btn sbx-btn-primary sbx-btn-xs"
              onClick={onOpenAuthModal}
            >
              Sign in as admin
            </button>
          )}
        </div>
      </div>

      {/* Workspace Identity & Endpoints Card */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">Workspace &amp; endpoints</span>
          <Popover>
            <PopoverTrigger
              render={
                <button
                  type="button"
                  className="sbx-m3b-info-btn"
                  aria-label="Auth & Sample cURL — Inspect auth header and sample ingest commands"
                >
                  <IconLock size={10} /> Auth &amp; Sample cURL
                </button>
              }
            />
            <PopoverContent side="bottom" align="end">
              <PopoverArrow />
              <div className="sbx-m3b-popover-meta">
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>Ingestion Authentication</PopoverTitle>
                  <PopoverClose aria-label="Close auth and curl guide">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  Send bearer tokens in the <code className="mono">Authorization</code> header over TLS 1.3.
                </PopoverDescription>
                <div className="sbx-m3b-kv-list mono">
                  <div className="sbx-m3b-kv-row">
                    <span>Header</span>
                    <span>Authorization: Bearer sbx_ing_…</span>
                  </div>
                  <div className="sbx-m3b-kv-row">
                    <span>Compression</span>
                    <span>gzip / zstd / protobuf</span>
                  </div>
                </div>
                <pre
                  className="sbx-pre"
                  style={{ maxHeight: 110, fontSize: 11 }}
                  dangerouslySetInnerHTML={{ __html: highlightCode('bash', curlQuickPreview) }}
                />
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => copyText('popover-curl', curlQuickPreview)}
                  >
                    {copiedId === 'popover-curl' ? <IconCheck size={11} /> : <IconCopy size={11} />}
                    {copiedId === 'popover-curl' ? 'Copied' : 'Copy cURL'}
                  </button>
                </div>
              </div>
            </PopoverContent>
          </Popover>
        </div>
        <div
          className="sbx-panel-body"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(200px, 100%), 1fr))',
            gap: 12,
          }}
        >
          <div>
            <div className="sbx-kpi-label">Tenant</div>
            <HoverCard delay={250} closeDelay={120}>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3b-endpoint-trigger"
                    style={{ marginTop: 3, color: 'var(--text-primary)' }}
                    aria-label={`${principal?.tenant_id ?? 'demo'} — Workspace tenant summary`}
                  >
                    {principal?.tenant_id ?? 'demo'}
                  </button>
                }
              />
              <HoverCardContent side="bottom" align="start">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">
                    Tenant: <span className="mono">{principal?.tenant_id ?? 'demo'}</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Mode</span>
                    <span className="mono">{isDemo ? 'Read-Only Demo' : 'Live Workspace'}</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Role</span>
                    <span className="mono">{principal?.role ?? 'guest'}</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Active keys</span>
                    <span className="mono tabular">{keyList.length}</span>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          </div>

          <div>
            <div className="sbx-kpi-label">Scope</div>
            <div style={{ marginTop: 3 }}>
              <HoverCard delay={250} closeDelay={120}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className={`sbx-badge ${isDemo ? 'sbx-badge-high' : 'sbx-badge-ok'}`}
                      aria-label={`${principal?.scope ?? 'readonly_demo'} — Session scope permissions`}
                    >
                      {principal?.scope ?? 'readonly_demo'}
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="start">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">Session Scope</div>
                    <p style={{ margin: 0, fontSize: 12, color: 'var(--text-secondary)' }}>
                      {isDemo
                        ? 'Demo sessions can inspect telemetry and test snippets. Sign in as admin to mint or revoke keys.'
                        : 'Authenticated session scope governs console mutations and key provisioning.'}
                    </p>
                  </div>
                </HoverCardContent>
              </HoverCard>
            </div>
          </div>

          <div>
            <div className="sbx-kpi-label">OTLP / HTTP ingest</div>
            <div style={{ marginTop: 3, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <HoverCard delay={250} closeDelay={120}>
                <HoverCardTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-m3b-endpoint-trigger"
                      aria-label="https://ingest.siembox.com — OTLP HTTP endpoint details"
                      onClick={() => copyText('ep-http', 'https://ingest.siembox.com')}
                    >
                      https://ingest.siembox.com
                    </button>
                  }
                />
                <HoverCardContent side="bottom" align="start">
                  <HoverCardArrow />
                  <div className="sbx-ui-card-meta">
                    <div className="sbx-ui-card-title">OTLP/HTTP &amp; Scan Ingest</div>
                    <div className="sbx-ui-card-row">
                      <span>Traces</span>
                      <span className="mono">/v1/traces</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Logs</span>
                      <span className="mono">/v1/logs</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>Metrics</span>
                      <span className="mono">/v1/metrics</span>
                    </div>
                    <div className="sbx-ui-card-row">
                      <span>NDJSON / Scans</span>
                      <span className="mono">/api/v1/ingest/*</span>
                    </div>
                  </div>
                </HoverCardContent>
              </HoverCard>
            </div>
          </div>

          <div>
            <div className="sbx-kpi-label">gRPC &amp; WebSocket</div>
            <div style={{ marginTop: 3, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <Popover>
                <PopoverTrigger
                  render={
                    <button
                      type="button"
                      className="sbx-m3b-endpoint-trigger"
                      aria-label="ingest.siembox.com:443 — gRPC and WebSocket endpoints"
                    >
                      ingest.siembox.com:443
                    </button>
                  }
                />
                <PopoverContent side="bottom" align="end">
                  <PopoverArrow />
                  <div className="sbx-m3b-popover-meta">
                    <div className="sbx-topbar-popover-head">
                      <PopoverTitle>gRPC &amp; Live Stream Endpoints</PopoverTitle>
                      <PopoverClose aria-label="Close gRPC and WebSocket details">
                        <IconClose size={11} />
                      </PopoverClose>
                    </div>
                    <PopoverDescription>
                      Use TLS ALPN (<code className="mono">h2</code>) for OTLP/gRPC collectors and WebSockets for live log tailing.
                    </PopoverDescription>
                    <div className="sbx-m3b-kv-list mono">
                      <div className="sbx-m3b-kv-row">
                        <span>OTLP/gRPC</span>
                        <span>ingest.siembox.com:443</span>
                      </div>
                      <div className="sbx-m3b-kv-row">
                        <span>WebSocket tail</span>
                        <span>{wsUrl}</span>
                      </div>
                      <div className="sbx-m3b-kv-row">
                        <span>Auth metadata</span>
                        <span>authorization: Bearer &lt;key&gt;</span>
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => copyText('ep-grpc', 'ingest.siembox.com:443')}
                      >
                        Copy gRPC
                      </button>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        onClick={() => copyText('ep-ws', wsUrl)}
                      >
                        Copy WS
                      </button>
                    </div>
                  </div>
                </PopoverContent>
              </Popover>
            </div>
          </div>
        </div>
      </div>

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {/* Section 2: Scoped API Keys */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={keysLoading && keys !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="sbx-panel-title">API keys</span>
            <HoverCard delay={250} closeDelay={120}>
              <HoverCardTrigger
                render={
                  <button
                    type="button"
                    className="sbx-m3b-info-btn"
                    aria-label="Scope guide — API key scope comparison"
                  >
                    Scope guide
                  </button>
                }
              />
              <HoverCardContent side="bottom" align="start">
                <HoverCardArrow />
                <div className="sbx-ui-card-meta">
                  <div className="sbx-ui-card-title">Scoped Key Least Privilege</div>
                  <div className="sbx-ui-card-row">
                    <span>ingest</span>
                    <span className="mono">Collectors &amp; CI scans only</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>query</span>
                    <span className="mono">Read-only SiQL &amp; posture</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>admin</span>
                    <span className="mono">Rules, settings &amp; keys</span>
                  </div>
                </div>
              </HoverCardContent>
            </HoverCard>
          </div>
          {keysLoading && <SectionSpinner label="Loading" />}
        </div>
        <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
          {isDemo && (
            <div
              className="sbx-readonly-notice"
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}
            >
              <span>
                <strong>Read-only demo.</strong> Sign in as admin to mint or revoke API keys.
              </span>
              <button type="button" className="sbx-btn sbx-btn-xs" onClick={onOpenAuthModal}>
                Sign in as admin
              </button>
            </div>
          )}
          <form
            onSubmit={handleCreateKeySubmit}
            style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}
          >
            <div style={{ display: 'grid', gap: 4, flex: '1 1 200px', maxWidth: 280, minWidth: 0 }}>
              <label htmlFor="sbx-onboarding-key-name" className="sbx-m3b-label">
                Key name
              </label>
              <input
                id="sbx-onboarding-key-name"
                aria-label="Key Name"
                className="sbx-input mono"
                style={{ width: '100%', minWidth: 0 }}
                placeholder="prod-otel-collector"
                disabled={isDemo || confirmBusy}
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
              />
            </div>
            <Select
              ariaLabel="Key Scope"
              mono
              disabled={isDemo || confirmBusy}
              value={keyScope}
              options={[
                { value: 'ingest', label: 'ingest', hint: 'write-only' },
                { value: 'query', label: 'query', hint: 'read & SiQL' },
                { value: 'admin', label: 'admin', hint: 'rules & keys' },
              ]}
              onChange={(val) => setKeyScope(val)}
              minMenuWidth={230}
            />
            <Button
              type="submit"
              className="sbx-btn sbx-btn-primary"
              disabled={isDemo || confirmBusy}
              title={isDemo ? 'Sign in as admin to generate API keys' : undefined}
              data-agent-confirm="Generate scoped API key"
              onClick={(_e, details) => {
                mintSourceRef.current = details.source;
              }}
            >
              <IconLock size={12} /> Generate Scoped API Key
            </Button>
          </form>

          {mintedPlainKey && (
            <div
              className="sbx-inspector-enter"
              data-agent-secret=""
              style={{
                padding: '10px 12px',
                borderRadius: 6,
                background: 'var(--sev-ok-dim)',
                border: '1px solid rgba(16, 185, 129, 0.45)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 10,
              }}
            >
              <div className="mono sbx-wrap-anywhere" style={{ fontSize: 12 }}>
                <strong>Copy secret key now (shown once):</strong> {mintedPlainKey}
              </div>
              <Tooltip content="Copy secret key">
                <button
                  type="button"
                  className="sbx-btn sbx-btn-xs"
                  aria-label={copiedId === 'minted-key' ? 'Copied Key (secret)' : 'Copy Key (secret)'}
                  onClick={() => copyText('minted-key', mintedPlainKey)}
                >
                  {copiedId === 'minted-key' ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  {copiedId === 'minted-key' ? 'Copied' : 'Copy Key'}
                </button>
              </Tooltip>
            </div>
          )}

          <ScrollArea className="sbx-m3b-scroll-area" style={{ maxHeight: 260 }}>
            <ScrollAreaViewport style={{ maxHeight: 260 }}>
              <ScrollAreaContent>
                <div className="sbx-table-wrap" style={{ border: 'none' }}>
                  <table className="sbx-table" style={{ minWidth: 710 }}>
                    <colgroup>
                      <col />
                      <col style={{ width: 132 }} />
                      <col style={{ width: 96 }} />
                      <col style={{ width: 222 }} />
                      <col style={{ width: 190 }} />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Prefix</th>
                        <th>Scope</th>
                        <th>Created</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {keys === null && keysLoading ? (
                        <TableSkeleton columns={5} rows={2} />
                      ) : keysError && keyList.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            style={{ textAlign: 'center', color: 'var(--sev-critical-text)', padding: 16 }}
                          >
                            <span>{keysError}</span>{' '}
                            <button
                              type="button"
                              className="sbx-btn sbx-btn-xs"
                              style={{ marginLeft: 8 }}
                              onClick={() => void loadKeys()}
                            >
                              Retry
                            </button>
                          </td>
                        </tr>
                      ) : keyList.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}
                          >
                            {isDemo
                              ? 'No demo API keys listed. Sign in as admin to mint scoped keys.'
                              : 'No scoped API keys yet. Enter a key name above to mint one.'}
                          </td>
                        </tr>
                      ) : (
                        keyList.map((k) => {
                          const scopeMeta = SCOPE_DESCRIPTIONS[k.scope] ?? SCOPE_DESCRIPTIONS.ingest;
                          const testCmd = `curl -fsSL -X POST "https://ingest.siembox.com/api/v1/ingest/ndjson" -H "Authorization: Bearer ${k.prefix}..." -H "Content-Type: application/x-ndjson" --data-binary '{"service":"probe","severity":"INFO","body":"ok"}'`;
                          return (
                            <tr key={k.id} className="sbx-fade-in">
                              <td className="mono" style={{ fontWeight: 600 }}>
                                <ExpandableSegment>{k.name}</ExpandableSegment>
                              </td>
                              <td className="mono">{k.prefix}…</td>
                              <td>
                                <HoverCard delay={250} closeDelay={120}>
                                  <HoverCardTrigger
                                    render={
                                      <button
                                        type="button"
                                        className="sbx-badge sbx-badge-low"
                                        aria-label={`${k.scope} — Scope details for ${k.name}`}
                                      >
                                        {k.scope}
                                      </button>
                                    }
                                  />
                                  <HoverCardContent side="top" align="start">
                                    <HoverCardArrow />
                                    <div className="sbx-ui-card-meta">
                                      <div className="sbx-ui-card-title">
                                        Scope: <span className="mono">{k.scope}</span>
                                      </div>
                                      <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                        {scopeMeta.summary}
                                      </p>
                                      <div className="sbx-m3b-perm-list">
                                        {scopeMeta.permissions.map((perm) => (
                                          <span key={perm} className="sbx-badge sbx-badge-low">
                                            {perm}
                                          </span>
                                        ))}
                                      </div>
                                    </div>
                                  </HoverCardContent>
                                </HoverCard>
                              </td>
                              <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                <ExpandableSegment>{formatNsTimestamp(k.created_at)}</ExpandableSegment>
                              </td>
                              <td style={{ textAlign: 'right' }}>
                                <div style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>
                                  <Menu>
                                    <MenuTrigger
                                      stopPropagation
                                      aria-label={`Actions for API key ${k.name}`}
                                      className="sbx-btn sbx-btn-xs"
                                    >
                                      Actions <IconChevronDown size={10} />
                                    </MenuTrigger>
                                    <MenuContent align="end" sideOffset={4} stopPropagation>
                                      <MenuGroup>
                                        <MenuGroupLabel>{k.name}</MenuGroupLabel>
                                        <MenuItem
                                          onSelect={() => copyText(`prefix-${k.id}`, k.prefix)}
                                        >
                                          Copy prefix <MenuShortcut>{k.prefix}</MenuShortcut>
                                        </MenuItem>
                                        <MenuItem
                                          onSelect={() => copyText(`test-${k.id}`, testCmd)}
                                        >
                                          Copy test cURL snippet
                                        </MenuItem>
                                      </MenuGroup>
                                    </MenuContent>
                                  </Menu>
                                  <Button
                                    type="button"
                                    className="sbx-btn sbx-btn-danger sbx-btn-xs"
                                    disabled={isDemo || confirmBusy}
                                    title={isDemo ? 'Sign in as admin to revoke API keys' : undefined}
                                    aria-label={`Revoke API key ${k.name}`}
                                    data-agent-confirm={`Revoke API key ${k.name}`}
                                    onClick={() => setPendingAction({ kind: 'revoke', record: k })}
                                  >
                                    <IconTrash size={11} /> Revoke
                                  </Button>
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </ScrollAreaContent>
            </ScrollAreaViewport>
            <ScrollAreaScrollbar orientation="vertical">
              <ScrollAreaThumb />
            </ScrollAreaScrollbar>
            <ScrollAreaScrollbar orientation="horizontal">
              <ScrollAreaThumb />
            </ScrollAreaScrollbar>
          </ScrollArea>
        </div>
      </div>

      {/* Section 3: Ready-to-Paste Ingestion Snippets (Tabs with roving focus) */}
      <div className="sbx-panel">
        <Tabs<OnboardingSnippetTab>
          value={snippetTab}
          onValueChange={(next, details) => {
            if (!next) return;
            if (!guardAgentChange(details, { label: 'Switch onboarding snippet tab' })) return;
            setSnippetTab(next);
            onSyncRoute?.(next);
            recordAgentTelemetry({
              kind: 'action',
              name: 'onboarding.snippet_tab',
              detail: { tab: next },
            });
          }}
        >
          <div className="sbx-panel-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <TabsList aria-label="Ingestion snippet platforms">
              {SNIPPET_TABS.map((t) => (
                <TabsTab key={t.id} value={t.id}>
                  {t.label}
                </TabsTab>
              ))}
              <TabsIndicator />
            </TabsList>
            <Tooltip content="Copy collector config">
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label={copiedId === snippetTab ? 'Copied Config snippet' : 'Copy Config snippet'}
                onClick={() => copyText(snippetTab, snippets[snippetTab].code)}
              >
                {copiedId === snippetTab ? <IconCheck size={12} /> : <IconCopy size={12} />}
                {copiedId === snippetTab ? 'Copied Snippet' : 'Copy Config'}
              </button>
            </Tooltip>
          </div>

          {SNIPPET_TABS.map((t) => (
            <TabsPanel key={t.id} value={t.id} className="sbx-panel-body">
              <div
                className="mono"
                style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginBottom: 8 }}
              >
                {snippets[t.id].title}
              </div>
              <pre
                className="sbx-pre"
                dangerouslySetInnerHTML={{
                  __html: highlightCode(snippets[t.id].lang, snippets[t.id].code),
                }}
              />
            </TabsPanel>
          ))}
        </Tabs>
      </div>

      {/* Guarded AlertDialog for API Key Mint & Revoke */}
      <AlertDialog
        open={Boolean(pendingAction)}
        container={typeof document !== 'undefined' ? document.body : undefined}
        onOpenChange={(nextOpen) => {
          if (!nextOpen && !confirmBusy) {
            setPendingAction(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent container={typeof document !== 'undefined' ? document.body : undefined}>
          <AlertDialogTitle>
            {pendingAction?.kind === 'mint' ? 'Generate Scoped API Key' : 'Revoke API Key'}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {pendingAction?.kind === 'mint'
              ? `Create a new "${pendingAction.scope}" API key named "${pendingAction.name}". ${SCOPE_DESCRIPTIONS[pendingAction.scope].summary}`
              : pendingAction
              ? `Revoking "${pendingAction.record.name}" (${pendingAction.record.prefix}…) immediately invalidates collectors or integrations using this credential.`
              : ''}
          </AlertDialogDescription>
          <div className="sbx-m3b-alert-actions">
            <AlertDialogClose value="cancel" className="sbx-btn" disabled={confirmBusy}>
              Cancel
            </AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              className={
                pendingAction?.kind === 'revoke'
                  ? 'sbx-btn sbx-btn-danger'
                  : 'sbx-btn sbx-btn-primary'
              }
              disabled={confirmBusy}
              data-agent-confirm={
                pendingAction?.kind === 'mint'
                  ? `Generate ${pendingAction.scope} API key ${pendingAction.name}`
                  : pendingAction
                  ? `Revoke API key ${pendingAction.record.name}`
                  : 'Confirm API key change'
              }
              action={async (_event, details) => {
                if (!pendingAction) return;
                const allowed = guardAgentChange(
                  { source: details.source, reason: 'confirm' },
                  {
                    requireConfirm: true,
                    confirmed: true,
                    isDemo,
                    label:
                      pendingAction.kind === 'mint'
                        ? `Mint API key ${pendingAction.name}`
                        : `Revoke API key ${pendingAction.record.name}`,
                  }
                );
                if (!allowed) {
                  setPendingAction(null);
                  return;
                }
                if (pendingAction.kind === 'mint') {
                  await executeMintKey(pendingAction.name, pendingAction.scope);
                } else {
                  await executeRevokeKey(pendingAction.record);
                }
                setPendingAction(null);
              }}
            >
              {pendingAction?.kind === 'mint' ? 'Confirm & Generate' : 'Confirm Revoke'}
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
