import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { APIKeyRecord, KeyScope, Principal, SettingsSectionId } from '../types';
import type { OnboardingSnippetTab } from '../utils/router';
import { formatNsTimestamp } from '../utils/format';
import { highlightCode } from '../utils/highlight';
import { toast } from '../components/ToastHost';
import { IconCheck, IconCopy, IconSettings } from '../components/Icons';
import { Select } from '../components/Select';
import { Tooltip } from '../components/Tooltip';
import { SectionSpinner, TableSkeleton } from '../components/Skeleton';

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
  const [keyName, setKeyName] = useState('prod-otel-collector');
  const [keyScope, setKeyScope] = useState<KeyScope>('ingest');
  const [mintedPlainKey, setMintedPlainKey] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<OnboardingSnippetTab>(initialSnippet);
  const [tabInstant, setTabInstant] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setSnippetTab(initialSnippet);
  }, [initialSnippet]);

  const loadKeys = useCallback(async () => {
    setKeysLoading(true);
    try {
      const res = await api.listKeys();
      setKeys(res.keys ?? []);
    } catch {
      setKeys([]);
    } finally {
      setKeysLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await api.createKey(keyName.trim() || 'ingest-agent', keyScope);
      setMintedPlainKey(res.plain_key);
      setKeys((prev) => [res.record, ...(prev ?? [])]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create API key.');
    }
  };

  const handleRevoke = async (id: string) => {
    setError(null);
    try {
      await api.revokeKey(id);
      setKeys((prev) => (prev ?? []).filter((k) => k.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke API key.');
    }
  };

  const copyText = (id: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedId(id);
    toast.success('Copied to clipboard');
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
      <div className="sbx-view-header">
        <div className="sbx-view-title-group">
          <h1 className="sbx-view-title">Onboarding</h1>
        </div>
        <div className="sbx-view-actions">
          {onOpenWizard && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={onOpenWizard}
            >
              Guided Setup
            </button>
          )}
          {onOpenSettings && (
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => onOpenSettings('alerts')}
            >
              <IconSettings size={12} /> Settings
            </button>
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

      {/* Workspace Identity Card (renders at 0ms without blocking on keys API) */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">Workspace &amp; endpoints</span>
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
            <div className="mono" style={{ fontWeight: 600, fontSize: 14, marginTop: 3 }}>
              {principal?.tenant_id ?? 'demo'}
            </div>
          </div>
          <div>
            <div className="sbx-kpi-label">Scope</div>
            <div style={{ marginTop: 3 }}>
              <span className={`sbx-badge ${isDemo ? 'sbx-badge-high' : 'sbx-badge-ok'}`}>
                {principal?.scope ?? 'readonly_demo'}
              </span>
            </div>
          </div>
          <div>
            <div className="sbx-kpi-label">OTLP ingest host</div>
            <div className="mono" style={{ color: 'var(--accent-cyan)', marginTop: 3 }}>
              https://ingest.siembox.com
            </div>
          </div>
        </div>
      </div>

      {error && <div className="sbx-toast" role="alert">{error}</div>}

      {/* Section 2: Scoped API Keys (independent loader + skeleton rows) */}
      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={keysLoading && keys !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">API keys</span>
          {keysLoading && <SectionSpinner label="Loading" />}
        </div>
        <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
          <form
            onSubmit={handleCreateKey}
            style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}
          >
            <input
              aria-label="Key Name"
              className="sbx-input mono"
              style={{ flex: '1 1 200px', maxWidth: 280, minWidth: 0 }}
              placeholder="Key name (e.g. prod-otel-collector)"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
            />
            <Select
              ariaLabel="Key Scope"
              mono
              value={keyScope}
              options={[
                { value: 'ingest', label: 'ingest', hint: 'write-only' },
                { value: 'query', label: 'query', hint: 'read & SiQL' },
                { value: 'admin', label: 'admin', hint: 'rules & keys' },
              ]}
              onChange={(val) => setKeyScope(val)}
              minMenuWidth={230}
            />
            <button type="submit" className="sbx-btn sbx-btn-primary">
              Generate Scoped API Key
            </button>
          </form>

          {mintedPlainKey && (
            <div
              className="sbx-inspector-enter"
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
                  onClick={() => copyText('minted-key', mintedPlainKey)}
                >
                  {copiedId === 'minted-key' ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  {copiedId === 'minted-key' ? 'Copied' : 'Copy Key'}
                </button>
              </Tooltip>
            </div>
          )}

          <div className="sbx-table-wrap sbx-table-scroll-sm" style={{ minHeight: 96 }}>
            <table className="sbx-table">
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
                ) : keyList.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}
                    >
                      No scoped API keys visible in current session.
                    </td>
                  </tr>
                ) : (
                  keyList.map((k) => (
                    <tr key={k.id} className="sbx-fade-in">
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {k.name}
                      </td>
                      <td className="mono">{k.prefix}…</td>
                      <td>
                        <span className="sbx-badge sbx-badge-low">{k.scope}</span>
                      </td>
                      <td className="mono">{formatNsTimestamp(k.created_at)}</td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="sbx-btn sbx-btn-danger sbx-btn-xs"
                          onClick={() => void handleRevoke(k.id)}
                        >
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Section 3: Ready-to-Paste Ingestion Snippets */}
      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <div className="sbx-tabs">
            {(
              [
                { id: 'otel', label: 'OTel Collector' },
                { id: 'sdk', label: 'Go / Node OTLP' },
                { id: 'ci_scans', label: 'CI Scans' },
                { id: 'curl', label: 'cURL NDJSON' },
                { id: 'vector', label: 'Vector' },
                { id: 'rsyslog', label: 'Syslog (rsyslog)' },
              ] as Array<{ id: OnboardingSnippetTab; label: string }>
            ).map((t, idx, arr) => (
              <button
                key={t.id}
                type="button"
                className={`sbx-tab ${snippetTab === t.id ? 'active' : ''}`}
                aria-pressed={snippetTab === t.id}
                onClick={() => {
                  setTabInstant(false);
                  setSnippetTab(t.id);
                  onSyncRoute?.(t.id);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowRight') {
                    e.preventDefault();
                    const next = arr[(idx + 1) % arr.length];
                    setTabInstant(true);
                    setSnippetTab(next.id);
                    onSyncRoute?.(next.id);
                    (e.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                  } else if (e.key === 'ArrowLeft') {
                    e.preventDefault();
                    const prev = arr[(idx - 1 + arr.length) % arr.length];
                    setTabInstant(true);
                    setSnippetTab(prev.id);
                    onSyncRoute?.(prev.id);
                    (e.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                  }
                }}
              >
                {t.label}
              </button>
            ))}
          </div>
          <Tooltip content="Copy collector config">
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              onClick={() => copyText(snippetTab, snippets[snippetTab].code)}
            >
              {copiedId === snippetTab ? <IconCheck size={12} /> : <IconCopy size={12} />}
              {copiedId === snippetTab ? 'Copied Snippet' : 'Copy Config'}
            </button>
          </Tooltip>
        </div>

        <div
          key={snippetTab}
          className="sbx-panel-body sbx-tab-stage"
          data-instant={tabInstant ? 'true' : 'false'}
        >
          <div
            className="mono"
            style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginBottom: 8 }}
          >
            {snippets[snippetTab].title}
          </div>
          <pre
            className="sbx-pre"
            dangerouslySetInnerHTML={{
              __html: highlightCode(snippets[snippetTab].lang, snippets[snippetTab].code),
            }}
          />
        </div>
      </div>
    </div>
  );
}
