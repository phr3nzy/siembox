import { useCallback, useEffect, useMemo, useState } from 'react';
import type { SiemboxApiClient } from '../api/client';
import type { APIKeyRecord, Principal, SettingsSectionId } from '../types';
import type { OnboardingSnippetTab } from '../utils/router';
import { highlightCode } from '@siembox/ui/dom';
import {
  guardAgentChange,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';
import {
  IconCheck,
  IconCopy,
  IconZap,
  SectionSpinner,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import {
  ApiKeysManager,
  CiSnippets,
  ViewHeader,
  useCopyFeedback,
} from '../components/shared';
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

const SNIPPET_TABS: Array<{ id: OnboardingSnippetTab; label: string }> = [
  { id: 'otel', label: 'OTel Collector' },
  { id: 'sdk', label: 'Go / Node OTLP' },
  { id: 'ci_scans', label: 'CI Scans' },
  { id: 'curl', label: 'cURL NDJSON' },
  { id: 'vector', label: 'Vector' },
  { id: 'rsyslog', label: 'Syslog (rsyslog)' },
];

function resolveIngestOrigin(): string {
  if (
    typeof window !== 'undefined' &&
    window.location?.origin &&
    window.location.origin !== 'null'
  ) {
    return window.location.origin.replace(/\/+$/, '');
  }
  return 'http://localhost:8080';
}

export function OnboardingView({
  api,
  principal,
  isDemo,
  initialSnippet = 'otel',
  onSyncRoute,
  onOpenAuthModal,
  onOpenWizard,
}: OnboardingViewProps) {
  const [keys, setKeys] = useState<APIKeyRecord[] | null>(null);
  const [keysLoading, setKeysLoading] = useState(true);
  const [mintedPlainKey, setMintedPlainKey] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<OnboardingSnippetTab>(initialSnippet);
  const { isCopied, copy } = useCopyFeedback();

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

  const loadKeys = useCallback(
    async (signal: AbortSignal) => {
      setKeysLoading(true);
      try {
        const res = await api.listKeys({ signal });
        if (!signal.aborted) {
          setKeys(res.keys ?? []);
        }
      } catch {
        if (!signal.aborted) {
          setKeys([]);
        }
      } finally {
        if (!signal.aborted) {
          setKeysLoading(false);
        }
      }
    },
    [api]
  );

  useEffect(() => {
    if (isDemo) {
      setKeys([]);
      setKeysLoading(false);
      return undefined;
    }
    const ctrl = new AbortController();
    void loadKeys(ctrl.signal);
    return () => ctrl.abort();
  }, [isDemo, loadKeys]);

  const ingestOrigin = resolveIngestOrigin();
  const parsedUrl = useMemo(() => {
    try {
      return new URL(ingestOrigin);
    } catch {
      return new URL('http://localhost:8080');
    }
  }, [ingestOrigin]);
  const grpcEndpoint = parsedUrl.port ? parsedUrl.host : `${parsedUrl.hostname}:443`;
  const wsUrl = `${ingestOrigin.replace(/^http/, 'ws')}/api/v1/stream`;
  const tokenPlaceholder = mintedPlainKey ?? 'sbx_ing_YOUR_SCOPED_INGEST_KEY';

  const snippets: Record<
    Exclude<OnboardingSnippetTab, 'ci_scans'>,
    { title: string; lang: string; code: string }
  > = useMemo(
    () => ({
      otel: {
        title: 'otel-collector-config.yaml',
        lang: 'yaml',
        code: `exporters:
  otlphttp/siembox:
    endpoint: ${ingestOrigin}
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
export OTEL_EXPORTER_OTLP_ENDPOINT="${ingestOrigin}"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer ${tokenPlaceholder}"

# Go Siembox SDK quick client
# import "github.com/phr3nzy/siembox/pkg/sdk"
# cli := sdk.New("${ingestOrigin}", "${tokenPlaceholder}")`,
      },
      curl: {
        title: 'NDJSON HTTP ingest',
        lang: 'bash',
        code: `curl -fsSL -X POST "${ingestOrigin}/api/v1/ingest/ndjson" \\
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
uri = "${ingestOrigin}/api/v1/ingest/ndjson"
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
  server="${parsedUrl.hostname}"
  serverport="${parsedUrl.port || (parsedUrl.protocol === 'https:' ? '443' : '80')}"
  usehttps="${parsedUrl.protocol === 'https:' ? 'on' : 'off'}"
  restpath="api/v1/ingest/syslog"
  httpheaders=["Authorization: Bearer ${tokenPlaceholder}"]
  template="RSYSLOG_SyslogProtocol23Format"
)`,
      },
    }),
    [ingestOrigin, parsedUrl.hostname, parsedUrl.port, parsedUrl.protocol, tokenPlaceholder]
  );

  const handleCopy = (id: string, text: string) => {
    void copy(text, id);
    recordAgentTelemetry({
      kind: 'action',
      name: 'onboarding.copy',
      detail: { target: id },
    });
  };

  const activeSnippet = snippetTab === 'ci_scans' ? null : snippets[snippetTab];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
      <ViewHeader
        title="Onboarding"
        actions={
          onOpenWizard ? (
            <button type="button" className="sbx-btn" onClick={onOpenWizard}>
              <IconZap size={12} /> Guided Setup
            </button>
          ) : undefined
        }
      />

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">Workspace &amp; endpoints</span>
        </div>
        <div
          className="sbx-panel-body"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(210px, 100%), 1fr))',
            gap: 12,
          }}
        >
          <div style={{ display: 'grid', gap: 4 }}>
            <span className="sbx-kpi-label">Tenant</span>
            <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>
              {principal?.tenant_id ?? 'demo'}
            </span>
          </div>

          <div style={{ display: 'grid', gap: 4, justifyItems: 'start' }}>
            <span className="sbx-kpi-label">Scope</span>
            <span className={`sbx-badge ${isDemo ? 'sbx-badge-high' : 'sbx-badge-low'} mono`}>
              {principal?.scope ?? 'readonly_demo'}
            </span>
          </div>

          <div style={{ display: 'grid', gap: 4, minWidth: 0 }}>
            <span className="sbx-kpi-label">OTLP / HTTP ingest</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
              <code className="mono sbx-wrap-anywhere" style={{ fontSize: 12 }}>
                {ingestOrigin}
              </code>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label={isCopied('ep-http') ? 'Copied OTLP HTTP endpoint' : 'Copy OTLP HTTP endpoint'}
                onClick={() => handleCopy('ep-http', ingestOrigin)}
              >
                {isCopied('ep-http') ? <IconCheck size={11} /> : <IconCopy size={11} />}
                {isCopied('ep-http') ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>

          <div style={{ display: 'grid', gap: 4, minWidth: 0 }}>
            <span className="sbx-kpi-label">gRPC &amp; WebSocket</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
              <code className="mono sbx-wrap-anywhere" style={{ fontSize: 12 }}>
                {grpcEndpoint}
              </code>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label={isCopied('ep-grpc') ? 'Copied gRPC endpoint' : 'Copy gRPC endpoint'}
                onClick={() => handleCopy('ep-grpc', grpcEndpoint)}
              >
                {isCopied('ep-grpc') ? <IconCheck size={11} /> : <IconCopy size={11} />}
                {isCopied('ep-grpc') ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label={isCopied('ep-ws') ? 'Copied WS stream URL' : 'Copy WS stream URL'}
                onClick={() => handleCopy('ep-ws', wsUrl)}
              >
                {isCopied('ep-ws') ? <IconCheck size={11} /> : <IconCopy size={11} />}
                {isCopied('ep-ws') ? 'Copied WS' : 'Copy WS'}
              </button>
            </div>
          </div>
        </div>
      </div>

      <div
        className="sbx-panel sbx-section-dim"
        data-refreshing={keysLoading && keys !== null ? 'true' : 'false'}
      >
        <div className="sbx-panel-header">
          <span className="sbx-panel-title">API keys</span>
          {keysLoading && <SectionSpinner label="Loading" />}
        </div>
        <div className="sbx-panel-body">
          <ApiKeysManager
            api={api}
            isDemo={isDemo}
            canAdmin={!isDemo}
            canManageOwners={!isDemo}
            keys={keys}
            onKeysChange={setKeys}
            onOpenAuthModal={onOpenAuthModal}
            onMintedKey={setMintedPlainKey}
            defaultKeyName="prod-collector-01"
          />
        </div>
      </div>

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
            {activeSnippet && (
              <button
                type="button"
                className="sbx-btn sbx-btn-xs"
                aria-label={isCopied(snippetTab) ? 'Copied Config snippet' : 'Copy Config snippet'}
                onClick={() => handleCopy(snippetTab, activeSnippet.code)}
              >
                {isCopied(snippetTab) ? <IconCheck size={12} /> : <IconCopy size={12} />}
                {isCopied(snippetTab) ? 'Copied Snippet' : 'Copy Config'}
              </button>
            )}
          </div>

          {SNIPPET_TABS.map((t) => (
            <TabsPanel key={t.id} value={t.id} className="sbx-panel-body">
              {t.id === 'ci_scans' ? (
                <CiSnippets tokenPlaceholder={tokenPlaceholder} baseUrl={ingestOrigin} />
              ) : (
                <>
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
                </>
              )}
            </TabsPanel>
          ))}
        </Tabs>
      </div>
    </div>
  );
}
