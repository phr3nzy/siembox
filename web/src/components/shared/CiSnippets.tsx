import React, { useMemo, useState } from 'react';
import { highlightCode } from '@siembox/ui/dom';
import {
  IconCheck,
  IconCopy,
  Tabs,
  TabsIndicator,
  TabsList,
  TabsPanel,
  TabsTab,
} from '@siembox/ui/react';
import { useCopyFeedback } from './useCopyFeedback';

export type CiSnippetTab = 'cli' | 'gitlab' | 'github' | 'curl';

const CI_TABS: Array<{ id: CiSnippetTab; label: string }> = [
  { id: 'cli', label: 'CLI' },
  { id: 'gitlab', label: 'GitLab CI' },
  { id: 'github', label: 'GitHub Actions' },
  { id: 'curl', label: 'cURL' },
];

export interface CiSnippetsProps {
  tokenPlaceholder?: string;
  serviceName?: string;
  baseUrl?: string;
  value?: CiSnippetTab;
  defaultTab?: CiSnippetTab;
  onValueChange?: (next: CiSnippetTab) => void;
}

function resolveIngestOrigin(baseUrl?: string): string {
  if (baseUrl) return baseUrl.replace(/\/+$/, '');
  if (
    typeof window !== 'undefined' &&
    window.location?.origin &&
    window.location.origin !== 'null'
  ) {
    return window.location.origin;
  }
  return 'http://localhost:8080';
}

/**
 * Canonical CI integration snippet viewer (`cli`, `gitlab`, `github`, `curl`) deriving
 * the ingest endpoint dynamically from `window.location.origin`.
 */
export function CiSnippets({
  tokenPlaceholder = 'sbx_ing_YOUR_SCOPED_INGEST_KEY',
  serviceName = 'checkout-api',
  baseUrl,
  value,
  defaultTab = 'cli',
  onValueChange,
}: CiSnippetsProps): React.JSX.Element {
  const [internalTab, setInternalTab] = useState<CiSnippetTab>(defaultTab);
  const activeTab = value ?? internalTab;
  const { isCopied, copy } = useCopyFeedback();
  const origin = resolveIngestOrigin(baseUrl);

  const snippets: Record<CiSnippetTab, { title: string; lang: string; code: string }> = useMemo(
    () => ({
      cli: {
        title: 'siembox scan upload (Trivy, Semgrep, Gitleaks, SARIF 2.1.0)',
        lang: 'bash',
        code: `# Auto-detects format & GitHub Actions / GitLab CI repo, branch, and commit SHA
export SIEMBOX_TOKEN="${tokenPlaceholder}"

trivy fs --scanners vuln,misconfig,secret,license --format json --output trivy.json .
semgrep scan --config auto --json --output semgrep.json .
gitleaks detect --redact --report-format json --report-path gitleaks.json

siembox --url ${origin} scan upload \\
  --service ${serviceName} \\
  --fail-on critical \\
  trivy.json semgrep.json gitleaks.json`,
      },
      gitlab: {
        title: '.gitlab-ci.yml security posture gate',
        lang: 'yaml',
        code: `publish-security-scans:
  stage: security
  needs: [trivy-fs, semgrep-sast, gitleaks-secrets]
  variables:
    SIEMBOX_URL: "${origin}"
  script:
    - |
      for report in reports/security/trivy.json reports/security/semgrep.json reports/security/gitleaks.json; do
        [ -f "$report" ] || continue
        curl -fsSL -X POST "$SIEMBOX_URL/api/v1/ingest/scan" \\
          -H "Authorization: Bearer $SIEMBOX_INGEST_KEY" \\
          -H "Content-Type: application/json" \\
          -H "X-Siembox-Repo: $CI_PROJECT_PATH" \\
          -H "X-Siembox-Branch: $CI_COMMIT_REF_NAME" \\
          -H "X-Siembox-Commit: $CI_COMMIT_SHA" \\
          -H "X-Siembox-Pipeline: $CI_PIPELINE_ID" \\
          -H "X-Siembox-Service: ${serviceName}" \\
          --data-binary "@$report"
      done`,
      },
      github: {
        title: '.github/workflows/security-scans.yml',
        lang: 'yaml',
        code: `jobs:
  security-scans:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy & Semgrep (SARIF / JSON)
        run: |
          trivy fs --scanners vuln,misconfig,secret --format sarif --output trivy.sarif .
          semgrep scan --config auto --json --output semgrep.json .
      - name: Push findings to Siembox
        env:
          SIEMBOX_TOKEN: \${{ secrets.SIEMBOX_INGEST_KEY }}
        run: |
          siembox --url ${origin} scan upload \\
            --service ${serviceName} \\
            --fail-on high \\
            trivy.sarif semgrep.json`,
      },
      curl: {
        title: 'Direct HTTP API (SARIF 2.1.0 / Trivy / Semgrep / Gitleaks)',
        lang: 'bash',
        code: `curl -fsSL -X POST "${origin}/api/v1/ingest/scan?service=${serviceName}&reconcile=true" \\
  -H "Authorization: Bearer ${tokenPlaceholder}" \\
  -H "Content-Type: application/sarif+json" \\
  -H "X-Siembox-Repo: acme/${serviceName}" \\
  -H "X-Siembox-Branch: main" \\
  -H "X-Siembox-Commit: $(git rev-parse HEAD)" \\
  --data-binary @results.sarif`,
      },
    }),
    [origin, serviceName, tokenPlaceholder],
  );

  const handleTabChange = (next: CiSnippetTab | null) => {
    if (!next) return;
    if (value === undefined) {
      setInternalTab(next);
    }
    onValueChange?.(next);
  };

  return (
    <div className="sbx-panel">
      <Tabs<CiSnippetTab> value={activeTab} onValueChange={handleTabChange}>
        <div className="sbx-panel-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <TabsList aria-label="CI integration snippets">
            {CI_TABS.map((t) => (
              <TabsTab key={t.id} value={t.id}>
                {t.label}
              </TabsTab>
            ))}
            <TabsIndicator />
          </TabsList>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => void copy(snippets[activeTab].code, activeTab)}
          >
            {isCopied(activeTab) ? <IconCheck size={12} /> : <IconCopy size={12} />}
            {isCopied(activeTab) ? 'Copied' : 'Copy snippet'}
          </button>
        </div>

        {CI_TABS.map((t) => (
          <TabsPanel key={t.id} value={t.id} className="sbx-panel-body">
            <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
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
  );
}
