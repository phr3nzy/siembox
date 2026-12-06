import './styles.css';
import pkg from '../package.json';
import { cloudflareConfig } from '../cloudflare.config';
import { escapeHtml, highlight, highlightAll } from './highlight';

const SIEMBOX_VERSION = `v${pkg.version}`;

interface PathHop {
  kind: string;
  name: string;
  stateLabel: string;
  stateTone: 'critical' | 'warn' | 'ok' | 'neutral';
  meta: string;
  detail: string;
  lang: 'bash' | 'ts' | 'json' | 'siql' | 'yaml';
  evidenceTitle: string;
  evidenceCode: string;
}

interface AttackScenario {
  id: string;
  key: string;
  service: string;
  summary: string;
  severity: 'critical' | 'high';
  mitre: string;
  driftStatus: 'drifted' | 'verified';
  remediation: string;
  hops: [PathHop, PathHop, PathHop, PathHop];
}

const ATTACK_SCENARIOS: AttackScenario[] = [
  {
    id: 'checkout-sqli',
    key: '1',
    service: 'checkout-api',
    summary: 'SQLi probe -> drifted ECS container -> public RDS',
    severity: 'critical',
    mitre: 'T1190 Initial Access',
    driftStatus: 'drifted',
    remediation: 'Switch to parameterized Prisma $queryRaw, redeploy sha256:7f31a92c, and close 0.0.0.0/0 on port 5432.',
    hops: [
      {
        kind: 'Actor & WAF',
        name: '198.51.100.42 -> prod-api-waf',
        stateLabel: 'WAF penetration',
        stateTone: 'critical',
        meta: 'GET /v1/orders?id=1%27%20OR%201=1--',
        detail: 'AWS WAF logged 14 SQLi rule matches; one malformed query string bypassed edge rules and reached origin with HTTP 500.',
        lang: 'json',
        evidenceTitle: 'Correlated WAF & trace span (trace_id: 51e4b00000000001)',
        evidenceCode: `{
  "service": "checkout-api",
  "http.route": "/v1/orders",
  "http.status_code": 500,
  "db.system": "postgresql",
  "client.address": "198.51.100.42",
  "waf.action": "COUNT"
}`,
      },
      {
        kind: 'Runtime drift',
        name: 'checkout-api (ecs-task-9f2a4c)',
        stateLabel: 'DRIFTED',
        stateTone: 'critical',
        meta: 'Running sha256:deadbeef... (main expects sha256:7f31a92c...)',
        detail: 'Running ECS task digest matches an older gate-failed Trivy build carrying CVE-2022-23529 (jsonwebtoken 8.5.1, CVSS 9.8).',
        lang: 'bash',
        evidenceTitle: 'Digest drift reconciliation',
        evidenceCode: `running_digest=sha256:deadbeef9f2a4c0188e1b2c3d4e5f601  # gate_failed=true
expected_main=sha256:7f31a92c4019e8b12a880019c4d2e01a   # passing main build
cve=CVE-2022-23529 pkg=jsonwebtoken@8.5.1 fixed=9.0.0`,
      },
      {
        kind: 'Datastore',
        name: 'orders-db (eu-west-1 RDS)',
        stateLabel: 'Public RDS',
        stateTone: 'warn',
        meta: 'arn:aws:rds:eu-west-1:123456789012:db:orders-prod',
        detail: 'Toxic 2-hop chain: Checkov CKV_AWS_24 (0.0.0.0/0 on TCP 5432) and Prowler rds_instance_no_public_access overlap on orders-db.',
        lang: 'yaml',
        evidenceTitle: 'Checkov + Prowler posture join',
        evidenceCode: `resource: aws_security_group.rds_orders_prod
file: infra/terraform/rds.tf:28
check_id: CKV_AWS_24
prowler: rds_instance_no_public_access
compliance: [CIS-2.0:2.3.2, SOC2:CC6.1]`,
      },
      {
        kind: 'Source LoC',
        name: 'orders.controller.ts:142',
        stateLabel: 'CWE-89 SAST',
        stateTone: 'critical',
        meta: 'acme/commerce-mono · Semgrep + Nuclei DAST confirmed',
        detail: 'Semgrep matched string interpolation inside $queryRawUnsafe and Nuclei confirmed live PostgreSQL syntax error leakage.',
        lang: 'ts',
        evidenceTitle: 'apps/checkout-api/src/orders/orders.controller.ts:140-145',
        evidenceCode: `@Get('orders')
async findOrder(@Query('id') orderId: string) {
  // Line 142 [CWE-89]: unsanitized interpolation into raw SQL
  const sql = \`SELECT * FROM orders WHERE id = '\${orderId}'\`;
  return this.prisma.$queryRawUnsafe(sql);
}`,
      },
    ],
  },
  {
    id: 'storefront-nextjs',
    key: '2',
    service: 'storefront-web',
    summary: 'x-middleware-subrequest bypass (CVE-2025-29927)',
    severity: 'critical',
    mitre: 'T1078 Auth Bypass',
    driftStatus: 'verified',
    remediation: 'Upgrade next from 15.1.2 to 15.2.3 and strip x-middleware-subrequest at Cloudflare/AWS WAF.',
    hops: [
      {
        kind: 'Actor & Edge',
        name: '203.0.113.88 -> app.acme-shop.internal',
        stateLabel: 'Header spoof',
        stateTone: 'critical',
        meta: 'POST /api/v1/orders with x-middleware-subrequest',
        detail: 'Built-in Sigma rule 23_nextjs_middleware_bypass_and_ssrf fired on spoofed internal subrequest header hitting admin routes.',
        lang: 'siql',
        evidenceTitle: 'SiQL hunt query',
        evidenceCode: `logs | where service == "storefront-web"
     | search "x-middleware-subrequest"
     | stats count() by attrs.src_ip, attrs.http.route`,
      },
      {
        kind: 'Runtime',
        name: 'storefront-web (ecs-task-4a90b1)',
        stateLabel: 'VERIFIED',
        stateTone: 'ok',
        meta: 'Digest sha256:4a90b1c2... matches main CI scan',
        detail: 'Image digest matches the latest CI build, proving the vulnerability shipped directly from main rather than container drift.',
        lang: 'bash',
        evidenceTitle: 'Container provenance',
        evidenceCode: `service=storefront-web env=prod drift=verified
commit=7f31a92c4019 repo=acme/commerce-mono
digest=sha256:4a90b1c2d3e4f5061728394a5b6c7d8e`,
      },
      {
        kind: 'DAST proof',
        name: 'Nuclei cve-2025-29927',
        stateLabel: 'Exploitable',
        stateTone: 'critical',
        meta: 'POST https://app.acme-shop.internal/api/v1/orders',
        detail: 'Active Nuclei template confirmed middleware bypass in production, prioritizing it above unreached CVEs.',
        lang: 'json',
        evidenceTitle: 'Nuclei live verification result',
        evidenceCode: `{
  "template-id": "cve-2025-29927-nextjs-bypass",
  "severity": "critical",
  "cvss": 9.1,
  "matched-at": "POST https://app.acme-shop.internal/api/v1/orders"
}`,
      },
      {
        kind: 'Dependency',
        name: 'pnpm-lock.yaml (next@15.1.2)',
        stateLabel: 'CVE-2025-29927',
        stateTone: 'critical',
        meta: 'Trivy SCA · CWE-285 · Fix next@15.2.3',
        detail: 'Trivy lockfile scan linked CVE-2025-29927 to storefront-web via repo-to-service mapping on acme/commerce-mono.',
        lang: 'yaml',
        evidenceTitle: 'Trivy lockfile finding',
        evidenceCode: `target: apps/storefront-web/pnpm-lock.yaml
package: pkg:npm/next@15.1.2
fixed_version: 15.2.3
vulnerability_id: CVE-2025-29927
cwe: CWE-285`,
      },
    ],
  },
  {
    id: 'orders-egress',
    key: '3',
    service: 'orders-db',
    summary: 'First-seen egress anomaly + redacted live Stripe key',
    severity: 'high',
    mitre: 'T1041 Exfiltration',
    driftStatus: 'drifted',
    remediation: 'Rotate Stripe secret, revoke anomalous egress destination, and remove .env.production from repository history.',
    hops: [
      {
        kind: 'Actor & API',
        name: '192.0.2.19 -> checkout-api',
        stateLabel: 'Bulk export',
        stateTone: 'warn',
        meta: 'Sigma 18_database_mass_row_export.yml',
        detail: 'Single session triggered bulk customer and invoice reads followed by a 3.8 sigma outbound byte spike.',
        lang: 'siql',
        evidenceTitle: 'Correlated anomaly query',
        evidenceCode: `signals | where rule_id == "siembox-builtin-018-db-mass-row-export" or rule_id == "siembox-anomaly-egress-first-seen"
        | sort by timestamp desc | limit 20`,
      },
      {
        kind: 'Behavioral radar',
        name: 'exfil-sink.example:443',
        stateLabel: 'First-seen egress',
        stateTone: 'critical',
        meta: 'Baseline only allows api.stripe.com (DigiCert Global G2)',
        detail: 'Behavioral anomaly radar flagged an untrusted destination host and unexpected TLS CA issuer outside warmed baselines.',
        lang: 'json',
        evidenceTitle: 'Behavioral baseline diff',
        evidenceCode: `{
  "scope_key": "checkout-api",
  "anomaly": "first_seen_egress_and_tls_ca",
  "destination": "exfil-sink.example:443",
  "trusted_baseline": ["api.stripe.com|CN=DigiCert Global G2"]
}`,
      },
      {
        kind: 'Datastore',
        name: 'orders-db (PostgreSQL 16)',
        stateLabel: '48k rows read',
        stateTone: 'warn',
        meta: 'z_score=4.1 on bytes_out (min_samples=20)',
        detail: 'Welford streaming anomaly detector alerted on outbound row volume without polling external query logs.',
        lang: 'yaml',
        evidenceTitle: 'Streaming anomaly rule',
        evidenceCode: `correlation:
  type: anomaly
  group_by: [service]
  metric_field: bytes_out
  z_score: 3.5
  min_samples: 20`,
      },
      {
        kind: 'Secret finding',
        name: 'checkout-api/.env.production:12',
        stateLabel: 'Gitleaks secret',
        stateTone: 'critical',
        meta: 'Server-side redacted before SQLite persistence',
        detail: 'Gitleaks detected a committed production key; Siembox redacted the secret before storing the dossier snippet.',
        lang: 'bash',
        evidenceTitle: 'apps/checkout-api/.env.production:12 (redacted)',
        evidenceCode: `file=apps/checkout-api/.env.production line=12
rule=stripe-live-secret-env-prod entropy=4.65
match="STRIPE_LIVE_SECRET_KEY=[REDACTED_STRIPE_KEY]"`,
      },
    ],
  },
];

interface BenchmarkRow {
  subsystem: string;
  before: string;
  after: string;
  speedup: string;
  speedupFactor: number;
  allocDelta: string;
}

// Exact verified Wave 1 v1.6.1 -> v2.0.0 go test -bench measurements.
const V2_BENCHMARKS: BenchmarkRow[] = [
  {
    subsystem: 'Posture Fleet (20 services)',
    before: '11.15 ms',
    after: '6.74 µs',
    speedup: '1,654x',
    speedupFactor: 1654,
    allocDelta: '-99.9% allocs',
  },
  {
    subsystem: 'HotRing Trace Lookup',
    before: '2.22 ms',
    after: '14.1 µs',
    speedup: '158x',
    speedupFactor: 158,
    allocDelta: '-99.1% allocs',
  },
  {
    subsystem: 'SIEM Rule Engine (benign hot path)',
    before: '6.83 ms',
    after: '125 µs',
    speedup: '55x',
    speedupFactor: 55,
    allocDelta: '1 alloc',
  },
  {
    subsystem: 'SQLite Concurrent R/W Metadata',
    before: '108.6 µs',
    after: '4.22 µs',
    speedup: '26x',
    speedupFactor: 26,
    allocDelta: '-99.4% allocs',
  },
  {
    subsystem: 'SiQL Aggregation (50k rows)',
    before: '96.9 ms',
    after: '3.86 ms',
    speedup: '25x',
    speedupFactor: 25,
    allocDelta: '-99.2% allocs',
  },
  {
    subsystem: 'Token-Pruned Parquet Scan',
    before: '8.53 ms',
    after: '813 µs',
    speedup: '10.5x',
    speedupFactor: 10.5,
    allocDelta: '-99.6% allocs',
  },
  {
    subsystem: 'End-to-End Coordinator Ingest',
    before: '2.33 ms',
    after: '389 µs',
    speedup: '6.0x',
    speedupFactor: 6.0,
    allocDelta: '-65% allocs',
  },
];

interface McpTab {
  id: string;
  label: string;
  title: string;
  lang: 'json' | 'bash' | 'siql';
  code: string;
}

const MCP_TABS: McpTab[] = [
  {
    id: 'triage',
    label: 'Story triage',
    title: 'POST /mcp · siembox_triage_story',
    lang: 'json',
    code: `// Request (Authorization: Bearer sbx_agt_secops_triage)
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "siembox_triage_story",
    "arguments": {
      "story_id": "story_checkout_sqli_drift",
      "status": "investigating",
      "note": "Confirmed CWE-89 on orders.controller.ts:142 and drifted digest sha256:deadbeef."
    }
  }
}

// Response (automatically appended to SHA-256 hash-chained audit_logs)
{
  "result": {
    "story_id": "story_checkout_sqli_drift",
    "status": "investigating",
    "audit_seq": 417,
    "entry_hash": "9f8c21a4e73b0d55a6e19b4c..."
  }
}`,
  },
  {
    id: 'cleanup',
    label: 'Dry-run cleanup',
    title: 'POST /mcp · siembox_run_cleanup (2-step confirm_token)',
    lang: 'json',
    code: `// Step 1: Dry run computes exact expired Parquet segments & issues 5m token
{
  "jsonrpc": "2.0",
  "id": 12,
  "method": "tools/call",
  "params": { "name": "siembox_run_cleanup", "arguments": { "dry_run": true } }
}

// Dry-run response (audit_logs is NEVER pruned)
{
  "expired_segments": 18,
  "reclaimable_bytes": 148910080,
  "confirm_token": "sbx_cfm_9a2f7c14e8b031d9",
  "expires_in_sec": 300
}

// Step 2: Execute with single-use token bound to tenant + actor + plan hash
{
  "jsonrpc": "2.0",
  "id": 13,
  "method": "tools/call",
  "params": {
    "name": "siembox_run_cleanup",
    "arguments": { "dry_run": false, "confirm_token": "sbx_cfm_9a2f7c14e8b031d9" }
  }
}`,
  },
  {
    id: 'config',
    label: 'siembox mcp config',
    title: 'Claude Code, Cursor, Codex & Gemini (.mcp.json)',
    lang: 'json',
    code: `{
  "mcpServers": {
    "siembox": {
      "command": "siembox",
      "args": [
        "mcp",
        "--url",
        "https://app.siembox.com",
        "--token",
        "\${SIEMBOX_AGENT_KEY}"
      ]
    }
  }
}`,
  },
  {
    id: 'audit',
    label: 'SHA-256 audit chain',
    title: 'GET /api/v1/admin/audit/verify + SiQL audit query',
    lang: 'bash',
    code: `# Verify unbroken SHA-256 chain from genesis seq=1
curl -fsS https://app.siembox.com/api/v1/admin/audit/verify \\
  -H "Authorization: Bearer $SIEMBOX_ADMIN_TOKEN"
# -> {"valid":true,"checked_entries":418,"broken_at_seq":0}

# Query every agent action in SiQL (owner/admin/analyst only; 403 for viewer/operator)
siembox query 'audit | where actor_type == "agent" | sort by seq desc | limit 5' --format table
# SEQ  ACTOR                ACTION                     STATUS  ENTRY_HASH
# 418  agent:ops-cleaner    mcp.siembox_run_cleanup    ok      4e1b90f2c8d1...
# 417  agent:secops-triage  mcp.siembox_triage_story   ok      9f8c21a4e73b...`,
  },
];

const QUICKSTART_TABS: Record<string, { label: string; lang: 'bash' | 'yaml'; code: string }> = {
  binary: {
    label: 'Static binary',
    lang: 'bash',
    code: `git clone https://github.com/phr3nzy/siembox.git && cd siembox
make build

./bin/siemboxd \\
  --data-dir ./data \\
  --listen-addr 127.0.0.1:8080 \\
  --grpc-addr 127.0.0.1:4317 \\
  --metrics-addr 127.0.0.1:9090 \\
  --single-org \\
  --demo-workspace`,
  },
  s3r2: {
    label: 'S3 / R2 + K2',
    lang: 'bash',
    code: `# Cold Zstd Parquet on Cloudflare R2 ($0 egress) + 256 KiB aligned LRU Range Cache (1 GiB default cap)
export SIEMBOX_STORAGE_BACKEND="r2"
export SIEMBOX_S3_ENDPOINT="https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
export SIEMBOX_S3_REGION="auto"
export SIEMBOX_S3_BUCKET="siembox-cold-prod"
export SIEMBOX_S3_ACCESS_KEY="<R2_ACCESS_KEY_ID>"
export SIEMBOX_S3_SECRET_KEY="<R2_SECRET_ACCESS_KEY>"

# Optional Cloudflare K2 Streams durable log consumer & signal mirror
export SIEMBOX_K2_STREAM_ID="<K2_STREAM_ID>"
export SIEMBOX_K2_TOKEN="<CLOUDFLARE_K2_TOKEN>"
export SIEMBOX_K2_CONSUME_ENABLED="true"`,
  },
  docker: {
    label: 'Docker Compose',
    lang: 'yaml',
    code: `services:
  siemboxd:
    image: ghcr.io/phr3nzy/siembox:latest
    command: ["--data-dir=/data", "--listen-addr=:8080", "--grpc-addr=:4317", "--single-org"]
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:4317:4317"
    volumes:
      - siembox-data:/data
    restart: unless-stopped

volumes:
  siembox-data:`,
  },
  cloudflare: {
    label: 'Cloudflare Tunnel',
    lang: 'bash',
    code: `# Route app.siembox.com and ingest.siembox.com with zero open inbound ports
export CF_TUNNEL_ID="<YOUR_TUNNEL_ID>"
./deploy/cloudflare/configure-tunnel.sh --apply

# Install hardened systemd unit
sudo bash ./deploy/systemd/install.sh`,
  },
};

const MENU_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>`;
const CLOSE_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

function formatUSD(amount: number): string {
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: 0,
  }).format(Math.round(amount));
}

function formatNumber(n: number): string {
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(Math.round(n));
}

async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback in restricted/non-secure contexts.
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const selector =
    'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';
  return Array.from(container.querySelectorAll<HTMLElement>(selector)).filter(
    (el) => !el.hasAttribute('hidden') && el.closest('[hidden]') === null && el.offsetParent !== null
  );
}

function trapFocus(container: HTMLElement, e: KeyboardEvent): void {
  if (e.key !== 'Tab') return;
  const focusables = getFocusableElements(container);
  if (focusables.length === 0) {
    e.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (e.shiftKey) {
    if (active === first || !container.contains(active)) {
      e.preventDefault();
      last.focus();
    }
  } else if (active === last || !container.contains(active)) {
    e.preventDefault();
    first.focus();
  }
}

function bindTablistKeyboard(
  tablist: HTMLElement | null,
  onActivate: (btn: HTMLButtonElement) => void
): void {
  if (!tablist) return;
  tablist.addEventListener('keydown', (e: KeyboardEvent) => {
    const tabs = Array.from(tablist.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    if (tabs.length === 0) return;
    const currentIdx = tabs.findIndex((tab) => tab === document.activeElement || tab.getAttribute('aria-selected') === 'true');
    let nextIdx = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextIdx = (currentIdx + 1) % tabs.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = tabs.length - 1;
    }
    if (nextIdx === -1) return;
    e.preventDefault();
    const target = tabs[nextIdx];
    target.focus();
    onActivate(target);
  });
}

function renderSite(): void {
  const root = document.getElementById('site-app');
  if (!root) return;

  let activeScenarioIdx = 0;
  let activeHopIdx = 3;
  let activeMcpId = MCP_TABS[0].id;
  let activeQuickTab = 'binary';

  let dailyGB = 100;
  let retentionDays = 30;
  let compressionRatio = 10;
  let coldBackend: 'r2' | 's3' = 'r2';
  let k2Enabled = false;

  const copyTimers = new Map<string, number>();

  root.innerHTML = `
    <header class="site-header">
      <div class="container site-header-inner">
        <a href="#" class="brand">
          <img src="/siembox-logo.svg" alt="Siembox" class="brand-logo" width="24" height="24" />
          <span>Siembox</span>
        </a>

        <nav class="nav-links" aria-label="Primary">
          <a href="#path-explorer">Path explorer</a>
          <a href="#benchmarks">Benchmarks</a>
          <a href="#cost-estimator">Cost</a>
          <a href="#mcp-audit">AI &amp; MCP</a>
          <a href="#quickstart">Quickstart</a>
          <a href="${cloudflareConfig.vars.DOCS_URL}" target="_blank" rel="noreferrer">Docs ↗</a>
        </nav>

        <div class="header-actions">
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
            GitHub ↗
          </a>
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
            Open live demo
          </a>
          <button type="button" class="btn btn-sm mobile-menu-btn" id="mobile-menu-open" aria-label="Open navigation menu" aria-expanded="false">
            ${MENU_SVG}
          </button>
        </div>
      </div>
    </header>

    <div class="site-drawer-backdrop" id="mobile-drawer-backdrop" data-open="false" aria-hidden="true">
      <div class="site-drawer" id="mobile-drawer" role="dialog" aria-modal="true" aria-label="Navigation menu">
        <div class="drawer-head">
          <span class="brand">
            <img src="/siembox-logo.svg" alt="Siembox" class="brand-logo" width="22" height="22" />
            <span>Siembox</span>
          </span>
          <button type="button" class="btn btn-sm" id="mobile-menu-close" aria-label="Close navigation menu">
            ${CLOSE_SVG}
          </button>
        </div>
        <nav class="drawer-nav" aria-label="Mobile navigation">
          <a class="drawer-link" href="#path-explorer">Path explorer</a>
          <a class="drawer-link" href="#benchmarks">Benchmarks</a>
          <a class="drawer-link" href="#cost-estimator">Cost estimator</a>
          <a class="drawer-link" href="#mcp-audit">AI &amp; MCP</a>
          <a class="drawer-link" href="#quickstart">Quickstart</a>
          <a class="drawer-link" href="${cloudflareConfig.vars.DOCS_URL}" target="_blank" rel="noreferrer">Docs ↗</a>
        </nav>
        <div class="drawer-actions">
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">Open live demo</a>
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">GitHub ↗</a>
        </div>
      </div>
    </div>

    <main>
      <section class="hero">
        <div class="container">
          <h1>Trace live attacks from edge to source line in one 26 MiB binary.</h1>
          <p class="hero-lead">
            Siembox unifies OTLP telemetry, 7-pillar Posture, streaming Sigma SIEM, and a governed MCP server in a single static Go binary with zero cluster tax.
          </p>

          <div class="hero-actions">
            <a class="btn btn-primary btn-lg" href="${cloudflareConfig.vars.CONSOLE_URL}">
              Open live demo
            </a>
            <a class="btn btn-lg" href="${cloudflareConfig.vars.DOCS_URL}" target="_blank" rel="noreferrer">
              Read docs ↗
            </a>
            <a class="btn btn-lg" href="#quickstart">
              Quickstart
            </a>
            <a class="btn btn-lg" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
              github.com/phr3nzy/siembox ↗
            </a>
          </div>

          <div class="proof-ledger" aria-label="Verified ${SIEMBOX_VERSION} engineering specifications">
            <div class="proof-primary">
              <div class="proof-primary-val">1,654x</div>
              <div class="proof-primary-lbl">Posture fleet build (<code>11.15 ms</code> to <code>6.74 µs</code> in v2.x)</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">26 MiB</div>
              <div class="proof-lbl">Static <code>CGO_ENABLED=0</code> binary, zero external DB</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">125 µs</div>
              <div class="proof-lbl">Benign SIEM evaluation (55x faster, 1 alloc)</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">13 MCP tools</div>
              <div class="proof-lbl">Scoped <code>sbx_agt_</code> keys + SHA-256 audit chain</div>
            </div>
          </div>
        </div>
      </section>

      <section id="path-explorer" class="section">
        <div class="container">
          <div class="section-head">
            <h2>Code-to-runtime path explorer</h2>
            <p class="section-sub">
              Follow active traffic from edge WAF alerts through runtime container drift to the offending source line.
            </p>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="tab-bar" role="tablist" aria-label="Attack scenarios" id="scenario-tablist">
                ${ATTACK_SCENARIOS.map(
                  (sc, idx) => `
                  <button
                    type="button"
                    role="tab"
                    id="scenario-tab-${idx}"
                    aria-controls="scenario-tabpanel"
                    aria-selected="${idx === activeScenarioIdx}"
                    tabindex="${idx === activeScenarioIdx ? 0 : -1}"
                    class="tab-btn scenario-tab"
                    data-scenario-idx="${idx}"
                  >
                    <span>${escapeHtml(sc.service)}</span>
                    <kbd class="kbd">${sc.key}</kbd>
                  </button>
                `
                ).join('')}
              </div>
              <span class="mono path-meta" id="path-mitre"></span>
            </div>

            <div class="panel-body path-body" id="scenario-tabpanel" role="tabpanel" aria-labelledby="scenario-tab-${activeScenarioIdx}">
              <div class="path-summary-bar">
                <span class="path-summary-text" id="path-summary"></span>
                <span class="state-pill" id="path-drift-pill"></span>
              </div>

              <div class="hop-grid" id="hop-grid" role="tablist" aria-label="Attack path hops"></div>

              <div class="inspector-card" id="hop-tabpanel" role="tabpanel" aria-labelledby="hop-tab-${activeHopIdx}">
                <div class="inspector-head">
                  <div>
                    <div class="inspector-title" id="hop-detail-title"></div>
                    <div class="inspector-meta mono" id="hop-detail-meta"></div>
                  </div>
                  <span class="state-pill" id="hop-detail-state"></span>
                </div>
                <p class="inspector-desc" id="hop-detail-desc"></p>
                <div class="code-frame">
                  <div class="code-frame-head">
                    <span class="mono" id="hop-evidence-title"></span>
                    <button type="button" class="btn btn-sm" data-copy-slot="path-evidence">Copy</button>
                  </div>
                  <pre class="code-block code-block-flush" id="hop-evidence-code"></pre>
                </div>
                <div class="remediation-bar">
                  <span class="remediation-label">Remediation</span>
                  <span class="remediation-text" id="path-remediation"></span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="benchmarks" class="section">
        <div class="container">
          <div class="section-head">
            <h2>Measured v2.x performance</h2>
            <p class="section-sub">
              Exact <code>go test -bench</code> deltas comparing v1.6.1 against v2.x across seven hot paths.
            </p>
          </div>

          <div class="bench-layout">
            <div class="bench-hero-card">
              <div class="bench-hero-value">1,654x</div>
              <div class="bench-hero-label">Posture fleet snapshot (20 services)</div>
              <div class="bench-hero-delta mono">11.15 ms -> 6.74 µs · -99.9% allocs</div>
              <p class="bench-hero-note">
                Incremental RED rollups, batched drift SQL, epoch-invalidated singleflight cache, and O(k) HotRing trace indexing.
              </p>
            </div>

            <div class="panel bench-table-panel">
              <div class="table-scroll">
                <table class="bench-table">
                  <thead>
                    <tr>
                      <th>Subsystem</th>
                      <th>v1.6.1</th>
                      <th>v2.x</th>
                      <th>Speedup</th>
                      <th>Alloc delta</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${V2_BENCHMARKS.map((row) => {
                      const pct = Math.max(8, Math.round((Math.log10(row.speedupFactor) / Math.log10(1654)) * 100));
                      return `
                        <tr>
                          <td class="bench-name">${escapeHtml(row.subsystem)}</td>
                          <td class="mono muted-cell">${escapeHtml(row.before)}</td>
                          <td class="mono primary-cell">${escapeHtml(row.after)}</td>
                          <td class="bench-bar-cell">
                            <div class="bench-bar-row">
                              <span class="mono speedup-val">${escapeHtml(row.speedup)}</span>
                              <span class="bench-track" aria-hidden="true">
                                <span class="bench-fill" style="width:${pct}%"></span>
                              </span>
                            </div>
                          </td>
                          <td class="mono alloc-cell">${escapeHtml(row.allocDelta)}</td>
                        </tr>
                      `;
                    }).join('')}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="cost-estimator" class="section">
        <div class="container">
          <div class="section-head">
            <h2>Monthly S3, R2 &amp; K2 cost estimator</h2>
            <p class="section-sub">
              Estimate self-hosted cold Zstd Parquet storage with a 256 KiB aligned LRU Range Cache against legacy SaaS SIEM and APM list pricing.
            </p>
          </div>

          <div class="cost-grid">
            <div class="panel">
              <div class="panel-head">
                <span class="panel-title">Workload inputs</span>
                <div class="tab-bar" role="tablist" aria-label="Cold storage backend" id="backend-tablist">
                  <button type="button" role="tab" id="backend-tab-r2" aria-controls="cost-output-panel" aria-selected="true" tabindex="0" class="tab-btn" data-backend="r2">Cloudflare R2 ($0 egress)</button>
                  <button type="button" role="tab" id="backend-tab-s3" aria-controls="cost-output-panel" aria-selected="false" tabindex="-1" class="tab-btn" data-backend="s3">AWS S3</button>
                </div>
              </div>
              <div class="panel-body cost-controls">
                <div class="slider-field">
                  <div class="slider-label-row">
                    <label for="cost-daily-gb">Daily raw ingest</label>
                    <span class="mono slider-val" id="cost-daily-gb-val">100 GB/day</span>
                  </div>
                  <input id="cost-daily-gb" class="range-input" type="range" min="10" max="1000" step="10" value="100" />
                </div>

                <div class="slider-field">
                  <div class="slider-label-row">
                    <label for="cost-retention">Retention window</label>
                    <span class="mono slider-val" id="cost-retention-val">30 days</span>
                  </div>
                  <input id="cost-retention" class="range-input" type="range" min="7" max="365" step="1" value="30" />
                </div>

                <div class="slider-field">
                  <div class="slider-label-row">
                    <label for="cost-compression">Zstd Parquet compression ratio</label>
                    <span class="mono slider-val" id="cost-compression-val">10x</span>
                  </div>
                  <input id="cost-compression" class="range-input" type="range" min="6" max="14" step="1" value="10" />
                </div>

                <label class="checkbox-row" for="cost-k2-toggle">
                  <input id="cost-k2-toggle" type="checkbox" />
                  <span>Include Cloudflare K2 Streams durable ingest buffer</span>
                </label>
              </div>
            </div>

            <div class="panel cost-output-panel" id="cost-output-panel" role="tabpanel" aria-labelledby="backend-tab-r2">
              <div class="cost-headline-row">
                <div>
                  <div class="cost-kicker">Siembox monthly estimate</div>
                  <div class="cost-primary-num mono" id="cost-siembox-total">$45</div>
                </div>
                <div class="cost-compare-box">
                  <div class="cost-kicker">Legacy SaaS SIEM + APM</div>
                  <div class="cost-saas-num mono" id="cost-saas-total">$12,600</div>
                </div>
              </div>

              <div class="cost-savings-strip">
                <span>Estimated annual savings</span>
                <strong class="mono" id="cost-annual-savings">$150,660 / yr</strong>
              </div>

              <div class="cost-breakdown" id="cost-breakdown"></div>

              <p class="cost-footnote">
                Rates modeled: R2 $0.015/GB-mo ($0 egress), S3 Standard $0.023/GB-mo + 15% monthly range-scan egress at $0.09/GB, K2 $0.03/GB ingested, SaaS baseline $2.50/GB ingest + $1.70/GB per 30d retention.
              </p>
            </div>
          </div>
        </div>
      </section>

      <section id="mcp-audit" class="section">
        <div class="container">
          <div class="section-head">
            <h2>MCP AI agents &amp; hash-chained audit trail</h2>
            <p class="section-sub">
              Expose 13 permission-gated tools over Streamable HTTP (<code>/mcp</code>) or <code>siembox mcp</code> stdio with scoped <code>sbx_agt_</code> keys and forever append-only SHA-256 audit verification.
            </p>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="tab-bar" role="tablist" aria-label="MCP and audit examples" id="mcp-tablist">
                ${MCP_TABS.map(
                  (t) => `
                  <button
                    type="button"
                    role="tab"
                    id="mcp-tab-${t.id}"
                    aria-controls="mcp-tabpanel"
                    aria-selected="${t.id === activeMcpId}"
                    tabindex="${t.id === activeMcpId ? 0 : -1}"
                    class="tab-btn"
                    data-mcp-tab="${t.id}"
                  >
                    ${escapeHtml(t.label)}
                  </button>
                `
                ).join('')}
              </div>
              <button type="button" class="btn btn-sm" data-copy-slot="mcp">Copy</button>
            </div>
            <div class="panel-body mcp-body" id="mcp-tabpanel" role="tabpanel" aria-labelledby="mcp-tab-${activeMcpId}">
              <div class="mono mcp-subtitle" id="mcp-code-title"></div>
              <pre class="code-block" id="mcp-code"></pre>
              <div class="mcp-facts">
                <div class="mcp-fact">
                  <span class="mcp-fact-k">Key confinement</span>
                  <span class="mcp-fact-v"><code>sbx_agt_</code> confined to <code>/mcp</code> (<code>403</code> on <code>/api/v1/*</code>)</span>
                </div>
                <div class="mcp-fact">
                  <span class="mcp-fact-k">Safety gate</span>
                  <span class="mcp-fact-v">5m single-use <code>confirm_token</code> on <code>siembox_run_cleanup</code></span>
                </div>
                <div class="mcp-fact">
                  <span class="mcp-fact-k">Audit guarantee</span>
                  <span class="mcp-fact-v">Unpruned SHA-256 chain verified from genesis <code>seq=1</code></span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="capabilities" class="section">
        <div class="container capabilities-stack">
          <div class="section-head" style="margin-bottom:0;">
            <h2>Built for production SRE and SecOps teams</h2>
          </div>

          <div class="cap-grid">
            <div class="cap-cell">
              <h3>Posture &amp; 7-pillar scans</h3>
              <p>
                Reconcile SARIF, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, ZAP, Prowler, ASFF, and Docker Scout against running container digests and Service &amp; Threat Map topology.
              </p>
            </div>
            <div class="cap-cell">
              <h3>Tiered S3, R2 &amp; K2 storage</h3>
              <p>
                Switch live from local disk to AWS S3 or Cloudflare R2 with zero downtime, 256 KiB aligned LRU Range caching, and optional Cloudflare K2 Streams durable consumption.
              </p>
            </div>
            <div class="cap-cell">
              <h3>Native GitHub, GitLab, AWS &amp; Cloudflare</h3>
              <p>
                Auto-discover repos, ECS services, RDS instances, WAFv2 WebACLs, R2 buckets, and K2 Streams, then bind codebases directly to runtime services.
              </p>
            </div>
            <div class="cap-cell">
              <h3>5-role RBAC &amp; AES-256-GCM vault</h3>
              <p>
                Enforce owner, admin, operator, analyst, and viewer roles, encrypt stored secrets with <code>SIEMBOX_ENCRYPTION_KEY</code> or <code>master.key</code>, and scrape Prometheus on <code>--metrics-addr</code>.
              </p>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <span class="panel-title">Platform comparison</span>
            </div>
            <div class="table-scroll">
              <table class="cmp-table">
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Siembox ${SIEMBOX_VERSION}</th>
                    <th>OpenObserve</th>
                    <th>Datadog + Cloud SIEM</th>
                    <th>Elastic / Wazuh</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Runtime footprint</td>
                    <td class="cmp-highlight">Single 26 MiB Go binary</td>
                    <td>Single Rust binary</td>
                    <td>Managed SaaS</td>
                    <td>Multi-node JVM cluster</td>
                  </tr>
                  <tr>
                    <td>Posture: Service &amp; Threat Map + Asset Inspector</td>
                    <td class="cmp-highlight">Built-in (7 pillars + drift)</td>
                    <td>Not included</td>
                    <td>Separate AppSec + CSM SKUs</td>
                    <td>External integrations</td>
                  </tr>
                  <tr>
                    <td>Cold storage &amp; durable streams</td>
                    <td class="cmp-highlight">Local / S3 / R2 LRU + K2 Streams</td>
                    <td>S3 object storage</td>
                    <td>Metered SaaS retention</td>
                    <td>Stateful disk + snapshots</td>
                  </tr>
                  <tr>
                    <td>AI-agent MCP server &amp; audit chain</td>
                    <td class="cmp-highlight">Native /mcp + 13 tools + SHA-256</td>
                    <td>Not included</td>
                    <td>Proprietary copilot</td>
                    <td>External MCP bridge</td>
                  </tr>
                  <tr>
                    <td>Governance &amp; self-metrics</td>
                    <td class="cmp-highlight">5-role RBAC + AES-256-GCM + /metrics</td>
                    <td>RBAC in Enterprise</td>
                    <td>Enterprise tiers</td>
                    <td>Paid Platinum tier</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <section id="quickstart" class="section">
        <div class="container">
          <div class="section-head">
            <h2>Quickstart</h2>
            <p class="section-sub">
              Start locally in under two minutes or read the full deployment and operations manuals at
              <a class="inline-link" href="${cloudflareConfig.vars.DOCS_URL}" target="_blank" rel="noreferrer">docs.siembox.com ↗</a>.
            </p>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="tab-bar" role="tablist" aria-label="Deployment methods" id="quickstart-tablist">
                ${Object.entries(QUICKSTART_TABS)
                  .map(
                    ([key, item]) => `
                  <button
                    type="button"
                    role="tab"
                    id="quick-tab-${key}"
                    aria-controls="quick-tabpanel"
                    aria-selected="${key === activeQuickTab}"
                    tabindex="${key === activeQuickTab ? 0 : -1}"
                    class="tab-btn"
                    data-quick-tab="${key}"
                  >
                    ${escapeHtml(item.label)}
                  </button>
                `
                  )
                  .join('')}
              </div>
              <button type="button" class="btn btn-sm" data-copy-slot="quickstart">Copy</button>
            </div>
            <div class="panel-body" id="quick-tabpanel" role="tabpanel" aria-labelledby="quick-tab-${activeQuickTab}">
              <pre id="quickstart-code" class="code-block"></pre>
            </div>
          </div>
        </div>
      </section>
    </main>

    <footer class="site-footer">
      <div class="container site-footer-inner">
        <div class="footer-brand">
          <img src="/siembox-logo.svg" alt="Siembox" class="brand-logo" width="22" height="22" />
          <span class="footer-meta">Siembox ${SIEMBOX_VERSION} · Apache-2.0</span>
        </div>
        <div class="footer-actions">
          <a class="btn" href="${cloudflareConfig.vars.DOCS_URL}" target="_blank" rel="noreferrer">Read docs ↗</a>
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">GitHub ↗</a>
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">Open live demo</a>
        </div>
      </div>
    </footer>
  `;

  highlightAll(root);

  // 1. Code-to-Runtime Path Explorer bindings
  const scenarioTablistEl = root.querySelector<HTMLElement>('#scenario-tablist');
  const scenarioTabpanelEl = root.querySelector<HTMLElement>('#scenario-tabpanel');
  const hopTabpanelEl = root.querySelector<HTMLElement>('#hop-tabpanel');
  const scenarioBtns = root.querySelectorAll<HTMLButtonElement>('[data-scenario-idx]');
  const pathMitreEl = root.querySelector<HTMLElement>('#path-mitre')!;
  const pathSummaryEl = root.querySelector<HTMLElement>('#path-summary')!;
  const pathDriftEl = root.querySelector<HTMLElement>('#path-drift-pill')!;
  const hopGridEl = root.querySelector<HTMLElement>('#hop-grid')!;
  const hopTitleEl = root.querySelector<HTMLElement>('#hop-detail-title')!;
  const hopMetaEl = root.querySelector<HTMLElement>('#hop-detail-meta')!;
  const hopStateEl = root.querySelector<HTMLElement>('#hop-detail-state')!;
  const hopDescEl = root.querySelector<HTMLElement>('#hop-detail-desc')!;
  const hopEvTitleEl = root.querySelector<HTMLElement>('#hop-evidence-title')!;
  const hopEvCodeEl = root.querySelector<HTMLElement>('#hop-evidence-code')!;
  const pathRemEl = root.querySelector<HTMLElement>('#path-remediation')!;

  const syncHopDetail = () => {
    const scenario = ATTACK_SCENARIOS[activeScenarioIdx];
    const hop = scenario.hops[activeHopIdx];

    hopGridEl.querySelectorAll<HTMLButtonElement>('[data-hop-idx]').forEach((btn, idx) => {
      const selected = idx === activeHopIdx;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
    });
    hopTabpanelEl?.setAttribute('aria-labelledby', `hop-tab-${activeHopIdx}`);

    hopTitleEl.textContent = `${hop.kind}: ${hop.name}`;
    hopMetaEl.textContent = hop.meta;
    hopStateEl.textContent = hop.stateLabel;
    hopStateEl.className = `state-pill tone-${hop.stateTone}`;
    hopDescEl.textContent = hop.detail;
    hopEvTitleEl.textContent = hop.evidenceTitle;
    hopEvCodeEl.innerHTML = highlight(hop.lang, hop.evidenceCode);
  };

  const syncScenario = (nextIdx: number, hopIdx = 3) => {
    activeScenarioIdx = Math.max(0, Math.min(ATTACK_SCENARIOS.length - 1, nextIdx));
    activeHopIdx = Math.max(0, Math.min(3, hopIdx));
    const sc = ATTACK_SCENARIOS[activeScenarioIdx];

    scenarioBtns.forEach((btn) => {
      const idx = Number(btn.dataset.scenarioIdx ?? 0);
      const selected = idx === activeScenarioIdx;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
    });
    scenarioTabpanelEl?.setAttribute('aria-labelledby', `scenario-tab-${activeScenarioIdx}`);

    pathMitreEl.textContent = sc.mitre;
    pathSummaryEl.textContent = sc.summary;
    pathDriftEl.textContent = sc.driftStatus === 'drifted' ? 'Digest drift detected' : 'Digest verified on main';
    pathDriftEl.className = `state-pill tone-${sc.driftStatus === 'drifted' ? 'critical' : 'ok'}`;
    pathRemEl.textContent = sc.remediation;

    hopGridEl.innerHTML = sc.hops
      .map(
        (hop, idx) => `
      <button
        type="button"
        role="tab"
        id="hop-tab-${idx}"
        aria-controls="hop-tabpanel"
        aria-selected="${idx === activeHopIdx}"
        tabindex="${idx === activeHopIdx ? 0 : -1}"
        class="hop-btn"
        data-hop-idx="${idx}"
      >
        <div class="hop-top">
          <span class="hop-kind">${escapeHtml(hop.kind)}</span>
          <span class="state-pill state-pill-sm tone-${hop.stateTone}">${escapeHtml(hop.stateLabel)}</span>
        </div>
        <div class="hop-name">${escapeHtml(hop.name)}</div>
        <div class="hop-meta mono">${escapeHtml(hop.meta)}</div>
      </button>
    `
      )
      .join('');

    hopGridEl.querySelectorAll<HTMLButtonElement>('[data-hop-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeHopIdx = Number(btn.dataset.hopIdx ?? 0);
        syncHopDetail();
      });
    });

    syncHopDetail();
  };

  scenarioBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      syncScenario(Number(btn.dataset.scenarioIdx ?? 0));
    });
  });

  bindTablistKeyboard(scenarioTablistEl, (btn) => {
    syncScenario(Number(btn.dataset.scenarioIdx ?? 0));
  });
  bindTablistKeyboard(hopGridEl, (btn) => {
    activeHopIdx = Number(btn.dataset.hopIdx ?? 0);
    syncHopDetail();
  });

  // 2. S3 / R2 / K2 Cost Estimator bindings
  const dailyInput = root.querySelector<HTMLInputElement>('#cost-daily-gb')!;
  const retentionInput = root.querySelector<HTMLInputElement>('#cost-retention')!;
  const compressionInput = root.querySelector<HTMLInputElement>('#cost-compression')!;
  const k2Checkbox = root.querySelector<HTMLInputElement>('#cost-k2-toggle')!;
  const backendTablistEl = root.querySelector<HTMLElement>('#backend-tablist');
  const costOutputPanelEl = root.querySelector<HTMLElement>('#cost-output-panel');
  const backendBtns = root.querySelectorAll<HTMLButtonElement>('[data-backend]');

  const dailyValEl = root.querySelector<HTMLElement>('#cost-daily-gb-val')!;
  const retentionValEl = root.querySelector<HTMLElement>('#cost-retention-val')!;
  const compressionValEl = root.querySelector<HTMLElement>('#cost-compression-val')!;
  const siemboxTotalEl = root.querySelector<HTMLElement>('#cost-siembox-total')!;
  const saasTotalEl = root.querySelector<HTMLElement>('#cost-saas-total')!;
  const annualSavingsEl = root.querySelector<HTMLElement>('#cost-annual-savings')!;
  const breakdownEl = root.querySelector<HTMLElement>('#cost-breakdown')!;

  const syncCostEstimator = () => {
    dailyGB = Number(dailyInput.value);
    retentionDays = Number(retentionInput.value);
    compressionRatio = Number(compressionInput.value);
    k2Enabled = k2Checkbox.checked;

    dailyValEl.textContent = `${formatNumber(dailyGB)} GB/day`;
    retentionValEl.textContent = `${retentionDays} days`;
    compressionValEl.textContent = `${compressionRatio}x`;

    backendBtns.forEach((btn) => {
      const selected = btn.dataset.backend === coldBackend;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
    });
    costOutputPanelEl?.setAttribute('aria-labelledby', `backend-tab-${coldBackend}`);

    const monthlyRawGB = dailyGB * 30;
    const retainedRawGB = dailyGB * retentionDays;
    const compressedColdGB = retainedRawGB / compressionRatio;

    const computeMonthly = dailyGB <= 100 ? 24 : dailyGB <= 400 ? 48 : 96;
    const storageRate = coldBackend === 'r2' ? 0.015 : 0.023;
    const coldStorageMonthly = compressedColdGB * storageRate;
    const egressMonthly = coldBackend === 'r2' ? 0 : compressedColdGB * 0.15 * 0.09;
    const k2Monthly = k2Enabled ? monthlyRawGB * 0.03 : 0;

    const siemboxMonthly = computeMonthly + coldStorageMonthly + egressMonthly + k2Monthly;

    // Legacy SaaS reference: $2.50/GB ingest + $1.70/GB per 30-day retention block
    const saasMonthly = monthlyRawGB * 2.5 + monthlyRawGB * 1.7 * (retentionDays / 30);
    const annualSavings = Math.max(0, (saasMonthly - siemboxMonthly) * 12);

    siemboxTotalEl.textContent = `${formatUSD(siemboxMonthly)} / mo`;
    saasTotalEl.textContent = `${formatUSD(saasMonthly)} / mo`;
    annualSavingsEl.textContent = `${formatUSD(annualSavings)} / yr`;

    breakdownEl.innerHTML = `
      <div class="cost-row">
        <span>Single-node VM (<code>siemboxd</code> + LRU cache)</span>
        <span class="mono">${formatUSD(computeMonthly)}</span>
      </div>
      <div class="cost-row">
        <span>${coldBackend === 'r2' ? 'Cloudflare R2' : 'AWS S3'} cold Parquet (${formatNumber(compressedColdGB)} GB stored)</span>
        <span class="mono">${formatUSD(coldStorageMonthly)}</span>
      </div>
      <div class="cost-row">
        <span>Cold query egress (${coldBackend === 'r2' ? 'R2 $0 egress' : '15% Range scan est.'})</span>
        <span class="mono">${formatUSD(egressMonthly)}</span>
      </div>
      <div class="cost-row">
        <span>Cloudflare K2 Streams (${k2Enabled ? `${formatNumber(monthlyRawGB)} GB/mo` : 'disabled'})</span>
        <span class="mono">${formatUSD(k2Monthly)}</span>
      </div>
    `;
  };

  dailyInput.addEventListener('input', syncCostEstimator);
  retentionInput.addEventListener('input', syncCostEstimator);
  compressionInput.addEventListener('input', syncCostEstimator);
  k2Checkbox.addEventListener('change', syncCostEstimator);
  backendBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      coldBackend = btn.dataset.backend === 's3' ? 's3' : 'r2';
      syncCostEstimator();
    });
  });
  bindTablistKeyboard(backendTablistEl, (btn) => {
    coldBackend = btn.dataset.backend === 's3' ? 's3' : 'r2';
    syncCostEstimator();
  });

  // 3. MCP AI-Agent & Audit Terminal Preview bindings
  const mcpTablistEl = root.querySelector<HTMLElement>('#mcp-tablist');
  const mcpTabpanelEl = root.querySelector<HTMLElement>('#mcp-tabpanel');
  const mcpTabBtns = root.querySelectorAll<HTMLButtonElement>('[data-mcp-tab]');
  const mcpTitleEl = root.querySelector<HTMLElement>('#mcp-code-title')!;
  const mcpCodeEl = root.querySelector<HTMLElement>('#mcp-code')!;

  const syncMcpTab = (id: string) => {
    const found = MCP_TABS.find((t) => t.id === id) ?? MCP_TABS[0];
    activeMcpId = found.id;
    mcpTabBtns.forEach((btn) => {
      const selected = btn.dataset.mcpTab === found.id;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
    });
    mcpTabpanelEl?.setAttribute('aria-labelledby', `mcp-tab-${found.id}`);
    mcpTitleEl.textContent = found.title;
    mcpCodeEl.innerHTML = highlight(found.lang, found.code);
  };

  mcpTabBtns.forEach((btn) => {
    btn.addEventListener('click', () => syncMcpTab(btn.dataset.mcpTab ?? MCP_TABS[0].id));
  });
  bindTablistKeyboard(mcpTablistEl, (btn) => {
    syncMcpTab(btn.dataset.mcpTab ?? MCP_TABS[0].id);
  });

  // 4. Quickstart tabs
  const quickTablistEl = root.querySelector<HTMLElement>('#quickstart-tablist');
  const quickTabpanelEl = root.querySelector<HTMLElement>('#quick-tabpanel');
  const quickTabs = root.querySelectorAll<HTMLButtonElement>('[data-quick-tab]');
  const quickCode = root.querySelector<HTMLElement>('#quickstart-code')!;

  const syncQuickTab = (key: string) => {
    if (!QUICKSTART_TABS[key]) return;
    activeQuickTab = key;
    const item = QUICKSTART_TABS[key];
    quickTabs.forEach((btn) => {
      const selected = btn.dataset.quickTab === key;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
    });
    quickTabpanelEl?.setAttribute('aria-labelledby', `quick-tab-${key}`);
    quickCode.innerHTML = highlight(item.lang, item.code);
  };

  quickTabs.forEach((btn) => {
    btn.addEventListener('click', () => syncQuickTab(btn.dataset.quickTab ?? 'binary'));
  });
  bindTablistKeyboard(quickTablistEl, (btn) => {
    syncQuickTab(btn.dataset.quickTab ?? 'binary');
  });

  // Copy handler
  root.querySelectorAll<HTMLButtonElement>('[data-copy-slot]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slot = btn.dataset.copySlot ?? '';
      let text = '';
      if (slot === 'quickstart') {
        text = QUICKSTART_TABS[activeQuickTab].code;
      } else if (slot === 'mcp') {
        text = (MCP_TABS.find((t) => t.id === activeMcpId) ?? MCP_TABS[0]).code;
      } else if (slot === 'path-evidence') {
        text = ATTACK_SCENARIOS[activeScenarioIdx].hops[activeHopIdx].evidenceCode;
      }

      void copyText(text).then((ok) => {
        btn.textContent = ok ? 'Copied' : 'Copy failed';
        const prev = copyTimers.get(slot);
        if (prev !== undefined) window.clearTimeout(prev);
        copyTimers.set(
          slot,
          window.setTimeout(() => {
            btn.textContent = 'Copy';
            copyTimers.delete(slot);
          }, 1400)
        );
      });
    });
  });

  // Mobile drawer
  const drawerBackdrop = root.querySelector<HTMLElement>('#mobile-drawer-backdrop')!;
  const drawerPanelEl = root.querySelector<HTMLElement>('#mobile-drawer')!;
  const drawerOpenBtn = root.querySelector<HTMLButtonElement>('#mobile-menu-open')!;
  const drawerCloseBtn = root.querySelector<HTMLButtonElement>('#mobile-menu-close')!;
  let drawerPrevFocus: HTMLElement | null = null;

  const setDrawerOpen = (open: boolean, restoreFocus = true) => {
    const wasOpen = drawerBackdrop.dataset.open === 'true';
    if (open && !wasOpen) {
      drawerPrevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    drawerBackdrop.dataset.open = String(open);
    drawerBackdrop.setAttribute('aria-hidden', String(!open));
    drawerOpenBtn.setAttribute('aria-expanded', String(open));
    if (open) {
      void drawerBackdrop.offsetWidth;
      drawerCloseBtn.focus();
    } else if (wasOpen) {
      if (restoreFocus && drawerPrevFocus && document.contains(drawerPrevFocus)) {
        drawerPrevFocus.focus();
      }
      drawerPrevFocus = null;
    }
  };

  drawerPanelEl.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') {
      trapFocus(drawerPanelEl, e);
    }
  });
  drawerOpenBtn.addEventListener('click', () => setDrawerOpen(true));
  drawerCloseBtn.addEventListener('click', () => setDrawerOpen(false));
  drawerBackdrop.addEventListener('click', (e) => {
    if (e.target === drawerBackdrop) setDrawerOpen(false);
  });
  drawerBackdrop.querySelectorAll('a').forEach((a) => {
    a.addEventListener('click', () => setDrawerOpen(false, false));
  });

  // Real wired keyboard shortcuts (1-3 switch Path Explorer scenarios, Escape closes drawer)
  window.addEventListener('keydown', (e: KeyboardEvent) => {
    if (drawerBackdrop.dataset.open === 'true') {
      if (e.key === 'Escape') {
        e.preventDefault();
        setDrawerOpen(false);
      }
      return;
    }
    const t = e.target;
    if (
      t instanceof HTMLElement &&
      (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)
    ) {
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '1' || e.key === '2' || e.key === '3') {
      syncScenario(Number(e.key) - 1);
    }
  });

  syncScenario(activeScenarioIdx, activeHopIdx);
  syncCostEstimator();
  syncMcpTab(activeMcpId);
  syncQuickTab(activeQuickTab);
}

renderSite();
