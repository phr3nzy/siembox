import './styles.css';
import { cloudflareConfig } from '../cloudflare.config';
import { highlight, highlightAll } from './highlight';

interface ArchStage {
  id: string;
  key: string;
  title: string;
  latency: string;
  color: string;
  detail: string;
  lang: 'bash' | 'siql' | 'yaml';
  framing: string;
}

const ARCH_STAGES: ArchStage[] = [
  {
    id: 'ingest',
    key: '1',
    title: 'Ingest edge',
    latency: '< 0.4 ms decode',
    color: '#38bdf8',
    detail:
      'Accepts OpenTelemetry Logs, Traces, and Metrics over HTTP/1.1 and gRPC (/v1/logs, /v1/traces, /v1/metrics), RFC5424/RFC3164/CEF Syslog, and NDJSON. Enforces 16 MiB compressed and decompressed io.LimitReader caps.',
    lang: 'bash',
    framing:
      'POST /v1/logs | /v1/traces | /v1/metrics (gzip | zstd | protobuf | json) -> ingest.Sink',
  },
  {
    id: 'wal',
    key: '2',
    title: 'Binary WAL',
    latency: 'CRC32C append',
    color: '#f59e0b',
    detail:
      'Assigns a monotonic per-tenant uint64 sequence before acknowledgement. Torn trailing frames or bit flips after power loss fail CRC32C verification and truncate cleanly on replay.',
    lang: 'bash',
    framing:
      '# Frame layout: magic "SBWL" + Castagnoli CRC32C + monotonic tenant sequence\n[magic:4 "SBWL"][crc32c:4][seq:8][ts:8][signal:1][tenant_len:2][payload_len:4]',
  },
  {
    id: 'hotring-siem',
    key: '3',
    title: 'HotRing & SIEM',
    latency: '< 5 ms visibility',
    color: '#f43f5e',
    detail:
      'Writes simultaneously to the byte-capped per-tenant HotRing (serving /api/v1/tail and zero-lag SiQL before Parquet flush) and the streaming Sigma correlation engine (50,000-key LRU cap, 24h half-life entity risk, DNS-pinned HMAC-SHA256 webhooks).',
    lang: 'yaml',
    framing:
      'correlation:\n  type: sequence\n  group_by: [trace_id]\n  window: 2m\n  steps: [spans: sel_db_error, logs: sel_shell_egress]',
  },
  {
    id: 'parquet',
    key: '4',
    title: 'Parquet + .sbidx',
    latency: 'Zstd + XXH3 Bloom',
    color: '#10b981',
    detail:
      'Flushes immutable Zstd Parquet segments paired with .sbidx binary sidecars holding XXH3 Bloom filters (trace_id, span_id, service, host, user, src_ip) and token-to-rowGroup bitsets. Background L0-to-L1 compaction runs on local disk or S3/R2.',
    lang: 'siql',
    framing:
      'logs | where trace_id == "4bf92f3577b34da6a3ce929d0e0e4736" and severity == "ERROR" | limit 100',
  },
];

const QUICKSTART_TABS: Record<string, { label: string; lang: 'bash' | 'yaml'; code: string }> = {
  binary: {
    label: 'Static binary',
    lang: 'bash',
    code: `# 1. Build static CGO_ENABLED=0 binaries (siemboxd + siembox CLI)
git clone https://github.com/phr3nzy/siembox.git && cd siembox
make build

# 2. Start OTLP ingest, SiQL engine, Sigma SIEM, and embedded console
./bin/siemboxd \\
  --data-dir ./data \\
  --listen-addr 127.0.0.1:8080 \\
  --grpc-addr 127.0.0.1:4317 \\
  --single-org \\
  --demo-workspace

# 3. Query from CLI or open http://127.0.0.1:8080
./bin/siembox query 'logs | where severity == "ERROR" | stats count() by service'`,
  },
  docker: {
    label: 'Docker Compose',
    lang: 'yaml',
    code: `services:
  siembox:
    image: ghcr.io/phr3nzy/siembox:latest
    command: ["--data-dir=/data", "--listen-addr=:8080", "--grpc-addr=:4317", "--single-org"]
    ports:
      - "8080:8080"   # Console, SiQL API, OTLP/HTTP, NDJSON, Syslog
      - "4317:4317"   # OTLP/gRPC receiver
    volumes:
      - siembox-data:/data
    restart: unless-stopped

volumes:
  siembox-data:`,
  },
  cloudflare: {
    label: 'Cloudflare Tunnel',
    lang: 'bash',
    code: `# Route app.siembox.com & ingest.siembox.com with zero open inbound ports
./deploy/cloudflare/configure-tunnel.sh --apply

# Install systemd units for siemboxd + cloudflared auto-restart
sudo bash ./deploy/systemd/install.sh`,
  },
};

interface SiqlPreset {
  id: string;
  label: string;
  code: string;
  indexPrune: string;
  rowGroups: string;
  mergeTier: string;
}

const SIQL_PRESETS: SiqlPreset[] = [
  {
    id: 'bloom-trace',
    label: 'Bloom trace lookup',
    code: `# Bloom-pruned trace lookup across logs
logs | where trace_id == "4bf92f3577b34da6a3ce929d0e0e4736" and severity == "ERROR"
     | limit 100`,
    indexPrune: 'XXH3 Bloom(trace_id)',
    rowGroups: 'Matched row-group bitsets only',
    mergeTier: 'HotRing + Parquet dedup by seq',
  },
  {
    id: 'cidr-ssh',
    label: 'CIDR SSH failures',
    code: `# External CIDR SSH failures bucketed by 1m
logs | search "Failed password"
     | where not cidr(attrs.src_ip, "10.0.0.0/8")
     | stats count() as fails, dc(attrs.user) by attrs.src_ip, bin(timestamp, 1m)
     | sort by fails desc | limit 25`,
    indexPrune: 'Token bitset("Failed", "password")',
    rowGroups: 'Zstd Parquet column chunk scan',
    mergeTier: 'Streaming hash aggregation',
  },
  {
    id: 'tail-latency',
    label: 'Server tail latency',
    code: `# Service tail latency from SERVER spans
spans | where kind == "SERVER"
      | stats count(), p95(duration_ns), p99(duration_ns) by service`,
    indexPrune: 'Column projection (kind, duration_ns, service)',
    rowGroups: 'Min/max timestamp zone-map skip',
    mergeTier: 'Quantile sketch rollup',
  },
];

const SIGMA_SEQUENCE_EXAMPLE = `title: HTTP 500 SQLi Span Followed by Shell Egress
id: sb-seq-sqli-shell
level: critical
detection:
  sel_db_span:
    status_code: ERROR
    db.system: postgresql
  sel_egress_log:
    body|contains:
      - "/bin/sh"
      - "curl "
  condition: sel_db_span or sel_egress_log
correlation:
  type: sequence
  group_by: [trace_id]
  window: 2m
  steps:
    - signal: spans
      selection: sel_db_span
    - signal: logs
      selection: sel_egress_log
tags:
  - attack.initial_access
  - attack.t1190`;

const SIGMA_STATEFUL_EXAMPLE = `# Sliding-window brute-force threshold
correlation:
  type: threshold
  group_by: [src_ip]
  distinct_field: user.name
  count: 10
  window: 5m

# First-seen source IP for privileged account
correlation:
  type: first_seen
  entity_field: user.name
  value_field: src_ip
  warmup_events: 5

# Streaming Welford z-score egress anomaly
correlation:
  type: anomaly
  group_by: [service]
  metric_field: bytes_out
  z_score: 3.5
  min_samples: 20`;

const CHEVRON_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>`;
const CHECK_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;
const MENU_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>`;
const CLOSE_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

function installWarmTooltips(root: HTMLElement): void {
  const tip = document.createElement('div');
  tip.id = 'site-global-tooltip';
  tip.className = 'site-tooltip';
  tip.setAttribute('role', 'tooltip');
  tip.setAttribute('aria-hidden', 'true');
  tip.dataset.open = 'false';
  tip.dataset.instant = 'false';
  document.body.appendChild(tip);

  let warmUntil = -Infinity;
  let timer: number | null = null;
  let currentTarget: HTMLElement | null = null;

  const hide = () => {
    if (timer !== null) {
      window.clearTimeout(timer);
      timer = null;
    }
    if (tip.dataset.open === 'true') {
      warmUntil = performance.now() + 500;
    }
    tip.dataset.open = 'false';
    tip.setAttribute('aria-hidden', 'true');
    if (currentTarget && currentTarget.getAttribute('aria-describedby') === tip.id) {
      currentTarget.removeAttribute('aria-describedby');
    }
    currentTarget = null;
  };

  const showFor = (el: HTMLElement, instantOverride = false) => {
    const label = el.dataset.tooltip;
    if (!label) return;
    if (timer !== null) window.clearTimeout(timer);
    if (currentTarget && currentTarget !== el && currentTarget.getAttribute('aria-describedby') === tip.id) {
      currentTarget.removeAttribute('aria-describedby');
    }
    currentTarget = el;

    const place = () => {
      const r = el.getBoundingClientRect();
      tip.textContent = label;
      const tipW = tip.offsetWidth || 120;
      const minCenter = 12 + tipW / 2;
      const maxCenter = Math.max(minCenter, window.innerWidth - 12 - tipW / 2);
      const centerX = Math.min(maxCenter, Math.max(minCenter, r.left + r.width / 2));
      tip.style.left = `${centerX}px`;
      tip.style.top = `${r.top}px`;
      el.setAttribute('aria-describedby', tip.id);
      tip.setAttribute('aria-hidden', 'false');
    };

    const delay = instantOverride || performance.now() < warmUntil ? 0 : 400;
    if (delay === 0) {
      place();
      tip.dataset.instant = 'true';
      tip.dataset.open = 'true';
    } else {
      tip.dataset.instant = 'false';
      timer = window.setTimeout(() => {
        if (currentTarget === el) {
          place();
          tip.dataset.open = 'true';
        }
      }, delay);
    }
  };

  root.addEventListener('mouseover', (e) => {
    const target = (e.target as HTMLElement | null)?.closest<HTMLElement>('[data-tooltip]');
    if (target && target !== currentTarget) showFor(target, false);
  });

  root.addEventListener('mouseout', (e) => {
    const target = (e.target as HTMLElement | null)?.closest<HTMLElement>('[data-tooltip]');
    if (target && target === currentTarget) {
      const related = e.relatedTarget as Node | null;
      if (!related || !target.contains(related)) hide();
    }
  });

  root.addEventListener('focusin', (e) => {
    const target = (e.target as HTMLElement | null)?.closest<HTMLElement>('[data-tooltip]');
    if (target) showFor(target, true);
  });

  root.addEventListener('focusout', () => hide());
  window.addEventListener('scroll', hide, { passive: true });
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && tip.dataset.open === 'true') hide();
  });
}

function renderSite(): void {
  const root = document.getElementById('site-app');
  if (!root) return;

  let activeArchIdx = 2;
  let activeQuickTab = 'binary';
  let activeSiqlIdx = 0;
  let selectOpen = false;
  let selectActiveIdx = 0;
  const copyTimers = new Map<string, number>();

  root.innerHTML = `
    <header class="site-header">
      <div class="container site-header-inner">
        <a href="#" class="brand">
          <span class="brand-mark">SB</span>
          <span>Siembox</span>
          <span class="license-tag">Apache-2.0</span>
        </a>

        <nav class="nav-links" aria-label="Primary">
          <a href="#architecture">Architecture</a>
          <a href="#capabilities">Capabilities</a>
          <a href="#quickstart">Quickstart</a>
          <a href="#siql-reference">SiQL</a>
          <a href="#sigma-reference">Sigma</a>
        </nav>

        <div class="header-actions">
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
            GitHub ↗
          </a>
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
            Open console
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
            <span class="brand-mark">SB</span>
            <span>Siembox</span>
          </span>
          <button type="button" class="btn btn-sm" id="mobile-menu-close" aria-label="Close navigation menu">
            ${CLOSE_SVG}
          </button>
        </div>
        <nav class="drawer-nav" aria-label="Mobile navigation">
          <a class="drawer-link" href="#architecture">Architecture</a>
          <a class="drawer-link" href="#capabilities">Capabilities</a>
          <a class="drawer-link" href="#quickstart">Quickstart</a>
          <a class="drawer-link" href="#siql-reference">SiQL reference</a>
          <a class="drawer-link" href="#sigma-reference">Sigma rules</a>
        </nav>
        <div style="margin-top:auto;display:grid;gap:8px;">
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">Open live demo</a>
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">GitHub ↗</a>
        </div>
      </div>
    </div>

    <main>
      <section class="hero">
        <div class="container">
          <h1>Code-to-runtime security command center and OTLP SIEM in one static Go binary</h1>
          <p class="hero-lead">
            Ingest OpenTelemetry logs, traces, metrics, Syslog/CEF, AWS WAF logs, and 7-pillar security scans (SARIF,
            Trivy, Semgrep, Gitleaks, Nuclei, ZAP, Checkov, Prowler, AWS Security Hub) into Zstd Parquet with
            <code>.sbidx</code> Bloom sidecars. Inspect live kill-chain Attack Stories, strict container image drift,
            behavioral anomalies, toxic combinations, and highlighted offending source lines from one console.
          </p>

          <div class="hero-actions">
            <a class="btn btn-primary btn-lg" href="${cloudflareConfig.vars.CONSOLE_URL}">
              Open live demo
            </a>
            <a class="btn btn-lg" href="#quickstart">
              Quickstart
            </a>
            <a class="btn btn-lg" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
              github.com/phr3nzy/siembox ↗
            </a>
          </div>

          <div class="proof-ledger" aria-label="Verified binary and benchmark specifications">
            <div class="proof-primary">
              <div class="proof-primary-val">26 MiB</div>
              <div class="proof-primary-lbl">Stripped <code>CGO_ENABLED=0</code> binary with embedded console and 40 Sigma rules</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">59.4k EPS</div>
              <div class="proof-lbl">4.9 ms p95 OTLP batch ingest</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">&lt; 5 ms</div>
              <div class="proof-lbl">HotRing query visibility pre-flush</div>
            </div>
            <div class="proof-cell">
              <div class="proof-val">Logs × Spans</div>
              <div class="proof-lbl">Stateful sequence correlation</div>
            </div>
          </div>
        </div>
      </section>

      <section id="architecture" class="section">
        <div class="container">
          <div class="section-head">
            <h2>Storage and detection pipeline</h2>
            <p class="section-sub">
              Every batch writes to a Castagnoli CRC32C write-ahead log before entering the in-memory HotRing,
              streaming Sigma evaluator, and Zstd Parquet compactor.
            </p>
          </div>

          <div class="panel">
            <div class="panel-head">
              <span class="panel-title">Dataflow stages</span>
              <span class="mono" style="font-size:11.5px;color:var(--text-muted);" data-tooltip="Press keys 1 through 4 to switch stages">Keys 1–4 switch stages</span>
            </div>
            <div class="panel-body" style="display:grid;gap:16px;">
              <svg viewBox="0 0 1040 132" style="width:100%;height:auto;display:block;" role="img" aria-label="Siembox four-stage pipeline diagram">
                <defs>
                  <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
                  </marker>
                </defs>

                <g class="arch-svg-node" data-arch-idx="0" role="button" tabindex="0" aria-label="Inspect Ingest edge stage">
                  <rect class="arch-svg-rect" x="8" y="16" width="216" height="100" rx="6" fill="#0f1219" stroke="#232a3b" stroke-width="1.5" />
                  <text x="22" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Ingest edge</text>
                  <text x="22" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">OTLP HTTP + gRPC</text>
                  <text x="22" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Syslog RFC5424 / CEF</text>
                  <text x="22" y="100" fill="#64748b" font-size="11" font-family="monospace">16 MiB LimitReader</text>
                </g>

                <line x1="224" y1="66" x2="268" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                <g class="arch-svg-node" data-arch-idx="1" role="button" tabindex="0" aria-label="Inspect Binary WAL stage">
                  <rect class="arch-svg-rect" x="272" y="16" width="216" height="100" rx="6" fill="#0f1219" stroke="#232a3b" stroke-width="1.5" />
                  <text x="286" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Binary WAL</text>
                  <text x="286" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">Magic "SBWL" + CRC32C</text>
                  <text x="286" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Per-tenant uint64 seq</text>
                  <text x="286" y="100" fill="#64748b" font-size="11" font-family="monospace">Torn-frame recovery</text>
                </g>

                <line x1="488" y1="66" x2="532" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                <g class="arch-svg-node" data-arch-idx="2" role="button" tabindex="0" aria-label="Inspect HotRing and SIEM stage">
                  <rect class="arch-svg-rect" x="536" y="16" width="228" height="100" rx="6" fill="#161b26" stroke="#f43f5e" stroke-width="1.5" />
                  <text x="550" y="42" fill="#f1f5f9" font-size="13" font-weight="600">HotRing &amp; SIEM</text>
                  <text x="550" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">WS /api/v1/tail stream</text>
                  <text x="550" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Cross-signal sequence</text>
                  <text x="550" y="100" fill="#64748b" font-size="11" font-family="monospace">Entity risk + MITRE</text>
                </g>

                <line x1="764" y1="66" x2="808" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                <g class="arch-svg-node" data-arch-idx="3" role="button" tabindex="0" aria-label="Inspect Parquet and sbidx stage">
                  <rect class="arch-svg-rect" x="812" y="16" width="220" height="100" rx="6" fill="#0f1219" stroke="#232a3b" stroke-width="1.5" />
                  <text x="826" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Parquet + .sbidx</text>
                  <text x="826" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">Zstd row groups</text>
                  <text x="826" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">XXH3 Bloom + bitsets</text>
                  <text x="826" y="100" fill="#64748b" font-size="11" font-family="monospace">L0→L1 FS / S3 / R2</text>
                </g>
              </svg>

              <div class="grid-4" role="tablist" aria-label="Pipeline stages">
                ${ARCH_STAGES.map(
                  (s, idx) => `
                  <button
                    type="button"
                    role="tab"
                    aria-selected="${idx === activeArchIdx}"
                    class="arch-stage-btn"
                    data-arch-idx="${idx}"
                  >
                    <div class="arch-stage-top">
                      <span class="arch-stage-name">${s.title}</span>
                      <span class="kbd">${s.key}</span>
                    </div>
                    <span class="arch-stage-latency">${s.latency}</span>
                  </button>
                `
                ).join('')}
              </div>

              <div class="arch-detail-card" id="arch-detail-card">
                <div style="display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                  <strong id="arch-detail-title" style="font-size:14px;font-weight:600;"></strong>
                  <span id="arch-detail-latency" class="mono" style="font-size:12px;color:var(--text-muted);"></span>
                </div>
                <p id="arch-detail-body" style="margin:0;color:var(--text-secondary);font-size:13.5px;"></p>
                <pre id="arch-detail-code" class="code-block"></pre>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="capabilities" class="section">
        <div class="container" style="display:grid;gap:24px;">
          <div class="section-head" style="margin-bottom:0;">
            <h2>Built for incident response and root-cause triage</h2>
          </div>

          <div class="cap-grid">
            <div class="cap-cell">
              <h3>Code-to-Runtime Command Center</h3>
              <p>
                Explore an interactive Tactical Graph from external actors and WAF edges through running containers to
                datastores and outbound egress, with pinned dossiers showing redacted offending source lines.
              </p>
            </div>
            <div class="cap-cell">
              <h3>Early-warning anomaly radar &amp; image drift</h3>
              <p>
                Flag first-seen egress destinations, unexpected TLS CA issuers, WAF-to-origin penetrations, and strict
                container image digest drift against authoritative passing main scans.
              </p>
            </div>
            <div class="cap-cell">
              <h3>Live Attack Stories &amp; Toxic Combinations</h3>
              <p>
                Fuse WAF bursts, correlated trace spans, linked source findings, and behavioral anomalies into ordered
                MITRE kill-chain timelines with deterministic 2-hop toxic risk scoring and 1-click case promotion.
              </p>
            </div>
            <div class="cap-cell">
              <h3>Hardened multi-tenant self-hosting</h3>
              <p>
                Argon2id sessions, SHA-256 constant-time scoped keys, SSRF-safe Slack, Discord, PagerDuty, and Generic
                HMAC-SHA256 alert webhooks, and outbound Cloudflare Tunnel support.
              </p>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <span class="panel-title">System comparison</span>
            </div>
            <div style="overflow-x:auto;">
              <table class="cmp-table">
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Siembox v1.6</th>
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
                    <td>Code-to-Runtime Tactical Graph + LoC Dossier</td>
                    <td class="cmp-highlight">Built-in (7 pillars + drift)</td>
                    <td>Not included</td>
                    <td>Separate AppSec + CSM SKUs</td>
                    <td>External integrations</td>
                  </tr>
                  <tr>
                    <td>Live Attack Stories + 2-hop Toxic Combinations</td>
                    <td class="cmp-highlight">Streaming kill-chain correlator</td>
                    <td>Scheduled alert queries</td>
                    <td>Separate Cloud SIEM SKU</td>
                    <td>Separate APM and SIEM engines</td>
                  </tr>
                  <tr>
                    <td>Behavioral anomaly radar (egress, TLS CA, drift)</td>
                    <td class="cmp-highlight">Stateful baseline + Trust UI</td>
                    <td>Not included</td>
                    <td>Paid add-on</td>
                    <td>Paid ML license</td>
                  </tr>
                  <tr>
                    <td>Scanners (SARIF, Trivy, Semgrep, Gitleaks, Nuclei, ZAP, Checkov, Prowler, ASFF)</td>
                    <td class="cmp-highlight">Auto-reconciled + redacted LoC + Slack/Discord/PagerDuty webhooks</td>
                    <td>Not included</td>
                    <td>Separate AppSec SKU</td>
                    <td>External integration</td>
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
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="tab-bar" role="tablist" aria-label="Deployment methods">
                ${Object.entries(QUICKSTART_TABS)
                  .map(
                    ([key, item]) => `
                  <button
                    type="button"
                    role="tab"
                    aria-selected="${key === activeQuickTab}"
                    class="tab-btn"
                    data-quick-tab="${key}"
                  >
                    ${item.label}
                  </button>
                `
                  )
                  .join('')}
              </div>
              <button type="button" class="btn btn-sm" data-copy-slot="quickstart" data-tooltip="Copy snippet">
                Copy
              </button>
            </div>
            <div class="panel-body">
              <pre id="quickstart-code" class="code-block"></pre>
            </div>
          </div>
        </div>
      </section>

      <section id="siql-reference" class="section">
        <div class="container" style="display:grid;gap:16px;">
          <div class="section-head" style="margin-bottom:0;">
            <h2><code>SiQL</code> query reference</h2>
            <p class="section-sub">
              Piped queries compile equality and token predicates directly into <code>.sbidx</code> segment pruning plans.
            </p>
          </div>

          <div class="grid-2">
            <div class="panel">
              <div class="panel-head">
                <span class="panel-title">Language grammar</span>
              </div>
              <div class="panel-body">
                <div class="spec-list">
                  <div class="spec-row">
                    <span class="spec-key">Sources</span>
                    <span class="spec-val"><code>logs</code>, <code>spans</code>, <code>metrics</code>, <code>signals</code>, <code>findings</code></span>
                  </div>
                  <div class="spec-row">
                    <span class="spec-key">Stages</span>
                    <span class="spec-val"><code>where</code>, <code>search</code>, <code>parse … as</code>, <code>json</code>, <code>stats</code>, <code>sort by</code>, <code>limit</code>, <code>fields</code></span>
                  </div>
                  <div class="spec-row">
                    <span class="spec-key">Aggregations</span>
                    <span class="spec-val"><code>count()</code>, <code>sum(f)</code>, <code>avg(f)</code>, <code>min(f)</code>, <code>max(f)</code>, <code>dc(f)</code>, <code>p50(f)</code>, <code>p95(f)</code>, <code>p99(f)</code>, <code>rate(f)</code></span>
                  </div>
                  <div class="spec-row">
                    <span class="spec-key">Predicates</span>
                    <span class="spec-val"><code>cidr(ip, "10.0.0.0/8")</code>, <code>timestamp &gt;= now() - 15m</code>, <code>=~</code> (RE2 linear-time)</span>
                  </div>
                </div>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <span class="panel-title">Query &amp; pruning inspector</span>
                <div style="display:flex;align-items:center;gap:8px;">
                  <div class="site-select-root" id="siql-select-root">
                    <button
                      type="button"
                      role="combobox"
                      aria-haspopup="listbox"
                      aria-expanded="false"
                      aria-controls="siql-select-listbox"
                      aria-label="SiQL Query Preset"
                      class="site-select-trigger"
                      id="siql-select-trigger"
                      data-open="false"
                    >
                      <span id="siql-select-label"></span>
                      <span class="site-select-chevron">${CHEVRON_SVG}</span>
                    </button>
                    <div
                      id="siql-select-listbox"
                      role="listbox"
                      aria-label="SiQL Query Preset"
                      aria-hidden="true"
                      class="site-select-menu"
                      data-open="false"
                      data-side="bottom"
                      data-instant="false"
                    >
                      ${SIQL_PRESETS.map(
                        (p, idx) => `
                        <button
                          type="button"
                          id="siql-select-opt-${idx}"
                          role="option"
                          tabindex="-1"
                          class="site-select-option"
                          data-siql-idx="${idx}"
                          aria-selected="${idx === activeSiqlIdx}"
                        >
                          <span>${p.label}</span>
                          <span class="site-select-check" aria-hidden="true">${idx === activeSiqlIdx ? CHECK_SVG : ''}</span>
                        </button>
                      `
                      ).join('')}
                    </div>
                  </div>
                  <button type="button" class="btn btn-sm" data-copy-slot="siql" data-tooltip="Copy query">
                    Copy
                  </button>
                </div>
              </div>
              <div class="panel-body">
                <pre id="siql-code" class="code-block"></pre>
                <div class="plan-strip">
                  <div class="plan-cell">
                    <span class="plan-cell-k">Sidecar prune</span>
                    <span class="plan-cell-v" id="siql-plan-prune"></span>
                  </div>
                  <div class="plan-cell">
                    <span class="plan-cell-k">Row groups</span>
                    <span class="plan-cell-v" id="siql-plan-rg"></span>
                  </div>
                  <div class="plan-cell">
                    <span class="plan-cell-k">Execution</span>
                    <span class="plan-cell-v" id="siql-plan-tier"></span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="sigma-reference" class="section">
        <div class="container" style="display:grid;gap:16px;">
          <div class="section-head" style="margin-bottom:0;">
            <h2>Sigma and correlation YAML</h2>
            <p class="section-sub">
              Supports Sigma modifiers (<code>|contains</code>, <code>|all</code>, <code>|startswith</code>, <code>|endswith</code>, <code>|re</code>, <code>|cidr</code>, <code>|gt</code>, <code>|lte</code>)
              and stateful <code>correlation:</code> blocks.
            </p>
          </div>

          <div class="grid-2">
            <div class="panel">
              <div class="panel-head">
                <span class="panel-title">Cross-signal sequence (span to log)</span>
                <button type="button" class="btn btn-sm" data-copy-slot="sigma-seq" data-tooltip="Copy YAML rule">
                  Copy
                </button>
              </div>
              <div class="panel-body">
                <pre class="code-block" data-lang="yaml">${escapeHtml(SIGMA_SEQUENCE_EXAMPLE)}</pre>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <span class="panel-title">Threshold, first-seen, and anomaly</span>
                <button type="button" class="btn btn-sm" data-copy-slot="sigma-state" data-tooltip="Copy correlation YAML">
                  Copy
                </button>
              </div>
              <div class="panel-body">
                <pre class="code-block" data-lang="yaml">${escapeHtml(SIGMA_STATEFUL_EXAMPLE)}</pre>
              </div>
            </div>
          </div>
        </div>
      </section>
    </main>

    <footer class="site-footer">
      <div class="container site-footer-inner">
        <div class="footer-meta">
          Siembox (Apache-2.0 License)
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
            GitHub ↗
          </a>
          <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
            Open console
          </a>
        </div>
      </div>
    </footer>
  `;

  highlightAll(root);
  installWarmTooltips(root);

  const svgNodes = root.querySelectorAll<SVGGElement>('.arch-svg-node');
  const stageBtns = root.querySelectorAll<HTMLButtonElement>('[data-arch-idx].arch-stage-btn');
  const detailTitle = root.querySelector<HTMLElement>('#arch-detail-title')!;
  const detailLatency = root.querySelector<HTMLElement>('#arch-detail-latency')!;
  const detailBody = root.querySelector<HTMLElement>('#arch-detail-body')!;
  const detailCode = root.querySelector<HTMLElement>('#arch-detail-code')!;

  const syncArchStage = (nextIdx: number) => {
    activeArchIdx = Math.max(0, Math.min(ARCH_STAGES.length - 1, nextIdx));
    const stage = ARCH_STAGES[activeArchIdx];

    svgNodes.forEach((node) => {
      const idx = Number(node.dataset.archIdx ?? 0);
      const rect = node.querySelector<SVGRectElement>('.arch-svg-rect');
      if (rect) {
        rect.setAttribute('fill', idx === activeArchIdx ? '#161b26' : '#0f1219');
        rect.setAttribute('stroke', idx === activeArchIdx ? ARCH_STAGES[idx].color : '#232a3b');
      }
    });

    stageBtns.forEach((btn) => {
      const idx = Number(btn.dataset.archIdx ?? 0);
      btn.setAttribute('aria-selected', String(idx === activeArchIdx));
    });

    detailTitle.textContent = stage.title;
    detailLatency.textContent = stage.latency;
    detailBody.textContent = stage.detail;
    detailCode.innerHTML = highlight(stage.lang, stage.framing);
  };

  const quickTabs = root.querySelectorAll<HTMLButtonElement>('[data-quick-tab]');
  const quickCode = root.querySelector<HTMLElement>('#quickstart-code')!;

  const syncQuickTab = (key: string) => {
    if (!QUICKSTART_TABS[key]) return;
    activeQuickTab = key;
    const item = QUICKSTART_TABS[key];
    quickTabs.forEach((btn) => {
      btn.setAttribute('aria-selected', String(btn.dataset.quickTab === key));
    });
    quickCode.innerHTML = highlight(item.lang, item.code);
  };

  const selectRoot = root.querySelector<HTMLElement>('#siql-select-root')!;
  const selectTrigger = root.querySelector<HTMLButtonElement>('#siql-select-trigger')!;
  const selectLabel = root.querySelector<HTMLElement>('#siql-select-label')!;
  const selectMenu = root.querySelector<HTMLElement>('#siql-select-listbox')!;
  const selectOptions = root.querySelectorAll<HTMLButtonElement>('[data-siql-idx]');
  const siqlCode = root.querySelector<HTMLElement>('#siql-code')!;
  const siqlPlanPrune = root.querySelector<HTMLElement>('#siql-plan-prune')!;
  const siqlPlanRg = root.querySelector<HTMLElement>('#siql-plan-rg')!;
  const siqlPlanTier = root.querySelector<HTMLElement>('#siql-plan-tier')!;

  const syncSiqlPreset = (idx: number) => {
    activeSiqlIdx = Math.max(0, Math.min(SIQL_PRESETS.length - 1, idx));
    const preset = SIQL_PRESETS[activeSiqlIdx];
    selectLabel.textContent = preset.label;
    selectOptions.forEach((opt, i) => {
      const selected = i === activeSiqlIdx;
      opt.setAttribute('aria-selected', String(selected));
      opt.classList.toggle('active', i === selectActiveIdx);
      const checkEl = opt.querySelector<HTMLElement>('.site-select-check');
      if (checkEl) checkEl.innerHTML = selected ? CHECK_SVG : '';
    });
    siqlCode.innerHTML = highlight('siql', preset.code);
    siqlPlanPrune.textContent = preset.indexPrune;
    siqlPlanRg.textContent = preset.rowGroups;
    siqlPlanTier.textContent = preset.mergeTier;
  };

  const syncSelectActive = (idx: number) => {
    selectActiveIdx = idx;
    selectOptions.forEach((opt, i) => opt.classList.toggle('active', i === selectActiveIdx));
    if (selectOpen) {
      selectTrigger.setAttribute('aria-activedescendant', `siql-select-opt-${selectActiveIdx}`);
    } else {
      selectTrigger.removeAttribute('aria-activedescendant');
    }
  };

  const setSelectOpen = (open: boolean, viaKeyboard = false) => {
    selectOpen = open;
    if (open) {
      const r = selectRoot.getBoundingClientRect();
      const spaceBelow = window.innerHeight - r.bottom;
      selectMenu.dataset.side = spaceBelow < 180 && r.top > spaceBelow ? 'top' : 'bottom';
    }
    selectTrigger.setAttribute('aria-expanded', String(open));
    selectTrigger.dataset.open = String(open);
    selectMenu.dataset.instant = String(viaKeyboard);
    selectMenu.dataset.open = String(open);
    selectMenu.setAttribute('aria-hidden', String(!open));
    if (open) {
      syncSelectActive(activeSiqlIdx);
    } else {
      selectTrigger.removeAttribute('aria-activedescendant');
    }
  };

  selectTrigger.addEventListener('click', () => setSelectOpen(!selectOpen, false));

  let selectTypeBuf = '';
  let selectTypeTimer: number | null = null;

  selectRoot.addEventListener('keydown', (e) => {
    if (!selectOpen) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        setSelectOpen(true, true);
      }
      return;
    }
    if (e.key === 'Escape' || e.key === 'Tab') {
      if (e.key === 'Escape') e.preventDefault();
      setSelectOpen(false, true);
      if (e.key === 'Escape') selectTrigger.focus();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      syncSelectActive((selectActiveIdx + 1) % SIQL_PRESETS.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      syncSelectActive((selectActiveIdx - 1 + SIQL_PRESETS.length) % SIQL_PRESETS.length);
    } else if (e.key === 'Home') {
      e.preventDefault();
      syncSelectActive(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      syncSelectActive(SIQL_PRESETS.length - 1);
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      syncSiqlPreset(selectActiveIdx);
      setSelectOpen(false, true);
      selectTrigger.focus();
    } else if (e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      const ch = e.key.toLowerCase();
      selectTypeBuf += ch;
      if (selectTypeTimer !== null) window.clearTimeout(selectTypeTimer);
      selectTypeTimer = window.setTimeout(() => {
        selectTypeBuf = '';
      }, 450);
      let match = SIQL_PRESETS.findIndex((p) => p.label.toLowerCase().startsWith(selectTypeBuf));
      if (match < 0 && selectTypeBuf.split('').every((c) => c === ch)) {
        for (let step = 1; step <= SIQL_PRESETS.length; step++) {
          const cand = (selectActiveIdx + step) % SIQL_PRESETS.length;
          if (SIQL_PRESETS[cand].label.toLowerCase().startsWith(ch)) {
            match = cand;
            break;
          }
        }
      }
      if (match >= 0) syncSelectActive(match);
    }
  });

  selectOptions.forEach((opt) => {
    const idx = Number(opt.dataset.siqlIdx ?? 0);
    opt.addEventListener('mouseenter', () => syncSelectActive(idx));
    opt.addEventListener('click', () => {
      syncSelectActive(idx);
      syncSiqlPreset(idx);
      setSelectOpen(false, false);
      selectTrigger.focus();
    });
  });

  document.addEventListener('pointerdown', (e) => {
    if (selectOpen && !selectRoot.contains(e.target as Node)) {
      setSelectOpen(false, false);
    }
  });

  svgNodes.forEach((node) => {
    const idx = Number(node.dataset.archIdx ?? 0);
    node.addEventListener('click', () => syncArchStage(idx));
    node.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        syncArchStage(idx);
      }
    });
  });

  stageBtns.forEach((btn, idx) => {
    btn.addEventListener('click', () => syncArchStage(idx));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        const next = (idx + 1) % ARCH_STAGES.length;
        syncArchStage(next);
        stageBtns[next]?.focus();
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        const prev = (idx - 1 + ARCH_STAGES.length) % ARCH_STAGES.length;
        syncArchStage(prev);
        stageBtns[prev]?.focus();
      }
    });
  });

  const quickTabKeys = Object.keys(QUICKSTART_TABS);
  quickTabs.forEach((btn, idx) => {
    btn.addEventListener('click', () => syncQuickTab(btn.dataset.quickTab ?? 'binary'));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        const next = (idx + 1) % quickTabKeys.length;
        syncQuickTab(quickTabKeys[next]);
        quickTabs[next]?.focus();
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        const prev = (idx - 1 + quickTabKeys.length) % quickTabKeys.length;
        syncQuickTab(quickTabKeys[prev]);
        quickTabs[prev]?.focus();
      }
    });
  });

  root.querySelectorAll<HTMLButtonElement>('[data-copy-slot]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const slot = btn.dataset.copySlot ?? '';
      let text = '';
      if (slot === 'quickstart') text = QUICKSTART_TABS[activeQuickTab].code;
      else if (slot === 'siql') text = SIQL_PRESETS[activeSiqlIdx].code;
      else if (slot === 'sigma-seq') text = SIGMA_SEQUENCE_EXAMPLE;
      else if (slot === 'sigma-state') text = SIGMA_STATEFUL_EXAMPLE;

      if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(text);
      btn.textContent = 'Copied';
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

  // Mobile Vaul-physics Navigation Drawer
  const drawerBackdrop = root.querySelector<HTMLElement>('#mobile-drawer-backdrop')!;
  const drawer = root.querySelector<HTMLElement>('#mobile-drawer')!;
  const drawerOpenBtn = root.querySelector<HTMLButtonElement>('#mobile-menu-open')!;
  const drawerCloseBtn = root.querySelector<HTMLButtonElement>('#mobile-menu-close')!;
  let drawerPrevFocus: HTMLElement | null = null;

  const setDrawerOpen = (open: boolean) => {
    if (open) {
      drawerPrevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      drawer.style.transition = '';
      drawer.style.transform = '';
    }
    drawerBackdrop.dataset.open = String(open);
    drawerBackdrop.setAttribute('aria-hidden', String(!open));
    drawerOpenBtn.setAttribute('aria-expanded', String(open));
    if (open) {
      drawerCloseBtn.focus();
    } else if (drawerPrevFocus && document.contains(drawerPrevFocus)) {
      drawerPrevFocus.focus();
      drawerPrevFocus = null;
    }
  };

  drawerOpenBtn.addEventListener('click', () => setDrawerOpen(true));
  drawerCloseBtn.addEventListener('click', () => setDrawerOpen(false));
  drawerBackdrop.addEventListener('click', (e) => {
    if (e.target === drawerBackdrop) setDrawerOpen(false);
  });
  drawer.querySelectorAll('a').forEach((a) =>
    a.addEventListener('click', () => setDrawerOpen(false))
  );

  drawer.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || drawerBackdrop.dataset.open !== 'true') return;
    const focusables = Array.from(
      drawer.querySelectorAll<HTMLElement>('button:not([disabled]), a[href]')
    );
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });

  let dragPtr: number | null = null;
  let dragStartX = 0;
  let dragLastX = 0;
  let dragLastT = 0;
  let dragVel = 0;
  let dragDelta = 0;

  drawer.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (dragPtr !== null || (e.target as HTMLElement).closest('button, a')) return;
    dragPtr = e.pointerId;
    dragStartX = e.clientX;
    dragLastX = e.clientX;
    dragLastT = performance.now();
    dragVel = 0;
    dragDelta = 0;
    drawer.style.transition = 'none';
    drawer.setPointerCapture?.(e.pointerId);
  });

  drawer.addEventListener('pointermove', (e) => {
    if (dragPtr !== e.pointerId) return;
    const now = performance.now();
    const dt = Math.max(1, now - dragLastT);
    const raw = e.clientX - dragStartX;
    dragVel = (e.clientX - dragLastX) / dt;
    dragLastX = e.clientX;
    dragLastT = now;
    dragDelta = raw >= 0 ? raw : -Math.log10(1 + Math.abs(raw)) * 12;
    drawer.style.transform = `translate3d(${dragDelta}px, 0, 0)`;
  });

  const endDrawerDrag = (e: PointerEvent) => {
    if (dragPtr !== e.pointerId) return;
    if (drawer.hasPointerCapture?.(e.pointerId)) {
      drawer.releasePointerCapture(e.pointerId);
    }
    dragPtr = null;
    const shouldDismiss =
      e.type !== 'pointercancel' &&
      (dragVel > 0.11 || dragDelta > (drawer.offsetWidth || 260) * 0.35);
    drawer.style.transition = '';
    if (shouldDismiss) {
      drawer.style.transform = 'translate3d(100%, 0, 0)';
      setDrawerOpen(false);
    } else {
      drawer.style.transform = '';
    }
  };
  drawer.addEventListener('pointerup', endDrawerDrag);
  drawer.addEventListener('pointercancel', endDrawerDrag);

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
      (t.tagName === 'INPUT' ||
        t.tagName === 'TEXTAREA' ||
        t.isContentEditable ||
        t.getAttribute('role') === 'combobox' ||
        Boolean(t.closest('[role="listbox"]')))
    ) {
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key >= '1' && e.key <= '4') {
      syncArchStage(Number(e.key) - 1);
    }
  });

  syncArchStage(activeArchIdx);
  syncQuickTab(activeQuickTab);
  syncSiqlPreset(activeSiqlIdx);
}

function escapeHtml(raw: string): string {
  return raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

renderSite();
