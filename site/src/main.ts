import './styles.css';
import { cloudflareConfig } from '../cloudflare.config';
import { highlightAll } from './highlight';

interface ArchStage {
  id: string;
  key: string;
  title: string;
  latency: string;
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

const SIQL_EXAMPLES = `# 1. Bloom-pruned trace lookup
logs | where trace_id == "4bf92f3577b34da6a3ce929d0e0e4736" and severity == "ERROR"

# 2. External CIDR SSH failures bucketed by 1m
logs | search "Failed password"
     | where not cidr(attrs.src_ip, "10.0.0.0/8")
     | stats count() as fails, dc(attrs.user) by attrs.src_ip, bin(timestamp, 1m)
     | sort by fails desc | limit 25

# 3. Service tail latency from SERVER spans
spans | where kind == "SERVER"
      | stats count(), p95(duration_ns), p99(duration_ns) by service`;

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

function renderSite(): void {
  const root = document.getElementById('site-app');
  if (!root) return;

  let activeArchIdx = 2;
  let activeQuickTab = 'binary';
  let copiedSlot: string | null = null;

  const copySnippet = (slot: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text);
    }
    copiedSlot = slot;
    draw();
    window.setTimeout(() => {
      if (copiedSlot === slot) {
        copiedSlot = null;
        draw();
      }
    }, 1400);
  };

  const draw = () => {
    const stage = ARCH_STAGES[activeArchIdx];
    const quick = QUICKSTART_TABS[activeQuickTab];
    const strokeFor = (idx: number, activeColor: string) =>
      idx === activeArchIdx ? activeColor : '#232a3b';
    const fillFor = (idx: number) => (idx === activeArchIdx ? '#161b26' : '#0f1219');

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
          </div>
        </div>
      </header>

      <main>
        <section class="hero">
          <div class="container">
            <h1>OTLP observability and streaming Sigma SIEM in one static Go binary</h1>
            <p class="hero-lead">
              Ingest OpenTelemetry logs, distributed traces, metrics, and Syslog/CEF into Zstd Parquet segments with
              <code>.sbidx</code> Bloom sidecars. Query hot and cold tiers with <code>SiQL</code>, inspect critical-path waterfalls,
              and correlate attack sequences across spans and logs.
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
                <div class="proof-primary-val">25.2 MiB</div>
                <div class="proof-primary-lbl">Stripped <code>CGO_ENABLED=0</code> binary with embedded console and 20 Sigma rules</div>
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
                <span class="mono" style="font-size:11.5px;color:var(--text-muted);">Keys 1–4 switch stages</span>
              </div>
              <div class="panel-body" style="display:grid;gap:16px;">
                <svg viewBox="0 0 1040 132" style="width:100%;height:auto;display:block;" role="img" aria-label="Siembox four-stage pipeline diagram">
                  <defs>
                    <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
                    </marker>
                  </defs>

                  <rect x="8" y="16" width="216" height="100" rx="6" fill="${fillFor(0)}" stroke="${strokeFor(0, '#38bdf8')}" stroke-width="1.5" />
                  <text x="22" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Ingest edge</text>
                  <text x="22" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">OTLP HTTP + gRPC</text>
                  <text x="22" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Syslog RFC5424 / CEF</text>
                  <text x="22" y="100" fill="#64748b" font-size="11" font-family="monospace">16 MiB LimitReader</text>

                  <line x1="224" y1="66" x2="268" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                  <rect x="272" y="16" width="216" height="100" rx="6" fill="${fillFor(1)}" stroke="${strokeFor(1, '#f59e0b')}" stroke-width="1.5" />
                  <text x="286" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Binary WAL</text>
                  <text x="286" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">Magic "SBWL" + CRC32C</text>
                  <text x="286" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Per-tenant uint64 seq</text>
                  <text x="286" y="100" fill="#64748b" font-size="11" font-family="monospace">Torn-frame recovery</text>

                  <line x1="488" y1="66" x2="532" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                  <rect x="536" y="16" width="228" height="100" rx="6" fill="${fillFor(2)}" stroke="${strokeFor(2, '#f43f5e')}" stroke-width="1.5" />
                  <text x="550" y="42" fill="#f1f5f9" font-size="13" font-weight="600">HotRing &amp; SIEM</text>
                  <text x="550" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">WS /api/v1/tail stream</text>
                  <text x="550" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">Cross-signal sequence</text>
                  <text x="550" y="100" fill="#64748b" font-size="11" font-family="monospace">Entity risk + MITRE</text>

                  <line x1="764" y1="66" x2="808" y2="66" stroke="#334155" stroke-width="1.5" marker-end="url(#arr)" />

                  <rect x="812" y="16" width="220" height="100" rx="6" fill="${fillFor(3)}" stroke="${strokeFor(3, '#10b981')}" stroke-width="1.5" />
                  <text x="826" y="42" fill="#f1f5f9" font-size="13" font-weight="600">Parquet + .sbidx</text>
                  <text x="826" y="64" fill="#94a3b8" font-size="11.5" font-family="monospace">Zstd row groups</text>
                  <text x="826" y="82" fill="#94a3b8" font-size="11.5" font-family="monospace">XXH3 Bloom + bitsets</text>
                  <text x="826" y="100" fill="#64748b" font-size="11" font-family="monospace">L0→L1 FS / S3 / R2</text>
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

                <div style="display:grid;gap:12px;padding:16px;border-radius:6px;background:var(--bg-canvas);border:1px solid var(--border-hairline);">
                  <div style="display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                    <strong style="font-size:14px;font-weight:600;">${stage.title}</strong>
                    <span class="mono" style="font-size:12px;color:var(--text-muted);">${stage.latency}</span>
                  </div>
                  <p style="margin:0;color:var(--text-secondary);font-size:13.5px;">${stage.detail}</p>
                  <pre class="code-block" data-lang="${stage.lang}">${escapeHtml(stage.framing)}</pre>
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
                <h3>Span-to-log sequence detection</h3>
                <p>
                  Match an OpenTelemetry HTTP 500 database span followed within 2 minutes by a
                  <code>/bin/sh</code> egress log sharing the same <code>trace_id</code> or <code>host</code>.
                </p>
              </div>
              <div class="cap-cell">
                <h3>Unified HotRing + Parquet queries</h3>
                <p>
                  Query arriving telemetry before segment flush, merged and deduplicated by monotonic tenant sequence
                  against Bloom-pruned Parquet files.
                </p>
              </div>
              <div class="cap-cell">
                <h3>Exemplars wired to trace waterfalls</h3>
                <p>
                  Jump from a p99 latency spike diamond directly to its critical-path span waterfall and correlated host logs.
                </p>
              </div>
              <div class="cap-cell">
                <h3>Hardened multi-tenant self-hosting</h3>
                <p>
                  Argon2id sessions, SHA-256 constant-time scoped keys, DNS-pinned SSRF-safe webhooks, and outbound Cloudflare Tunnel support.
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
                      <th>Siembox v1</th>
                      <th>OpenObserve</th>
                      <th>Datadog + Cloud SIEM</th>
                      <th>Elastic / Wazuh</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>Runtime footprint</td>
                      <td class="cmp-highlight">Single 25.2 MiB Go binary</td>
                      <td>Single Rust binary</td>
                      <td>Managed SaaS</td>
                      <td>Multi-node JVM cluster</td>
                    </tr>
                    <tr>
                      <td>Cross-signal span + log sequence rules</td>
                      <td class="cmp-highlight">Built-in streaming evaluator</td>
                      <td>Scheduled alert queries</td>
                      <td>Separate per-GB SKU</td>
                      <td>Separate APM and SIEM engines</td>
                    </tr>
                    <tr>
                      <td>Metric exemplars to critical-path waterfall</td>
                      <td class="cmp-highlight">1-click trace pivot</td>
                      <td>Partial</td>
                      <td>Supported</td>
                      <td>Supported</td>
                    </tr>
                    <tr>
                      <td>MITRE ATT&amp;CK matrix + YAML rule replay</td>
                      <td class="cmp-highlight">20 built-in rules + sandbox</td>
                      <td>Not included</td>
                      <td>Supported</td>
                      <td>Supported</td>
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
                <button type="button" class="btn btn-sm" data-copy-slot="quickstart">
                  ${copiedSlot === 'quickstart' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div class="panel-body">
                <pre class="code-block" data-lang="${quick.lang}">${escapeHtml(quick.code)}</pre>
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
                      <span class="spec-val"><code>logs</code>, <code>spans</code>, <code>metrics</code>, <code>signals</code></span>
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
                  <span class="panel-title">Examples</span>
                  <button type="button" class="btn btn-sm" data-copy-slot="siql">
                    ${copiedSlot === 'siql' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <div class="panel-body">
                  <pre class="code-block" data-lang="siql">${escapeHtml(SIQL_EXAMPLES)}</pre>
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
                  <button type="button" class="btn btn-sm" data-copy-slot="sigma-seq">
                    ${copiedSlot === 'sigma-seq' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <div class="panel-body">
                  <pre class="code-block" data-lang="yaml">${escapeHtml(SIGMA_SEQUENCE_EXAMPLE)}</pre>
                </div>
              </div>

              <div class="panel">
                <div class="panel-head">
                  <span class="panel-title">Threshold, first-seen, and anomaly</span>
                  <button type="button" class="btn btn-sm" data-copy-slot="sigma-state">
                    ${copiedSlot === 'sigma-state' ? 'Copied' : 'Copy'}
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
            Siembox · Apache-2.0 License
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

    root.querySelectorAll<HTMLButtonElement>('[data-arch-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeArchIdx = Number(btn.dataset.archIdx ?? 0);
        draw();
      });
    });

    root.querySelectorAll<HTMLButtonElement>('[data-quick-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeQuickTab = btn.dataset.quickTab ?? 'binary';
        draw();
      });
    });

    root.querySelectorAll<HTMLButtonElement>('[data-copy-slot]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const slot = btn.dataset.copySlot ?? '';
        if (slot === 'quickstart') copySnippet(slot, QUICKSTART_TABS[activeQuickTab].code);
        else if (slot === 'siql') copySnippet(slot, SIQL_EXAMPLES);
        else if (slot === 'sigma-seq') copySnippet(slot, SIGMA_SEQUENCE_EXAMPLE);
        else if (slot === 'sigma-state') copySnippet(slot, SIGMA_STATEFUL_EXAMPLE);
      });
    });
  };

  window.addEventListener('keydown', (e: KeyboardEvent) => {
    const t = e.target as HTMLElement | null;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable)) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key >= '1' && e.key <= '4') {
      activeArchIdx = Number(e.key) - 1;
      draw();
    }
  });

  draw();
}

function escapeHtml(raw: string): string {
  return raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

renderSite();
