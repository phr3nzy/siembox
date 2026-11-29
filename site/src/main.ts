import './styles.css';
import { cloudflareConfig } from '../cloudflare.config';
import { highlightAll } from './highlight';

interface ArchStage {
  id: string;
  step: string;
  title: string;
  latency: string;
  detail: string;
  framing: string;
}

const ARCH_STAGES: ArchStage[] = [
  {
    id: 'ingest',
    step: '01 · INGESTION EDGE',
    title: 'OTLP Protobuf/JSON, Syslog/CEF & NDJSON',
    latency: '< 0.4 ms decode',
    detail:
      'Accepts OpenTelemetry Logs, Traces, and Metrics over HTTP/1.1 & gRPC (/v1/logs, /v1/traces, /v1/metrics), RFC5424/RFC3164/ArcSight CEF Syslog, and Cloudflare Logpush NDJSON. Enforces strict 16 MB compressed and decompressed io.LimitReader guards against zip-bomb attacks.',
    framing:
      'POST /v1/{logs,traces,metrics} (gzip | zstd | protobuf | json) -> tenant-isolated ingest.Sink',
  },
  {
    id: 'wal',
    step: '02 · CRASH-SAFE DURABILITY',
    title: 'CRC32C Castagnoli Binary Write-Ahead Log',
    latency: 'Sequential append + group sync',
    detail:
      'Every batch receives a strictly monotonic per-tenant uint64 sequence number before acknowledgement. Torn trailing frames or bit-flipped payloads after power loss are detected via CRC32C and cleanly truncated on startup replay.',
    framing:
      '[magic:4 "SBWL"][crc32c:4][seq:8][ts:8][signal:1][tenant_len:2][payload_len:4][tenant][payload]',
  },
  {
    id: 'hotring-siem',
    step: '03 · REAL-TIME ENGINE',
    title: 'Bounded HotRing + Streaming Cross-Signal Sigma SIEM',
    latency: '< 5 ms query & alert emission',
    detail:
      'Events land simultaneously in the per-tenant byte-capped HotRing (serving WebSocket /api/v1/tail and zero-lag SiQL queries before Parquet flush) and the streaming Sigma/Sequence correlation engine (50,000-key LRU cap, decaying entity risk, SSRF-safe HMAC-SHA256 webhooks).',
    framing:
      'ProcessSpans + ProcessLogs -> sequence(group_by=[trace_id|host], window=2m) -> SecuritySignal',
  },
  {
    id: 'parquet',
    step: '04 · COLUMNAR STORAGE',
    title: 'Zstd Parquet Segments + .sbidx Bloom/Postings Sidecar',
    latency: '10-14x compression · 90%+ segment pruning',
    detail:
      'L0 flushes write immutable Zstd-compressed Parquet segments paired with a compact .sbidx binary index containing XXH3 multi-hash Bloom filters (trace_id, span_id, service, host, user, src_ip) and token-to-rowGroup bitsets. Background L0->L1 compaction merges small segments on Local FS or S3/R2.',
    framing:
      'segment.parquet (Zstd) + segment.sbidx ("SBIX" + XXH3 Bloom + RowGroup Posting Bitsets)',
  },
];

const QUICKSTART_TABS: Record<string, { label: string; code: string }> = {
  binary: {
    label: 'Single Go Binary (25 MB)',
    code: `# 1. Download or build single static CGO_ENABLED=0 binary
git clone https://github.com/phr3nzy/siembox.git && cd siembox
make build

# 2. Launch unified OTLP ingest + SiQL + SIEM + Embedded Web Console
./bin/siemboxd \\
  --data-dir ./data \\
  --listen-addr 127.0.0.1:8080 \\
  --grpc-addr 127.0.0.1:4317 \\
  --demo-workspace

# Open http://127.0.0.1:8080 (Console) or query from CLI:
./bin/siembox query 'logs | where severity == "ERROR" | stats count() by service'`,
  },
  docker: {
    label: 'Docker Compose (60s)',
    code: `services:
  siembox:
    image: ghcr.io/phr3nzy/siembox:v1
    command: ["--data-dir=/var/lib/siembox", "--demo-workspace"]
    ports:
      - "8080:8080"   # Web Console, SiQL REST/WS, OTLP/HTTP, NDJSON, Syslog
      - "4317:4317"   # OTLP/gRPC Collector Receiver
    volumes:
      - siembox-data:/var/lib/siembox
    restart: unless-stopped

volumes:
  siembox-data:`,
  },
  cloudflare: {
    label: '$0 Cloudflare Tunnel',
    code: `# Expose app.siembox.com & ingest.siembox.com with ZERO open inbound firewall ports:
./deploy/cloudflare/configure-tunnel.sh

# Tunnel routes:
#   https://app.siembox.com    -> http://127.0.0.1:8080 (Operator Console + SiQL API)
#   https://ingest.siembox.com -> http://127.0.0.1:8080 (OTLP HTTP / NDJSON / Syslog)
#   https://siembox.com        -> Cloudflare Workers Static Assets ($0 Free Tier)`,
  },
};

function renderSite(): void {
  const root = document.getElementById('site-app');
  if (!root) return;

  let activeArchIdx = 2;
  let activeQuickTab = 'binary';

  const draw = () => {
    const stage = ARCH_STAGES[activeArchIdx];
    const quick = QUICKSTART_TABS[activeQuickTab];

    root.innerHTML = `
      <header class="site-header">
        <div class="container site-header-inner">
          <a href="#" class="brand">
            <span class="brand-mark">SB</span>
            <span>Siembox</span>
            <span class="pill pill-cyan">Apache-2.0</span>
          </a>

          <nav class="nav-links" aria-label="Documentation Sections">
            <a href="#architecture">Architecture</a>
            <a href="#features">Capabilities</a>
            <a href="#quickstart">Quickstart</a>
            <a href="#siql-reference">SiQL Docs</a>
            <a href="#sigma-reference">Sigma &amp; Correlation</a>
          </nav>

          <div style="display:flex;gap:8px;align-items:center;">
            <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
              GitHub
            </a>
            <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
              Open Live Console →
            </a>
          </div>
        </div>
      </header>

      <main>
        <!-- HERO -->
        <section class="hero">
          <div class="container">
            <div class="eyebrow">
              <span>CGO_ENABLED=0 STATIC GO</span>
              <span>·</span>
              <span>ZERO JVM / ZERO CLICKHOUSE</span>
              <span>·</span>
              <span>20 BUILT-IN SIGMA + SEQUENCE RULES</span>
            </div>
            <h1>OpenObserve Telemetry + Datadog SIEM in One 25MB Go Binary</h1>
            <p>
              Ingest OpenTelemetry logs, distributed traces, metrics, and Syslog/CEF at wire speed.
              Query hot-and-cold columnar Zstd Parquet with <code>SiQL</code>, visualize critical-path trace waterfalls,
              and detect multi-stage attacks across spans and logs in real time.
            </p>

            <div class="hero-actions">
              <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
                Launch Live Demo (app.siembox.com) →
              </a>
              <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
                Star github.com/phr3nzy/siembox
              </a>
              <a class="btn" href="#quickstart">
                60-Second Self-Host Guide
              </a>
            </div>

            <div class="stat-strip">
              <div class="stat-card">
                <div class="stat-val">~25 MB</div>
                <div class="stat-lbl">Single stripped static Go binary with embedded React SPA</div>
              </div>
              <div class="stat-card">
                <div class="stat-val">&lt; 5 ms</div>
                <div class="stat-lbl">Zero-lag HotRing visibility before Parquet segment flush</div>
              </div>
              <div class="stat-card">
                <div class="stat-val">Logs × Spans</div>
                <div class="stat-lbl">Streaming sequence correlation across traces &amp; host logs</div>
              </div>
              <div class="stat-card">
                <div class="stat-val">$0 / mo</div>
                <div class="stat-lbl">Cloudflare Tunnel + Workers Static Assets + R2/Local FS</div>
              </div>
            </div>
          </div>
        </section>

        <!-- ARCHITECTURE DIAGRAM -->
        <section id="architecture" class="section">
          <div class="container">
            <div class="section-head">
              <div class="section-tag">Storage &amp; Detection Pipeline</div>
              <h2>Engineered for Crash Safety, Segment Pruning &amp; Streaming Correlation</h2>
              <p class="section-sub">
                Every record flows through a CRC32C-verified binary WAL into a bounded memory HotRing and streaming Sigma AST evaluator,
                then flushes to Zstd Parquet segments with <code>.sbidx</code> XXH3 Bloom and posting-list sidecars.
              </p>
            </div>

            <div class="panel">
              <div class="panel-head">
                <span class="mono" style="font-size:12px;color:var(--text-secondary);">
                  Interactive Dataflow Diagram — Click any stage below to inspect framing &amp; invariants
                </span>
                <span class="pill pill-emerald">Zero Data Loss Recovery</span>
              </div>
              <div class="panel-body" style="display:grid;gap:16px;">
                <svg viewBox="0 0 1040 165" style="width:100%;height:auto;display:block;" role="img" aria-label="Siembox pipeline architecture diagram">
                  <defs>
                    <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
                    </marker>
                  </defs>

                  <rect x="10" y="28" width="210" height="108" rx="8" fill="#171d2b" stroke="#38bdf8" stroke-width="1.5" />
                  <text x="24" y="54" fill="#38bdf8" font-size="11" font-family="monospace" font-weight="700">01 INGEST</text>
                  <text x="24" y="76" fill="#f8fafc" font-size="13" font-weight="700">OTLP HTTP &amp; gRPC</text>
                  <text x="24" y="96" fill="#94a3b8" font-size="11" font-family="monospace">Syslog RFC5424 / CEF</text>
                  <text x="24" y="114" fill="#94a3b8" font-size="11" font-family="monospace">NDJSON / CF Logpush</text>

                  <line x1="220" y1="82" x2="268" y2="82" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr)" />

                  <rect x="272" y="28" width="210" height="108" rx="8" fill="#171d2b" stroke="#232c40" stroke-width="1.5" />
                  <text x="286" y="54" fill="#f59e0b" font-size="11" font-family="monospace" font-weight="700">02 DURABILITY</text>
                  <text x="286" y="76" fill="#f8fafc" font-size="13" font-weight="700">CRC32C Binary WAL</text>
                  <text x="286" y="96" fill="#94a3b8" font-size="11" font-family="monospace">Magic "SBWL" Framing</text>
                  <text x="286" y="114" fill="#94a3b8" font-size="11" font-family="monospace">Monotonic Tenant Seq</text>

                  <line x1="482" y1="82" x2="530" y2="82" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr)" />

                  <rect x="534" y="18" width="236" height="128" rx="8" fill="#171d2b" stroke="#f43f5e" stroke-width="1.6" />
                  <text x="548" y="44" fill="#f43f5e" font-size="11" font-family="monospace" font-weight="700">03 HOTRING + SIEM</text>
                  <text x="548" y="66" fill="#f8fafc" font-size="13" font-weight="700">HotRing + Sigma Engine</text>
                  <text x="548" y="88" fill="#94a3b8" font-size="11" font-family="monospace">• Live WS /api/v1/tail</text>
                  <text x="548" y="106" fill="#94a3b8" font-size="11" font-family="monospace">• Cross-Signal Sequence</text>
                  <text x="548" y="124" fill="#94a3b8" font-size="11" font-family="monospace">• Entity Risk &amp; MITRE</text>

                  <line x1="770" y1="82" x2="816" y2="82" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr)" />

                  <rect x="820" y="28" width="210" height="108" rx="8" fill="#171d2b" stroke="#10b981" stroke-width="1.5" />
                  <text x="834" y="54" fill="#10b981" font-size="11" font-family="monospace" font-weight="700">04 COLD STORE</text>
                  <text x="834" y="76" fill="#f8fafc" font-size="13" font-weight="700">Zstd Parquet + .sbidx</text>
                  <text x="834" y="96" fill="#94a3b8" font-size="11" font-family="monospace">XXH3 Bloom + Postings</text>
                  <text x="834" y="114" fill="#94a3b8" font-size="11" font-family="monospace">L0→L1 Compactor (FS/S3)</text>
                </svg>

                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;">
                  ${ARCH_STAGES.map(
                    (s, idx) => `
                    <button type="button" class="arch-stage-btn ${idx === activeArchIdx ? 'active' : ''}" data-arch-idx="${idx}">
                      <div class="mono" style="font-size:10.5px;color:var(--accent-cyan);">${s.step}</div>
                      <div style="font-weight:600;font-size:13px;margin:3px 0;">${s.title}</div>
                      <div class="mono" style="font-size:11px;color:var(--text-muted);">${s.latency}</div>
                    </button>
                  `
                  ).join('')}
                </div>

                <div style="padding:14px;border-radius:7px;background:var(--bg-canvas);border:1px solid var(--border-hairline);">
                  <div style="font-weight:700;margin-bottom:5px;">${stage.title}</div>
                  <div style="color:var(--text-secondary);font-size:13.5px;margin-bottom:10px;">${stage.detail}</div>
                  <pre class="code-block">${stage.framing}</pre>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- FEATURE DEEP-DIVE & COMPARISON -->
        <section id="features" class="section">
          <div class="container" style="display:grid;gap:28px;">
            <div class="section-head" style="margin-bottom:0;">
              <div class="section-tag">Operator Capabilities</div>
              <h2>Why Security &amp; Infrastructure Teams Consolidate onto Siembox</h2>
            </div>

            <div class="grid-3">
              <div class="feature-card">
                <span class="pill pill-rose">Cross-Signal SIEM</span>
                <h3>Trace + Log Attack Correlation</h3>
                <p>
                  Correlate an HTTP 500 database error span in OpenTelemetry with a subsequent
                  <code>/bin/sh</code> egress log sharing the same <code>trace_id</code> or <code>host</code> within a 2-minute window.
                </p>
              </div>
              <div class="feature-card">
                <span class="pill pill-cyan">Zero-Lag SiQL</span>
                <h3>Unified HotRing + Parquet Planner</h3>
                <p>
                  Query events milliseconds after arrival—before Parquet flush—seamlessly merged and deduplicated
                  by monotonic sequence against XXH3 Bloom-pruned cold segments.
                </p>
              </div>
              <div class="feature-card">
                <span class="pill pill-emerald">$0 Self-Hosting</span>
                <h3>Cloudflare Tunnel Ready</h3>
                <p>
                  Run <code>siemboxd</code> on any Linux VM, home lab, or container behind an outbound Cloudflare Tunnel
                  with Argon2id sessions, scoped API keys, and SSRF-hardened webhooks.
                </p>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <span class="mono" style="font-size:12px;">Architecture Comparison Matrix</span>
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
                      <td>Deployment Footprint</td>
                      <td class="mono" style="color:var(--accent-cyan);font-weight:700;">Single ~25 MB Go binary</td>
                      <td>Rust binary</td>
                      <td>Proprietary SaaS</td>
                      <td>Multi-GB JVM cluster</td>
                    </tr>
                    <tr>
                      <td>Cross-Signal Span + Log Sequence SIEM</td>
                      <td><span class="pill pill-emerald">Native Built-in</span></td>
                      <td>Alert queries only</td>
                      <td>$$$ Per-GB Add-on</td>
                      <td>Separate APM &amp; SIEM rules</td>
                    </tr>
                    <tr>
                      <td>Trace Exemplars → Critical-Path Waterfall</td>
                      <td><span class="pill pill-emerald">1-Click Native</span></td>
                      <td>Partial</td>
                      <td>Yes</td>
                      <td>Yes</td>
                    </tr>
                    <tr>
                      <td>MITRE ATT&amp;CK Matrix + Live Rule Replay</td>
                      <td><span class="pill pill-emerald">20 Built-in Rules + Sandbox</span></td>
                      <td>No native MITRE SIEM</td>
                      <td>Yes</td>
                      <td>Yes</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        <!-- 60-SECOND QUICKSTART -->
        <section id="quickstart" class="section">
          <div class="container">
            <div class="section-head">
              <div class="section-tag">60-Second Quickstart</div>
              <h2>Deploy Anywhere with Zero External Dependencies</h2>
              <p class="section-sub">
                Start ingesting OTLP traces, logs, metrics, and Syslog in under a minute.
              </p>
            </div>

            <div class="panel">
              <div class="panel-head">
                <div class="tab-bar">
                  ${Object.entries(QUICKSTART_TABS)
                    .map(
                      ([id, item]) => `
                    <button type="button" class="tab-btn ${id === activeQuickTab ? 'active' : ''}" data-quick-tab="${id}">
                      ${item.label}
                    </button>
                  `
                    )
                    .join('')}
                </div>
                <button type="button" class="btn" id="copy-quickstart-btn" style="padding:5px 11px;font-size:12px;">
                  Copy Commands
                </button>
              </div>
              <div class="panel-body">
                <pre class="code-block" id="quickstart-code" data-lang="${activeQuickTab === 'docker' ? 'yaml' : 'bash'}">${escapeHtml(quick.code)}</pre>
              </div>
            </div>
          </div>
        </section>

        <!-- FULL SIQL REFERENCE -->
        <section id="siql-reference" class="section">
          <div class="container" style="display:grid;gap:18px;">
            <div class="section-head" style="margin-bottom:0;">
              <div class="section-tag">Query Language Specification</div>
              <h2>Complete <code>SiQL</code> Piped Query Reference</h2>
              <p class="section-sub">
                <code>SiQL</code> combines Splunk/KQL ergonomics with automatic <code>.sbidx</code> Bloom &amp; token posting pushdown.
              </p>
            </div>

            <div class="grid-2">
              <div class="panel">
                <div class="panel-head"><span class="mono">Sources, Stages &amp; Functions</span></div>
                <div class="panel-body" style="display:grid;gap:10px;font-size:13px;">
                  <div><strong>Sources:</strong> <code class="mono">logs</code>, <code class="mono">spans</code>, <code class="mono">metrics</code>, <code class="mono">signals</code></div>
                  <div><strong>Piped Stages:</strong> <code class="mono">where</code>, <code class="mono">search</code>, <code class="mono">parse</code>, <code class="mono">json</code>, <code class="mono">stats</code>, <code class="mono">sort by</code>, <code class="mono">limit</code>, <code class="mono">fields</code></div>
                  <div><strong>Aggregations:</strong> <code class="mono">count()</code>, <code class="mono">sum(f)</code>, <code class="mono">avg(f)</code>, <code class="mono">min(f)</code>, <code class="mono">max(f)</code>, <code class="mono">dc(f)</code>, <code class="mono">p50(f)</code>, <code class="mono">p95(f)</code>, <code class="mono">p99(f)</code>, <code class="mono">rate(f)</code></div>
                  <div><strong>Built-in Predicates:</strong> <code class="mono">cidr(attrs.src_ip, "10.0.0.0/8")</code>, <code class="mono">timestamp &gt;= now() - 15m</code>, <code class="mono">=~</code> (RE2 linear-time regex)</div>
                </div>
              </div>

              <div class="panel">
                <div class="panel-head"><span class="mono">Production SiQL Examples</span></div>
                <div class="panel-body">
                  <pre class="code-block" data-lang="siql"># 1. Pruned trace lookup + error filter
logs | where trace_id == "4bf92f3577b34da6a3ce929d0e0e4736" and severity == "ERROR"

# 2. External CIDR SSH failures bucketed by 1m
logs | search "Failed password"
     | where not cidr(attrs.src_ip, "10.0.0.0/8")
     | stats count() as fails, dc(attrs.user) by attrs.src_ip, bin(timestamp, 1m)
     | sort by fails desc | limit 25

# 3. Microservice p95 &amp; p99 tail latency
spans | where kind == "SERVER"
      | stats count(), p95(duration_ns), p99(duration_ns) by service</pre>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- SIGMA + CORRELATION YAML REFERENCE -->
        <section id="sigma-reference" class="section">
          <div class="container" style="display:grid;gap:18px;">
            <div class="section-head" style="margin-bottom:0;">
              <div class="section-tag">Detection Engineering</div>
              <h2>Sigma + Cross-Signal Correlation YAML Reference</h2>
              <p class="section-sub">
                Author standard Sigma rules with field modifiers (<code>|contains</code>, <code>|all</code>, <code>|startswith</code>, <code>|endswith</code>, <code>|re</code>, <code>|cidr</code>, <code>|gt</code>, <code>|lte</code>)
                plus stateful streaming <code>correlation:</code> blocks.
              </p>
            </div>

            <div class="grid-2">
              <div class="panel">
                <div class="panel-head">
                  <span class="mono">Cross-Signal Sequence (Span → Log)</span>
                  <span class="pill pill-rose">sequence</span>
                </div>
                <div class="panel-body">
                  <pre class="code-block" data-lang="yaml">title: HTTP 500 SQLi Span Followed by Shell Egress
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
  - attack.t1190</pre>
                </div>
              </div>

              <div class="panel">
                <div class="panel-head">
                  <span class="mono">Threshold, First-Seen &amp; Z-Score Anomaly</span>
                  <span class="pill pill-cyan">stateful</span>
                </div>
                <div class="panel-body">
                  <pre class="code-block" data-lang="yaml"># Sliding-window brute-force / credential stuffing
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

# Streaming Welford z-score egress spike
correlation:
  type: anomaly
  group_by: [service]
  metric_field: bytes_out
  z_score: 3.5
  min_samples: 20</pre>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer class="site-footer">
        <div class="container">
          <h2 style="margin:0 0 10px;font-size:24px;">Ready to Inspect Live Telemetry &amp; Attack Chains?</h2>
          <p style="color:var(--text-secondary);margin:0 0 22px;">
            Explore the read-only live demo workspace or deploy Siembox on your own infrastructure in 60 seconds.
          </p>
          <div style="display:flex;justify-content:center;gap:12px;flex-wrap:wrap;">
            <a class="btn btn-primary" href="${cloudflareConfig.vars.CONSOLE_URL}">
              Open app.siembox.com Console →
            </a>
            <a class="btn" href="${cloudflareConfig.vars.GITHUB_REPO_URL}" target="_blank" rel="noreferrer">
              View Source on GitHub (Apache-2.0)
            </a>
          </div>
          <div class="mono" style="margin-top:28px;font-size:11.5px;color:var(--text-muted);">
            Siembox · Unified OTLP Observability &amp; Streaming Sigma SIEM · Hosted on Cloudflare Workers Static Assets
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

    const copyBtn = document.getElementById('copy-quickstart-btn');
    copyBtn?.addEventListener('click', () => {
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(QUICKSTART_TABS[activeQuickTab].code);
      }
      copyBtn.textContent = 'Copied!';
      setTimeout(() => {
        copyBtn.textContent = 'Copy Commands';
      }, 1500);
    });
  };

  draw();
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

renderSite();
