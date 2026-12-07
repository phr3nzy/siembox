import type { CodeLang } from '@siembox/ui/dom';

export type DocBlock =
  | { type: 'p'; text: string }
  | { type: 'list'; ordered?: boolean; items: string[] }
  | { type: 'code'; lang: CodeLang; title?: string; code: string }
  | { type: 'table'; headers: string[]; rows: string[][] }
  | { type: 'callout'; tone: 'info' | 'warn'; title: string; text: string };

export interface DocSection {
  id: string;
  heading: string;
  blocks: DocBlock[];
}

export interface DocGuide {
  slug: string;
  group: 'Foundation' | 'Data & Security' | 'Platform & Ops';
  title: string;
  shortTitle: string;
  summary: string;
  sections: DocSection[];
}

export const DOC_GUIDES: DocGuide[] = [
  {
    slug: 'install-quickstart',
    group: 'Foundation',
    title: 'Install & quickstart',
    shortTitle: 'Install & quickstart',
    summary:
      'Deploy Siembox as a single CGO_ENABLED=0 Go binary with systemd, Docker Compose, or Cloudflare Tunnel, then finish initial setup with the Guided Setup Wizard.',
    sections: [
      {
        id: 'single-binary',
        heading: 'Build and run the static binary',
        blocks: [
          {
            type: 'p',
            text: 'Siembox compiles into two pure-Go static binaries: `siemboxd` (ingest, WAL, HotRing, Parquet compactor, Sigma SIEM, MCP server, and embedded React console) and `siembox` (operator CLI and MCP stdio bridge). No external database or message broker is required.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Build from source and start a local workspace',
            code: `git clone https://github.com/phr3nzy/siembox.git
cd siembox
make build

./bin/siemboxd \\
  --data-dir ./data \\
  --listen-addr 127.0.0.1:8080 \\
  --grpc-addr 127.0.0.1:4317 \\
  --metrics-addr 127.0.0.1:9090 \\
  --single-org \\
  --demo-workspace`,
          },
          {
            type: 'p',
            text: 'On first boot with `--single-org`, `siemboxd` provisions the default organization, writes a `0600` AES-256-GCM keyfile at `./data/master.key` if `SIEMBOX_ENCRYPTION_KEY` is unset, and prints one-time bootstrap `sbx_adm_` and `sbx_ing_` API keys to stdout.',
          },
          {
            type: 'table',
            headers: ['Flag', 'Default', 'Purpose'],
            rows: [
              ['`--data-dir`', '`./data`', 'WAL, SQLite control plane (`meta.db`), local Parquet segments, and S3/R2 blob cache.'],
              ['`--listen-addr`', '`:8080`', 'Unified HTTP listener for Console SPA, REST API, OTLP HTTP, NDJSON, Syslog, and `/mcp`.'],
              ['`--grpc-addr`', '`:4317`', 'OpenTelemetry OTLP gRPC receiver for logs, traces, and metrics.'],
              ['`--metrics-addr`', '`127.0.0.1:9090`', 'Dedicated Prometheus `/metrics` listener isolated from Console `/metrics` and tunnels. Set `""` to disable.'],
              ['`--single-org`', '`false`', 'Auto-provisions one tenant and omits workspace slug selection on login.'],
              ['`--demo-workspace`', '`false`', 'Seeds a synthetic commerce stack (`storefront-web`, `checkout-api`, `orders-db`) in read-only mode with all mutation controls disabled until signed in.'],
            ],
          },
          {
            type: 'p',
            text: 'Configuration precedence follows a strict order: built-in defaults < YAML file (`--config` or `SIEMBOX_CONFIG`) < `SIEMBOX_*` environment variables < CLI flags.',
          },
        ],
      },
      {
        id: 'setup-wizard',
        heading: 'First-run guided setup wizard',
        blocks: [
          {
            type: 'p',
            text: 'Open `http://127.0.0.1:8080` after starting `siemboxd`. When a non-demo tenant has zero human owners, sign in with the bootstrap `sbx_adm_` token or create the first owner offline via CLI:',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Create initial owner user via CLI',
            code: `./bin/siembox --data-dir ./data users create \\
  --tenant default \\
  --email sre@acme-shop.com \\
  --password "$OWNER_PASSWORD" \\
  --role owner`,
          },
          {
            type: 'list',
            ordered: true,
            items: [
              'Workspace and storage: name the workspace, pick Local Disk, AWS S3, or Cloudflare R2, optionally attach Cloudflare K2 Streams, and set retention days.',
              'Connect stack: add GitHub, GitLab, AWS, or Cloudflare credentials, run resource discovery, and bind repositories to running services.',
              'Team and AI agents: invite users with scoped RBAC roles (`admin`, `operator`, `analyst`, `viewer`) and optionally mint an `sbx_agt_` MCP key.',
              'Verify and launch: confirm `/healthz`, ingest readiness, and land on the `Posture` view. Press `Ctrl+,` anytime to reopen global Settings.',
            ],
          },
        ],
      },
      {
        id: 'systemd',
        heading: 'Systemd production unit',
        blocks: [
          {
            type: 'p',
            text: 'The repository ships a hardened systemd unit (`deploy/systemd/siemboxd.service`) using `ProtectSystem=strict`, `NoNewPrivileges=true`, and a dedicated `StateDirectory=siembox`.',
          },
          {
            type: 'code',
            lang: 'ini',
            title: 'deploy/systemd/siemboxd.service',
            code: `[Unit]
Description=Siembox Unified Observability & SIEM Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=siembox
Group=siembox
StateDirectory=siembox
WorkingDirectory=/var/lib/siembox
EnvironmentFile=-/etc/siembox/siemboxd.env
ExecStart=/usr/local/bin/siemboxd --data-dir /var/lib/siembox --listen-addr 127.0.0.1:8080 --grpc-addr 127.0.0.1:4317 --metrics-addr 127.0.0.1:9090 --single-org
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/siembox

[Install]
WantedBy=multi-user.target`,
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Install binary and enable service',
            code: `sudo install -m 0755 ./bin/siemboxd /usr/local/bin/siemboxd
sudo install -m 0755 ./bin/siembox /usr/local/bin/siembox
sudo bash ./deploy/systemd/install.sh
sudo systemctl status siemboxd`,
          },
        ],
      },
      {
        id: 'docker-compose',
        heading: 'Docker Compose',
        blocks: [
          {
            type: 'p',
            text: 'Run `siemboxd` alongside an optional `cloudflared` sidecar sharing the loopback network namespace so nothing binds publicly on the host.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'deploy/docker/docker-compose.yml',
            code: `services:
  siemboxd:
    image: ghcr.io/phr3nzy/siembox:latest
    container_name: siemboxd
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:4317:4317"
    volumes:
      - siembox_data:/data
    command:
      - "--data-dir=/data"
      - "--listen-addr=:8080"
      - "--grpc-addr=:4317"
      - "--metrics-addr=127.0.0.1:9090"
      - "--single-org"
    environment:
      SIEMBOX_ENCRYPTION_KEY: "\${SIEMBOX_ENCRYPTION_KEY:-}"
      SIEMBOX_ADMIN_BOOTSTRAP_TOKEN: "\${SIEMBOX_ADMIN_BOOTSTRAP_TOKEN:-}"

  cloudflared:
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    network_mode: "service:siemboxd"
    depends_on:
      - siemboxd
    command: tunnel --no-autoupdate run --token \${CLOUDFLARE_TUNNEL_TOKEN}

volumes:
  siembox_data:`,
          },
        ],
      },
      {
        id: 'cloudflare-tunnel',
        heading: 'Cloudflare Tunnel ingress',
        blocks: [
          {
            type: 'p',
            text: 'Expose your console and ingest endpoints through Cloudflare Tunnel with zero open inbound firewall ports. Keep `--metrics-addr` bound to `127.0.0.1:9090` and excluded from tunnel ingress rules.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Preview and apply tunnel ingress rules',
            code: `export CF_TUNNEL_ID="00000000-0000-0000-0000-000000000000"
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
export CLOUDFLARE_API_TOKEN="your-tunnel-edit-token"

# Dry-run first (no API calls)
./deploy/cloudflare/configure-tunnel.sh

# Push ingress rules for app.siembox.com and ingest.siembox.com
./deploy/cloudflare/configure-tunnel.sh --apply`,
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Verify CLI connectivity and ingest throughput',
            code: `export SIEMBOX_URL="http://127.0.0.1:8080"
export SIEMBOX_TOKEN="sbx_adm_..."

./bin/siembox query 'logs | stats count() by service' --format table
./bin/siembox bench --workers 4 --batches 20 --batch-size 250`,
          },
        ],
      },
    ],
  },
  {
    slug: 'telemetry-ingestion',
    group: 'Foundation',
    title: 'Telemetry ingestion',
    shortTitle: 'Telemetry ingestion',
    summary:
      'Stream OpenTelemetry logs, traces, and metrics over HTTP or gRPC, forward Prometheus remote-write metrics, and ship journald, SSH, nginx, Cloudflare WAF, and AWS CloudTrail logs.',
    sections: [
      {
        id: 'ingest-endpoints',
        heading: 'Ingest endpoints and limits',
        blocks: [
          {
            type: 'p',
            text: 'Every ingest endpoint authenticates via `Authorization: Bearer sbx_ing_...`, enforces per-tenant byte-rate and burst limits, checks tenant disk quota before commit, and caps compressed and decompressed request bodies at 16 MiB via `io.LimitReader`.',
          },
          {
            type: 'table',
            headers: ['Protocol / Format', 'Endpoint / Port', 'Encoding'],
            rows: [
              ['OTLP HTTP Logs', '`POST /v1/logs`', 'Protobuf (`application/x-protobuf`) or JSON; gzip/zstd'],
              ['OTLP HTTP Traces', '`POST /v1/traces`', 'Protobuf or JSON; gzip/zstd'],
              ['OTLP HTTP Metrics', '`POST /v1/metrics`', 'Protobuf or JSON; gauges, counters, histograms, exemplars'],
              ['OTLP gRPC', '`grpc://host:4317`', 'Standard `opentelemetry.proto.collector.*` services with `authorization` metadata'],
              ['NDJSON / Cloud Logs', '`POST /api/v1/ingest/ndjson`', 'Newline-delimited JSON, AWS WAFv2, CloudTrail, Cloudflare Logpush, nginx JSON'],
              ['Syslog / CEF', '`POST /api/v1/ingest/syslog`', 'RFC5424, RFC3164, and ArcSight CEF batches'],
              ['Security Scans', '`POST /api/v1/ingest/scan`', 'SARIF 2.1.0, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, ZAP, Prowler, ASFF'],
            ],
          },
        ],
      },
      {
        id: 'otlp-sdks',
        heading: 'OTLP HTTP and gRPC instrumentation',
        blocks: [
          {
            type: 'p',
            text: 'Point any OpenTelemetry SDK (Node.js, Go, Python, Rust, Java) directly at `siemboxd`. Set `service.name`, `deployment.environment`, and `container.image.digest` resource attributes to enable automatic Posture drift correlation.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Standard OpenTelemetry SDK environment variables',
            code: `export OTEL_SERVICE_NAME="checkout-api"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf"
export OTEL_EXPORTER_OTLP_ENDPOINT="https://ingest.siembox.com"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer sbx_ing_your_key"
export OTEL_RESOURCE_ATTRIBUTES="deployment.environment=prod,container.image.digest=sha256:7f31a92c4019e8b12a880019c4d2e01a"`,
          },
          {
            type: 'code',
            lang: 'go',
            title: 'Direct Go SDK ingestion (pkg/sdk)',
            code: `cli := sdk.New("https://ingest.siembox.com", os.Getenv("SIEMBOX_INGEST_KEY"), sdk.WithGzip(true))
err := cli.SendLogs(ctx, []model.LogRecord{{
    Timestamp: time.Now().UnixNano(),
    Severity:  "ERROR",
    Service:   "checkout-api",
    Body:      "payment gateway timeout",
    Attrs:     map[string]string{"http.route": "/v1/orders", "order.id": "ord_9182"},
}})`,
          },
        ],
      },
      {
        id: 'prometheus-remote-write',
        heading: 'Prometheus remote-write to OTLP metrics',
        blocks: [
          {
            type: 'p',
            text: 'Siembox stores metrics natively through OTLP `/v1/metrics` with trace exemplars. Forward existing Prometheus scrape targets or `remote_write` pipelines into Siembox using an OpenTelemetry Collector receiver or Prometheus native OTLP export.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'OpenTelemetry Collector: prometheusremotewrite -> Siembox OTLP',
            code: `receivers:
  prometheusremotewrite:
    endpoint: 127.0.0.1:9201

processors:
  batch:
    timeout: 5s
    send_batch_size: 2048

exporters:
  otlphttp/siembox:
    endpoint: https://ingest.siembox.com
    compression: gzip
    headers:
      Authorization: "Bearer \${SIEMBOX_INGEST_KEY}"

service:
  pipelines:
    metrics:
      receivers: [prometheusremotewrite]
      processors: [batch]
      exporters: [otlphttp/siembox]`,
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'prometheus.yml remote_write target',
            code: `remote_write:
  - url: http://127.0.0.1:9201/api/v1/write
    send_exemplars: true
    queue_config:
      max_samples_per_send: 2000`,
          },
        ],
      },
      {
        id: 'ndjson-host-collectors',
        heading: 'Systemd journald, SSH, and nginx collectors',
        blocks: [
          {
            type: 'p',
            text: 'Ship Linux host logs (journald, SSH auth, nginx JSON access logs) with Vector, Fluent Bit, or a lightweight curl pipe into `/api/v1/ingest/ndjson` or `/api/v1/ingest/syslog`.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'Vector config for journald, SSH auth, and nginx JSON',
            code: `sources:
  journald:
    type: journald
    include_units: ["sshd.service", "nginx.service", "docker.service"]
  nginx_access:
    type: file
    include: ["/var/log/nginx/access.json.log"]

transforms:
  parse_nginx:
    type: remap
    inputs: ["nginx_access"]
    source: |
      . = parse_json!(.message)
      .service = "storefront-edge"

sinks:
  siembox_ndjson:
    type: http
    inputs: ["journald", "parse_nginx"]
    uri: "https://ingest.siembox.com/api/v1/ingest/ndjson"
    compression: gzip
    encoding:
      codec: json
    framing:
      method: newline_delimited
    request:
      headers:
        Authorization: "Bearer \${SIEMBOX_INGEST_KEY}"`,
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Send RFC5424 / SSH syslog lines directly',
            code: `curl -fsS -X POST https://ingest.siembox.com/api/v1/ingest/syslog \\
  -H "Authorization: Bearer $SIEMBOX_INGEST_KEY" \\
  -H "Content-Type: text/plain" \\
  --data-binary $'<38>1 2026-11-30T10:15:00Z prod-edge-01 sshd 4412 - - Failed password for invalid user admin from 198.51.100.42 port 51204 ssh2\n'`,
          },
        ],
      },
      {
        id: 'edge-cloud-collectors',
        heading: 'Cloudflare WAF Logpush and AWS CloudTrail',
        blocks: [
          {
            type: 'p',
            text: '`POST /api/v1/ingest/ndjson` auto-normalizes Cloudflare Logpush (`EdgeStartTimestamp`, `ClientIP`, `ClientRequestHost`, `FirewallMatchesActions`), AWS WAFv2 JSON logs, and AWS CloudTrail event records into structured log attributes used by built-in Sigma rules.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Cloudflare Logpush HTTP destination',
            code: `# Configure destination URL in Cloudflare Dashboard or API:
# https://ingest.siembox.com/api/v1/ingest/ndjson?header_Authorization=Bearer%20sbx_ing_your_key

# Verify with a sample AWS CloudTrail NDJSON event:
curl -fsS -X POST https://ingest.siembox.com/api/v1/ingest/ndjson \\
  -H "Authorization: Bearer $SIEMBOX_INGEST_KEY" \\
  -H "Content-Type: application/x-ndjson" \\
  --data '{"eventTime":"2026-11-30T10:20:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","sourceIPAddress":"198.51.100.42","userIdentity":{"arn":"arn:aws:iam::123456789012:user/deploy-bot"}}'`,
          },
        ],
      },
    ],
  },
  {
    slug: 'tiered-storage',
    group: 'Data & Security',
    title: 'Tiered storage: Local, AWS S3, Cloudflare R2 & K2 Streams',
    shortTitle: 'Storage: S3, R2 & K2',
    summary:
      'Combine sub-millisecond local WAL and HotRing ingest with Zstd Parquet + .sbidx cold storage on AWS S3 or Cloudflare R2, a 256 KiB aligned LRU Range Cache, zero-downtime backend switchover, and Cloudflare K2 Streams.',
    sections: [
      {
        id: 'storage-architecture',
        heading: 'Hot-to-cold storage architecture',
        blocks: [
          {
            type: 'p',
            text: 'Siembox splits telemetry across three tightly coupled tiers so writes stay fast on local NVMe while long-term history scales cheaply in object storage:',
          },
          {
            type: 'list',
            items: [
              'Binary WAL (`SBWL` magic + Castagnoli CRC32C): every ingest batch receives a monotonic per-tenant `uint64` sequence number and fsync-safe framing. Torn trailing frames after power loss truncate cleanly on replay.',
              'HotRing (`256 MiB` global, `64 MiB` per-tenant default): lock-lean in-memory ring serving live WebSocket `/api/v1/tail`, zero-lag SiQL queries, and O(k) trace lookups via a secondary `traceID -> slots` index (`14.1 µs` vs `2.22 ms` in v1.6.1).',
              'Cold Parquet + `.sbidx`: flushed every `10s` or `32 MiB` into Zstd-compressed Apache Parquet files paired with `.sbidx` sidecars containing XXH3 Bloom filters (`trace_id`, `span_id`, `service`, `host`, `user`, `src_ip`) and token-to-row-group bitsets.',
              '`CachedBlobStore` LRU Range Cache (`<DataDir>/cache/blobs`, default `1 GiB`): wraps S3/R2 with a 256 KiB aligned coalescing `RangeReaderAt` and Parquet footer tail prefetch so `parquet.OpenFile` issues 1 to 2 HTTP `Range` requests per cold segment instead of dozens of small round-trips.',
            ],
          },
        ],
      },
      {
        id: 's3-r2-config',
        heading: 'Configure AWS S3 and Cloudflare R2',
        blocks: [
          {
            type: 'p',
            text: '`S3Store` speaks native AWS SigV4 with zero external cloud SDK dependencies. It supports virtual-hosted style for AWS S3, path style for Cloudflare R2 and MinIO, STS `SessionToken` (`X-Amz-Security-Token`), pooled HTTP keep-alive connections (`128` max idle / `64` per host), and exponential jitter retries on HTTP `429` and `5xx`.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Cloudflare R2 ($0 egress) environment configuration',
            code: `export SIEMBOX_STORAGE_BACKEND="r2"
export SIEMBOX_S3_ENDPOINT="https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
export SIEMBOX_S3_REGION="auto"
export SIEMBOX_S3_BUCKET="siembox-cold-prod"
export SIEMBOX_S3_PREFIX="prod/v2"
export SIEMBOX_S3_ACCESS_KEY="<R2_ACCESS_KEY_ID>"
export SIEMBOX_S3_SECRET_KEY="<R2_SECRET_ACCESS_KEY>"
export SIEMBOX_S3_PATH_STYLE="true"
export SIEMBOX_OBJECT_CACHE_BYTES="2147483648"  # 2 GiB local LRU range cache`,
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'AWS S3 with optional STS session token',
            code: `export SIEMBOX_STORAGE_BACKEND="s3"
export SIEMBOX_S3_REGION="eu-west-1"
export SIEMBOX_S3_BUCKET="acme-siembox-telemetry"
export SIEMBOX_S3_PREFIX="eu-west-1"
export SIEMBOX_S3_ACCESS_KEY="<AWS_ACCESS_KEY_ID>"
export SIEMBOX_S3_SECRET_KEY="<AWS_SECRET_ACCESS_KEY>"
export SIEMBOX_S3_SESSION_TOKEN="<OPTIONAL_STS_TOKEN>"
export SIEMBOX_S3_PATH_STYLE="false"`,
          },
        ],
      },
      {
        id: 'zero-downtime-switchover',
        heading: 'Zero-downtime Local-to-S3/R2 switchover',
        blocks: [
          {
            type: 'p',
            text: 'Cold object storage is instance-wide and can switch live from `local` to `s3` or `r2` via environment variables or Settings -> Storage & Retention (owner role in `--single-org`).',
          },
          {
            type: 'p',
            text: 'Each row in SQLite `segments` records its `storage_backend` (`local`, `s3`, or `r2`). After switching to R2 or S3, newly flushed and compacted segments write directly to the remote bucket while pre-existing `local` segments remain readable via local fallback until normal retention pruning removes them. No bulk backfill or downtime is needed.',
          },
          {
            type: 'callout',
            tone: 'info',
            title: 'No double cold storage',
            text: 'Once switched to S3 or R2, remote object storage is the single source of truth for new cold segments. Local disk holds only active WAL files, SQLite metadata, and the bounded `CachedBlobStore` LRU cache.',
          },
        ],
      },
      {
        id: 'cloudflare-k2',
        heading: 'Cloudflare K2 Streams consumer and mirror',
        blocks: [
          {
            type: 'p',
            text: 'Siembox integrates natively with Cloudflare K2 Streams (`https://<STREAM_ID>.k2.cloudflarestorage.com`) for both durable upstream log consumption and asynchronous outbound mirroring.',
          },
          {
            type: 'list',
            items: [
              'Consumer lifecycle: `K2Consumer` ensures an idempotent subscription (`POST /subscriptions`), polls up to `1000` records per batch (`POST /subscriptions/{id}/consume`), decodes base64 payloads through NDJSON/Syslog/OTLP parsers, extends leases (`POST /subscriptions/{id}/batches/{batch_id}/extend`) when processing exceeds `2m`, acknowledges (`POST /subscriptions/{id}/batches/{batch_id}/ack`) only after durable WAL/HotRing commit, and `nack`s (`POST /subscriptions/{id}/batches/{batch_id}/nack`) on transient failures.',
              'Quota-aware backoff: before committing a consumed batch, Siembox checks `AllowIngest`. On `ErrQuotaExceeded`, the consumer pauses `30s` instead of tight-looping `nack` requests.',
              'Async mirror producer and echo guard: `K2Producer` mirrors selected streams (`logs`, `signals`, `stories`) via an async bounded queue (`POST /produce`) so ingest latency never degrades during K2 outages. Every mirrored record carries `X-Siembox-Origin: k2-mirror`, which `K2Consumer` skips to prevent echo loops.',
            ],
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Enable Cloudflare K2 consumer and signal/story mirror',
            code: `export SIEMBOX_K2_STREAM_ID="<K2_STREAM_ID>"
export SIEMBOX_K2_TOKEN="<CLOUDFLARE_K2_BEARER_TOKEN>"
export SIEMBOX_K2_TENANT_SLUG="default"
export SIEMBOX_K2_START_AT="latest"             # earliest | latest
export SIEMBOX_K2_CONSUME_ENABLED="true"
export SIEMBOX_K2_PRODUCE_ENABLED="true"
export SIEMBOX_K2_MIRROR_SIGNALS="signals,stories"`,
          },
        ],
      },
      {
        id: 'retention-cost',
        heading: 'Retention, compaction, and cost controls',
        blocks: [
          {
            type: 'p',
            text: 'Control cold storage spend with per-signal retention windows, per-tenant quota ceilings, and Zstd Parquet compaction (typically 8x to 12x compression on JSON/OTLP telemetry).',
          },
          {
            type: 'table',
            headers: ['Variable / Setting', 'Default', 'Behavior'],
            rows: [
              ['`SIEMBOX_RETENTION_LOGS_DAYS`', '`30`', 'Expires cold log and span Parquet segments older than N days from SQLite and their recorded `storage_backend`.'],
              ['`SIEMBOX_RETENTION_METRICS_DAYS`', '`90`', 'Expires cold metric and security signal segments older than N days.'],
              ['`SIEMBOX_TENANT_DISK_QUOTA_BYTES`', '`10 GiB`', 'Platform ceiling for tenant storage; Settings and MCP `siembox_update_retention` clamp strictly `<=` this ceiling.'],
              ['`SIEMBOX_FLUSH_INTERVAL` / `SIEMBOX_FLUSH_MAX_BYTES`', '`10s` / `32 MiB`', 'Controls L0 segment size before background L0-to-L1 compaction.'],
            ],
          },
        ],
      },
    ],
  },
  {
    slug: 'posture-scans',
    group: 'Data & Security',
    title: 'Posture, Service & Threat Map & 7-pillar security scans',
    shortTitle: 'Posture & 7-pillar scans',
    summary:
      'Correlate SARIF, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, OWASP ZAP, Prowler, AWS Security Hub, and Docker Scout findings against running containers, image digests, and live Attack Stories.',
    sections: [
      {
        id: 'seven-pillars',
        heading: 'Supported 7-pillar scanners',
        blocks: [
          {
            type: 'p',
            text: 'Upload CI/CD and cloud posture reports with `siembox scan upload` or `POST /api/v1/ingest/scan`. Siembox auto-detects native report schemas, deduplicates fingerprints across commits, reconciles fixed findings automatically, and maps issues onto live services.',
          },
          {
            type: 'table',
            headers: ['Pillar', 'Tools / Formats', 'Auto-reconcile default'],
            rows: [
              ['SCA & Containers', 'Trivy (`trivy`), Docker Scout (`docker scout cves --format sarif`, upload with `--scanner docker-scout`)', 'Enabled (`--reconcile=true`)'],
              ['SAST (Source Code)', 'Semgrep (`semgrep`), SARIF 2.1.0 (`sarif`)', 'Enabled'],
              ['Secrets', 'Gitleaks (`gitleaks`) with server-side secret value redaction', 'Enabled'],
              ['Infrastructure as Code', 'Checkov (`checkov`), Trivy Dockerfile/Terraform config', 'Enabled'],
              ['DAST (Live Probes)', 'Nuclei (`nuclei`), OWASP ZAP (`zap`)', 'Disabled (additive per target URL)'],
              ['Cloud CSPM', 'Prowler (`prowler`), AWS Security Hub (`asff`)', 'Disabled (additive per account/region)'],
              ['Runtime Behavioral', 'Built-in egress, TLS CA, WAF penetration, and image digest drift radar', 'Continuous'],
            ],
          },
        ],
      },
      {
        id: 'scan-cli',
        heading: 'Upload scans with redacted source context',
        blocks: [
          {
            type: 'p',
            text: 'Pass `--attach-source` to attach redacted ±3-line code excerpts around matching file paths and line numbers when a scanner omits snippets. GitHub Actions and GitLab CI provenance (`repo`, `branch`, `commit`, `pipeline-id`) populate automatically.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Upload multi-pillar CI reports and gate builds on critical findings',
            code: `# Export Docker Scout as SARIF alongside Trivy, Semgrep, Gitleaks, and Checkov
docker scout cves --format sarif --output docker-scout.sarif acme/checkout-api:main

siembox --url https://ingest.siembox.com --token "$SIEMBOX_INGEST_KEY" \\
  scan upload \\
  --service checkout-api \\
  --env prod \\
  --image-digest "sha256:7f31a92c4019e8b12a880019c4d2e01a" \\
  --attach-source \\
  --fail-on critical \\
  trivy.json semgrep.json gitleaks.json checkov.json docker-scout.sarif

# Inspect open critical findings from CLI
siembox scan list --status open --severity critical --format table`,
          },
        ],
      },
      {
        id: 'runtime-drift',
        heading: 'Runtime container digest drift',
        blocks: [
          {
            type: 'p',
            text: 'When OTLP spans or logs report `container.image.digest`, Siembox compares the running digest against the latest authoritative passing `main` scan for that service:',
          },
          {
            type: 'list',
            items: [
              '`verified`: running digest matches the latest passing `main` container scan.',
              '`drifted`: running digest differs from the latest passing scan (or matches an older gate-failed digest such as `checkout-api` running a stale vulnerable `jsonwebtoken` image).',
              '`unscanned` / `uninstrumented`: workload emits runtime telemetry without any scanned container digest, or has not yet reported runtime telemetry (shown as unknown rather than verified).',
            ],
          },
        ],
      },
      {
        id: 'toxic-combinations',
        heading: 'Toxic Combinations and live Attack Stories',
        blocks: [
          {
            type: 'p',
            text: 'Individual CVEs create alert fatigue. Siembox evaluates deterministic 2-hop Toxic Combinations by joining graph topology, runtime exposure, container drift, and cloud misconfigurations:',
          },
          {
            type: 'list',
            items: [
              'Internet-exposed service (`storefront-web` or `checkout-api`) receiving edge traffic with an open critical SAST/SCA or live DAST finding.',
              'Drifted production container talking directly to a datastore (`orders-db`) flagged by Checkov (`CKV_AWS_24`) or Prowler (`rds_instance_no_public_access`).',
              'Active Attack Stories fuse WAF blocks, anomalous trace spans, linked source code findings, first-seen egress destinations, and unexpected TLS CA issuers into an ordered MITRE ATT&CK timeline with 1-click Case promotion.',
            ],
          },
        ],
      },
      {
        id: 'map-and-inspector',
        heading: 'Service & Threat Map and Asset Inspector',
        blocks: [
          {
            type: 'p',
            text: 'Open `Posture` (Nav `1` or chord `G` then `P`) to inspect the full attack surface from external actors and WAF edges through running services to datastores and outbound egress.',
          },
          {
            type: 'list',
            items: [
              'Canvas navigation: click-drag empty space to pan, pinch with two fingers on touchpads/touchscreens, or hold `Ctrl + scrollwheel` to zoom (`0.4x` to `2.2x`) anchored under the cursor while plain scroll continues scrolling the page.',
              'Toolbar & keyboard controls: use `-`, `100%`, `+`, `Fit`, `Reset`, and `Fullscreen` (`Escape` exits) in the top-right corner of the map. Dragging any node scales `1:1` by `1 / zoom`; focused nodes also support `i` (or `Shift+F10`) to open the Asset Inspector and `Alt + Arrow` keys to reposition nodes.',
              'Asset Inspector: click any node to open its structured dossier with expandable key-value cards showing containers, digest drift status, risk factors, redacted offending source lines, correlated traces, and Trust Baseline controls.',
            ],
          },
        ],
      },
      {
        id: 'console-shortcuts-span-inspector',
        heading: 'Console navigation, shortcuts & Span Inspector',
        blocks: [
          {
            type: 'p',
            text: 'The embedded Console SPA (built on the shared `@siembox/ui` design system) provides a global keyboard router for switching views, opening the Command Palette, and pivoting from Posture findings into the structured Span Inspector.',
          },
          {
            type: 'table',
            headers: ['Shortcut', 'Action'],
            rows: [
              ['`Ctrl/Cmd + K`', 'Open or close the Command Palette (views, SiQL presets, recent traces, and settings).'],
              ['`Ctrl/Cmd + ,`', 'Open Workspace Settings (Storage & Retention, Integrations, RBAC, AI Agents, and Webhooks).'],
              ['`1` – `8`', 'Jump directly to views `1` Posture, `2` Overview, `3` Explorer, `4` Traces, `5` Metrics, `6` SIEM, `7` Command, `8` Onboarding.'],
              ['`G` then `P/O/E/T/M/S/C/K`', 'Chord navigation to Posture (`P`), Overview (`O`), Explorer (`E`), Traces (`T`), Metrics (`M`), SIEM (`S`), Command (`C`), or Onboarding (`K`).'],
              ['`/` or `Escape`', 'Focus the active search/SiQL input (`/`), or close modals, drawers, and inspectors (`Escape`).'],
            ],
          },
          {
            type: 'p',
            text: 'In `Traces` (Nav `4` or `G` then `T`), selecting any trace opens the Trace Waterfall alongside the structured Span Inspector: inspect span timing, HTTP/DB attributes with 1-click copy, correlated logs, service dependency topology, and raw JSON.',
          },
        ],
      },
    ],
  },
  {
    slug: 'native-integrations',
    group: 'Data & Security',
    title: 'Native integrations',
    shortTitle: 'Native integrations',
    summary:
      'Connect GitHub, GitLab, AWS, and Cloudflare accounts in Settings, auto-discover repositories and cloud assets, and bind codebases to running runtime services.',
    sections: [
      {
        id: 'integrations-hub',
        heading: 'Integrations Hub and secret handling',
        blocks: [
          {
            type: 'p',
            text: 'Manage provider connections from Settings (`Ctrl+,`) under Connected Repos and Cloud & Edge, or via `/api/v1/integrations`. Every provider token and secret key is encrypted at rest with AES-256-GCM (`enc:v1:...`), never returned in `GET` responses, and scrubbed before writing to `audit_logs`. Custom enterprise base URLs pass SSRF validation before outbound discovery calls.',
          },
          {
            type: 'table',
            headers: ['Provider', 'Auth credentials', 'Discovered resources'],
            rows: [
              ['GitHub', 'PAT or Fine-Grained Token (+ optional GitHub Enterprise URL)', 'Repositories, default branches, primary languages'],
              ['GitLab', 'Project or Group Access Token (+ self-hosted URL)', 'Projects (`membership=true`), branches, namespaces'],
              ['AWS', 'Access Key + Secret Key (+ optional STS Session Token, Region)', 'ECS Clusters/Services, RDS DB Instances, ElastiCache clusters, WAFv2 WebACLs'],
              ['Cloudflare', 'Cloudflare API Token + Account ID (+ optional R2 S3 keys)', 'Zones, WAF rulesets, R2 buckets, Cloudflare K2 Streams'],
            ],
          },
        ],
      },
      {
        id: 'github-gitlab',
        heading: 'GitHub and GitLab CI workflows',
        blocks: [
          {
            type: 'p',
            text: 'After connecting GitHub or GitLab and running `POST /api/v1/integrations/{id}/discover`, select monitored repositories and copy the generated CI scan job directly into your pipeline.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: '.github/workflows/siembox-security.yml',
            code: `name: Siembox Security Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy, Semgrep, and Gitleaks
        run: |
          trivy fs --format json --output trivy.json .
          semgrep scan --config auto --json --output semgrep.json .
          gitleaks detect --no-git --report-format json --report-path gitleaks.json || true
      - name: Upload to Siembox with source excerpts
        env:
          SIEMBOX_URL: https://ingest.siembox.com
          SIEMBOX_TOKEN: \${{ secrets.SIEMBOX_INGEST_KEY }}
        run: |
          siembox scan upload \\
            --service checkout-api \\
            --env prod \\
            --attach-source \\
            --fail-on critical \\
            trivy.json semgrep.json gitleaks.json`,
          },
          {
            type: 'code',
            lang: 'yaml',
            title: '.gitlab-ci.yml scan stage',
            code: `siembox_scan:
  stage: test
  script:
    - trivy fs --format json --output trivy.json .
    - semgrep scan --config auto --json --output semgrep.json .
    - siembox scan upload --service checkout-api --attach-source --fail-on critical trivy.json semgrep.json
  variables:
    SIEMBOX_URL: "https://ingest.siembox.com"`,
          },
        ],
      },
      {
        id: 'aws-cloudflare',
        heading: 'AWS SigV4 and Cloudflare resource discovery',
        blocks: [
          {
            type: 'p',
            text: 'The AWS integration uses Siembox’s built-in SigV4 HTTP client (zero AWS SDK bloat) to enumerate ECS services, RDS instances, ElastiCache clusters, and WAFv2 WebACLs. Discovered ARNs and endpoints automatically populate `asset_mappings` (`cloud_arn_prefix`, `waf_webacl`, `db_host`).',
          },
          {
            type: 'p',
            text: 'The Cloudflare integration discovers Zones, WAF rulesets, R2 buckets, and K2 Streams via Bearer API Token. Picking a discovered R2 bucket pre-fills `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` and `region: auto` (prompting for R2 S3 Access Key/Secret Key since R2’s S3 API uses AWS4-HMAC-SHA256). Attaching a discovered K2 Stream starts a per-tenant `K2Consumer` immediately.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Trigger integration discovery via API',
            code: `curl -fsS -X POST "https://app.siembox.com/api/v1/integrations/int_aws_eu_west_1/discover" \\
  -H "Authorization: Bearer $SIEMBOX_ADMIN_TOKEN"`,
          },
        ],
      },
      {
        id: 'repo-service-linking',
        heading: 'Repo-to-service linking',
        blocks: [
          {
            type: 'p',
            text: 'Bind discovered Git repositories, WAF hostnames, or cloud ARNs to runtime service names using `asset_mappings` (`match_kind: "repo"`, `"cloud_arn_prefix"`, `"waf_webacl"`, `"db_host"`). Once linked, Posture merges CI scan findings, runtime OTLP traces, and container digest drift into one Asset Inspector view.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Bind a monorepo path to a runtime service',
            code: `curl -fsS -X POST "https://app.siembox.com/api/v1/command/mappings" \\
  -H "Authorization: Bearer $SIEMBOX_ADMIN_TOKEN" \\
  -H "Content-Type: application/json" \\
  --data '{
    "match_kind": "repo",
    "pattern": "acme/commerce-mono",
    "target_asset_type": "service",
    "target_asset_id": "checkout-api"
  }'`,
          },
        ],
      },
    ],
  },
  {
    slug: 'siql-detection',
    group: 'Data & Security',
    title: 'SiQL query language & detection engine',
    shortTitle: 'SiQL & detection engine',
    summary:
      'Query logs, traces, metrics, signals, findings, stories, and audit trails with piped SiQL, run 40 built-in Sigma and cross-signal correlation rules, and dispatch SSRF-safe webhook alerts.',
    sections: [
      {
        id: 'siql-sources-grammar',
        heading: 'SiQL sources and pipeline stages',
        blocks: [
          {
            type: 'p',
            text: 'SiQL compiles equality and token predicates directly into `.sbidx` Bloom and row-group bitset pruning plans, reads cold Parquet row groups in parallel workers (`min(NumCPU, 8)`), and merges un-flushed HotRing records deduplicated by monotonic `seq`.',
          },
          {
            type: 'table',
            headers: ['Clause', 'Supported syntax'],
            rows: [
              ['Sources', '`logs`, `spans` (alias `traces`), `metrics`, `signals`, `findings` (alias `scans`), `stories`, `audit` (`audit` requires `owner`, `admin`, or `analyst`)'],
              ['Filtering', '`where <expr>`, `search "<term>"`, `==`, `!=`, `>`, `>=`, `<`, `<=`, `contains`, `startswith`, `endswith`, `matches "<re2>"`, `in (...)`, `and`, `or`, `not`, `cidr(ip, "10.0.0.0/8")`'],
              ['Extraction', '`parse <field> "<pattern>" as <vars>`, `json`'],
              ['Aggregation', '`stats count(), sum(f), avg(f), min(f), max(f), dc(f), p50(f), p95(f), p99(f), rate(f) by <fields>, bin(timestamp, 1m)`'],
              ['Shaping', '`sort by <field> asc|desc`, `limit <n>`, `fields <f1, f2>`'],
            ],
          },
          {
            type: 'code',
            lang: 'siql',
            title: 'Production triage queries across logs, traces, signals, and audit',
            code: `# 1. Bloom-pruned trace lookup across logs
logs | where trace_id == "4bf92f3577b34da6a3ce929d0e0e4736" and severity == "ERROR" | limit 100

# 2. External SSH brute-force attempts bucketed per minute
logs | search "Failed password"
     | where not cidr(attrs.src_ip, "10.0.0.0/8")
     | stats count() as fails, dc(attrs.user) by attrs.src_ip, bin(timestamp, 1m)
     | sort by fails desc | limit 25

# 3. Service tail latency from SERVER spans
spans | where kind == "SERVER"
      | stats count(), p95(duration_ns), p99(duration_ns) by service

# 4. High-severity SIEM signals by rule and entity
signals | where severity in ("critical", "high")
        | stats count() by rule_id, entity_id | sort by count desc

# 5. Audit every AI agent tool call (owner/admin/analyst only)
audit | where actor_type == "agent" | sort by timestamp desc | limit 50`,
          },
        ],
      },
      {
        id: 'sigma-prefilter',
        heading: '40 built-in Sigma rules and literal prefilter',
        blocks: [
          {
            type: 'p',
            text: 'Siembox ships 40 built-in rules (`rules/builtin/01..40_*.yml`) spanning web/API exploitation (SQLi, SSRF, Next.js middleware bypass, JWT `alg:none`, GraphQL abuse), AWS CloudTrail/IAM/WAF, Cloudflare WAF credential stuffing, container escape, database/Redis abuse, Linux persistence/rootkits, and payment fraud.',
          },
          {
            type: 'p',
            text: 'At compile time, the SIEM engine partitions rules by signal (`logs`, `spans`, `any`) and extracts required literal field/substring prefilters before any RE2 regular expression executes. Benign log batches short-circuit in `125 µs` with `1 alloc` (55x faster than v1.6.1’s `6.83 ms`).',
          },
        ],
      },
      {
        id: 'correlation-rules',
        heading: 'Stateful cross-signal correlation rules',
        blocks: [
          {
            type: 'p',
            text: 'Beyond stateless Sigma modifiers (`|contains`, `|all`, `|startswith`, `|endswith`, `|re`, `|cidr`, `|gt`, `|lte`), rules support four stateful `correlation:` modes capped at `rule_max_group_keys` (default `50,000` LRU entries) and linked to 24h half-life entity risk scores.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'Cross-signal span-to-log kill-chain sequence',
            code: `title: HTTP 500 SQLi Span Followed by Shell Egress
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
  - attack.t1190`,
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Lint and replay rules offline before deploying',
            code: `siembox rules lint rules/builtin/07_http500_sqli_to_shell_egress_sequence.yml
siembox rules replay \\
  --rule rules/builtin/01_ssh_bruteforce_threshold.yml \\
  --events fixtures/ssh_bruteforce.json`,
          },
        ],
      },
      {
        id: 'webhook-alerts',
        heading: 'SSRF-safe outbound webhook alerts',
        blocks: [
          {
            type: 'p',
            text: 'Route critical Attack Stories, behavioral anomalies, and SIEM signals to Slack, Discord, PagerDuty, or generic HMAC-SHA256 webhook endpoints via Settings -> Alerts & Webhooks (`POST /api/v1/admin/webhooks`).',
          },
          {
            type: 'list',
            items: [
              'DNS-pinned SSRF protection blocks loopback, RFC1918, and link-local/IMDS (`169.254.169.254`) targets by default unless `--allow-private-webhooks` is explicitly enabled.',
              'Webhook URLs and HMAC signing secrets are encrypted at rest with AES-256-GCM (`enc:v1:...`) and masked on all API reads.',
              'Generic webhooks receive `X-Siembox-Signature: sha256=<hex>` computed over the raw JSON body for constant-time receiver verification.',
            ],
          },
        ],
      },
    ],
  },
  {
    slug: 'ai-agents-mcp',
    group: 'Platform & Ops',
    title: 'AI agents, MCP server & immutable audit trail',
    shortTitle: 'AI agents, MCP & audit',
    summary:
      'Connect Claude Code, Cursor, Codex, and Gemini to Siembox over Streamable HTTP (/mcp) or stdio (siembox mcp) with scoped sbx_agt_ keys, 13 tools, dry-run confirmation tokens, and a forever append-only SHA-256 audit chain.',
    sections: [
      {
        id: 'mcp-transports',
        heading: 'Streamable HTTP (/mcp) and stdio bridge',
        blocks: [
          {
            type: 'p',
            text: 'Siembox implements Model Context Protocol JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) over two transports:',
          },
          {
            type: 'list',
            items: [
              'Streamable HTTP (`POST /mcp`): served directly by `siemboxd`, authenticated with `Authorization: Bearer sbx_agt_...`, exposing `Mcp-Session-Id` and `MCP-Protocol-Version` CORS headers and enforcing strict `Origin` checks against DNS rebinding on loopback.',
              'Stdio bridge (`siembox mcp --url ... --token ...`): forwards local editor or CLI agent stdin/stdout JSON-RPC messages to your Siembox server over HTTPS.',
            ],
          },
          {
            type: 'code',
            lang: 'json',
            title: 'Claude Code / Cursor / Gemini MCP configuration (.mcp.json)',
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
            type: 'code',
            lang: 'bash',
            title: 'Codex CLI or Streamable HTTP client registration',
            code: `# Register stdio bridge in Codex CLI
codex mcp add siembox -- siembox mcp --url https://app.siembox.com --token "$SIEMBOX_AGENT_KEY"

# Or call Streamable HTTP directly
curl -fsS -X POST https://app.siembox.com/mcp \\
  -H "Authorization: Bearer $SIEMBOX_AGENT_KEY" \\
  -H "Content-Type: application/json" \\
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
          },
        ],
      },
      {
        id: 'agent-keys',
        heading: 'Scoped sbx_agt_ keys and strict confinement',
        blocks: [
          {
            type: 'p',
            text: 'Mint dedicated agent keys (`sbx_agt_...`) from Settings -> AI Agents & Audit Trail or `POST /api/v1/admin/keys` with a named agent identity, permission tier (`read`, `triage`, or `ops_admin`), optional expiry, and per-key RPM rate limit (default `120` RPM).',
          },
          {
            type: 'callout',
            tone: 'warn',
            title: 'Strict /mcp-only confinement',
            text: '`sbx_agt_` keys receive HTTP `403` on `/api/v1/*`, `/v1/*`, `/api/v1/tail`, and `POST /api/v1/auth/login`. Agents cannot bypass MCP rate limits, dry-run confirmation gates, or mandatory audit logging.',
          },
        ],
      },
      {
        id: 'mcp-tools',
        heading: 'All 13 MCP tools by permission tier',
        blocks: [
          {
            type: 'table',
            headers: ['Tool', 'Min tier', 'Parameters & action'],
            rows: [
              ['`siembox_query_siql`', '`read`', '`(query, range)` Execute SiQL across logs, spans, metrics, signals, findings, stories, and audit (own `actor_id` for `read`, full tenant for `triage`/`ops_admin`).'],
              ['`siembox_get_posture_sitrep`', '`read`', '`(range)` Return live Attack Stories, Toxic Combinations, 7-pillar posture summary, and drift/anomaly counts.'],
              ['`siembox_inspect_asset`', '`read`', '`(asset_type, asset_id, range)` Fetch full Asset Inspector dossier: containers, digest drift, LoC findings, egress/TLS, traces, and stories.'],
              ['`siembox_get_trace`', '`read`', '`(trace_id)` Return full span waterfall and correlated logs for a distributed trace.'],
              ['`siembox_query_audit_log`', '`read`', '`(actor_type, action, limit)` Inspect agent and human audit records (scoped to own `actor_id` for `read`).'],
              ['`siembox_triage_story`', '`triage`', '`(story_id, status, note)` Set Attack Story status to `investigating`, `contained`, or `false_positive`.'],
              ['`siembox_promote_story_to_case`', '`triage`', '`(story_id, assignee)` Promote an active Attack Story into a tracked incident Case.'],
              ['`siembox_triage_finding`', '`triage`', '`(finding_id, status)` Update finding status (`triaging`, `accepted_risk`, `false_positive`, `resolved`).'],
              ['`siembox_trust_baseline`', '`triage`', '`(scope_key, kind, value)` Approve a legitimate outbound egress destination or TLS CA issuer.'],
              ['`siembox_link_repo_to_service`', '`ops_admin`', '`(match_kind, pattern, target_asset_type, target_asset_id)` Bind repositories, WAF hostnames, or cloud ARNs to services.'],
              ['`siembox_configure_integration`', '`ops_admin`', '`(provider, name, selected_resources)` Update monitored resource selections (secrets stay write-only via admin API/env).'],
              ['`siembox_update_retention`', '`ops_admin`', '`(logs_days, spans_days, metrics_days, quota_bytes)` Tune retention and quota (`quota_bytes` clamped `<=` platform ceiling).'],
              ['`siembox_run_cleanup`', '`ops_admin`', '`(dry_run, confirm_token)` Two-phase safety-gated compaction and expired-data pruning.'],
            ],
          },
        ],
      },
      {
        id: 'dry-run-cleanup',
        heading: 'Dry-run confirm_token safety gate',
        blocks: [
          {
            type: 'p',
            text: 'Destructive maintenance via `siembox_run_cleanup` requires a two-step handshake. Calling with `dry_run: true` computes exact expired Parquet segments and expired SQLite rows (`runtime_assets` >7d, `waf_hourly_stats` >30d, closed `attack_stories` >30d, expired `sessions`) and issues a single-use 5-minute `confirm_token` cryptographically bound to the tenant, actor, and cleanup plan hash.',
          },
          {
            type: 'code',
            lang: 'json',
            title: 'Step 1 (dry run) and Step 2 (confirmed execution)',
            code: `// Step 1: Request plan and single-use confirm_token
{
  "jsonrpc": "2.0",
  "id": 12,
  "method": "tools/call",
  "params": {
    "name": "siembox_run_cleanup",
    "arguments": { "dry_run": true }
  }
}

// Step 2: Execute using the returned confirm_token (expires in 5m, single use)
{
  "jsonrpc": "2.0",
  "id": 13,
  "method": "tools/call",
  "params": {
    "name": "siembox_run_cleanup",
    "arguments": {
      "dry_run": false,
      "confirm_token": "sbx_cfm_9a2f7c14e8b0..."
    }
  }
}`,
          },
        ],
      },
      {
        id: 'immutable-audit',
        heading: 'Forever append-only SHA-256 audit chain',
        blocks: [
          {
            type: 'p',
            text: 'Every human admin action and every MCP tool invocation appends an immutable row to `audit_logs` with a per-tenant monotonic `seq` and cryptographic hash link:',
          },
          {
            type: 'code',
            lang: 'text',
            title: 'Audit entry hash formula',
            code: `entry_hash = sha256(
  prev_hash || seq || timestamp || actor_type || actor_id ||
  action || resource_type || resource_id || status ||
  before_json || after_json
)`,
          },
          {
            type: 'p',
            text: '`audit_logs` is never pruned by retention policies or `siembox_run_cleanup`, so verification always checks the unbroken chain from genesis `seq=1`. Query tokens (`?token=`) and secret fields are scrubbed before hashing.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Verify complete tenant hash chain integrity',
            code: `curl -fsS "https://app.siembox.com/api/v1/admin/audit/verify" \\
  -H "Authorization: Bearer $SIEMBOX_ADMIN_TOKEN"

# Response:
# {"valid":true,"checked_entries":418,"broken_at_seq":0}`,
          },
        ],
      },
    ],
  },
  {
    slug: 'enterprise-hardening',
    group: 'Platform & Ops',
    title: 'Enterprise hardening & operations',
    shortTitle: 'Enterprise hardening',
    summary:
      'Enforce 5-role RBAC, manage AES-256-GCM master encryption keys, scrape Prometheus self-metrics, enforce multi-tenant quotas, and run safe backups and disaster recovery.',
    sections: [
      {
        id: 'rbac-matrix',
        heading: '5-role RBAC and anti-escalation boundaries',
        blocks: [
          {
            type: 'p',
            text: 'Siembox enforces five non-overlapping tenant roles backed by Argon2id password hashes and a single-JOIN cached `VerifySession` invalidated immediately on role change, account disable, password reset, or logout.',
          },
          {
            type: 'table',
            headers: ['Role', 'Telemetry & Posture', 'Triage & Cases', 'Integrations & Ops', 'Users, Keys & Audit'],
            rows: [
              ['`owner`', 'Full access', 'Full access', 'Full access + instance storage (`--single-org`)', 'Manage all users incl. `admin`/`owner`, mint any key, read/verify audit'],
              ['`admin`', 'Full access', 'Full access', 'Manage integrations, webhooks, rules, retention (`<=` ceiling)', 'Manage `operator`/`analyst`/`viewer` and `ingest`/`query`/`agent` keys only; cannot touch `owner` or mint `ScopeAdmin`'],
              ['`operator`', 'Full access', 'Read-only', 'Read/discover integrations, manage `asset_mappings`, trigger cleanup', 'No user/key admin; `403` on `audit`'],
              ['`analyst`', 'Full access', 'Triage signals, findings, stories; create cases; trust baselines', 'Read-only', 'Read/query `audit`; no user/key admin'],
              ['`viewer`', 'Read-only (`GET`)', 'Read-only', 'No mutations', 'No admin; `403` on `audit`'],
            ],
          },
          {
            type: 'p',
            text: 'When running in multi-tenant mode (`--single-org=false`), `users` enforce `UNIQUE(tenant_id, email)` and `POST /api/v1/auth/login` requires an explicit `tenant_slug`, preventing cross-tenant email enumeration and multi-row Argon2id verification DoS.',
          },
        ],
      },
      {
        id: 'aes-vault',
        heading: 'AES-256-GCM secret vault',
        blocks: [
          {
            type: 'p',
            text: 'All sensitive credentials stored in SQLite (`integrations.secret_enc`, S3/R2/K2 keys in `instance_settings`/`tenant_settings`, and `alert_webhooks` secrets/URLs) are encrypted with AES-256-GCM using the versioned envelope `enc:v1:<base64(nonce||ciphertext)>`.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Provide an explicit 32-byte hex or base64 master key',
            code: `# Generate a 32-byte hex key and store in your secret manager / systemd EnvironmentFile
openssl rand -hex 32
export SIEMBOX_ENCRYPTION_KEY="<64-hex-char-key>"`,
          },
          {
            type: 'callout',
            tone: 'warn',
            title: 'Back up master.key alongside meta.db',
            text: 'If `SIEMBOX_ENCRYPTION_KEY` is omitted, `siemboxd` generates a `0600` keyfile at `<DataDir>/master.key` on first startup. Always back up `<DataDir>/master.key` (or your `SIEMBOX_ENCRYPTION_KEY` secret) together with `meta.db`. Without it, encrypted integration and webhook credentials cannot be decrypted after recovery.',
          },
        ],
      },
      {
        id: 'prometheus-metrics',
        heading: 'Prometheus self-metrics',
        blocks: [
          {
            type: 'p',
            text: 'Monitor `siemboxd` ingest throughput, WAL flush latency, HotRing occupancy, `CachedBlobStore` hit ratio, K2 dropped counters (`siembox_k2_dropped_total`), and SIEM evaluation latency via Prometheus.',
          },
          {
            type: 'code',
            lang: 'yaml',
            title: 'Scrape isolated loopback listener (--metrics-addr)',
            code: `scrape_configs:
  - job_name: siemboxd
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9090"]`,
          },
          {
            type: 'p',
            text: 'For remote scrapers behind TLS, use `GET /api/v1/prometheus/metrics` authenticated with either an `owner`/`admin` token or a dedicated `SIEMBOX_METRICS_TOKEN` Bearer secret. Keeping metrics off `/metrics` on the main HTTP port avoids collision with the Console SPA `/metrics` view.',
          },
        ],
      },
      {
        id: 'tenant-isolation',
        heading: 'Multi-tenant isolation and quotas',
        blocks: [
          {
            type: 'list',
            items: [
              'Every WAL frame, HotRing bucket, Parquet segment key, SQLite query, K2 consumer, MCP tool, and `audit_logs` hash chain is strictly scoped by `tenant_id`.',
              'Enforce hard blast-radius caps with `SIEMBOX_GLOBAL_HOT_RING_BYTES` (`256 MiB`), `SIEMBOX_TENANT_HOT_RING_BYTES` (`64 MiB`), `SIEMBOX_TENANT_INGEST_BYTES_PER_SEC` (`32 MiB/s`), `SIEMBOX_TENANT_INGEST_BURST_BYTES` (`64 MiB`), and `SIEMBOX_TENANT_DISK_QUOTA_BYTES` (`10 GiB`).',
              'Bound stateful correlation memory with `SIEMBOX_RULE_MAX_GROUP_KEYS` (`50000` LRU entries per rule).',
            ],
          },
        ],
      },
      {
        id: 'backup-dr',
        heading: 'Backup, upgrades, and disaster recovery',
        blocks: [
          {
            type: 'p',
            text: 'SQLite runs in WAL mode with split read-only and single-writer pools. Take consistent online backups of `meta.db` using SQLite’s `.backup` command (never copy a live `.db` file without its `-wal` journal), and pair it with `<DataDir>/master.key`.',
          },
          {
            type: 'code',
            lang: 'bash',
            title: 'Consistent online backup script',
            code: `#!/usr/bin/env bash
set -euo pipefail
BACKUP_DIR="/var/backups/siembox/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"

# 1. Online consistent snapshot of SQLite control plane
sqlite3 /var/lib/siembox/meta.db ".backup '\${BACKUP_DIR}/meta.db'"

# 2. Copy AES-256-GCM master key (if not using SIEMBOX_ENCRYPTION_KEY env)
cp -p /var/lib/siembox/master.key "\${BACKUP_DIR}/master.key"

# 3. Sync local Parquet segments (skip if cold storage is S3/R2 with bucket versioning)
rsync -a /var/lib/siembox/segments/ "\${BACKUP_DIR}/segments/" 2>/dev/null || true`,
          },
          {
            type: 'p',
            text: 'To upgrade `siemboxd`: back up `meta.db` and `master.key`, replace `/usr/local/bin/siemboxd`, and restart the service. All v2.x SQLite schema migrations are additive and idempotent, legacy plaintext webhook rows remain backward-readable and upgrade transparently to `enc:v1:...` on next write, and uncommitted WAL frames replay automatically on boot.',
          },
        ],
      },
    ],
  },
];
