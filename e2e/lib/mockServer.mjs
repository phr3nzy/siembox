import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
};

const DEMO_KEY = 'sbx_dem_000000000000000000000000000000000000000000000000';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function nowNs() {
  return Date.now() * 1_000_000;
}

function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

function sendWsText(socket, data) {
  if (socket.destroyed || !socket.writable) return;
  const payload = Buffer.from(typeof data === 'string' ? data : JSON.stringify(data), 'utf8');
  socket.write(encodeWsFrame(0x1, payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, body) {
  const buf = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
  });
  res.end(buf);
}

function createInitialState() {
  const t0 = nowNs();
  const hourNs = 3_600_000_000_000;
  const minNs = 60_000_000_000;

  const ownerPrincipal = {
    tenant_id: 'default',
    scope: 'admin',
    user_id: 'usr-owner-1',
    email: 'admin@siembox.local',
    role: 'owner',
    is_demo: false,
  };

  const traces = [
    {
      trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
      root_service: 'edge-waf',
      root_operation: 'POST /api/checkout',
      start_ts: t0 - 5 * minNs,
      duration_ms: 215.4,
      span_count: 5,
      error_count: 1,
      services: ['edge-waf', 'checkout-api', 'payments-db', 'auth-service'],
    },
    {
      trace_id: '7a11b2c3d4e5f60718293a4b5c6d7e8f',
      root_service: 'edge-waf',
      root_operation: 'GET /api/orders',
      start_ts: t0 - 12 * minNs,
      duration_ms: 48.2,
      span_count: 3,
      error_count: 0,
      services: ['edge-waf', 'checkout-api', 'payments-db'],
    },
    {
      trace_id: '9f0e1d2c3b4a59687766554433221100',
      root_service: 'checkout-api',
      root_operation: 'POST /internal/refund',
      start_ts: t0 - 18 * minNs,
      duration_ms: 342.8,
      span_count: 4,
      error_count: 2,
      services: ['checkout-api', 'payments-db', 'auth-service'],
    },
    {
      trace_id: '11223344556677889900aabbccddeeff',
      root_service: 'auth-service',
      root_operation: 'POST /oauth/token',
      start_ts: t0 - 25 * minNs,
      duration_ms: 19.6,
      span_count: 2,
      error_count: 0,
      services: ['auth-service', 'payments-db'],
    },
    {
      trace_id: 'deadbeefcafebabe1234567890abcdef',
      root_service: 'edge-waf',
      root_operation: 'GET /health',
      start_ts: t0 - 30 * minNs,
      duration_ms: 4.1,
      span_count: 2,
      error_count: 0,
      services: ['edge-waf', 'checkout-api'],
    },
  ];

  const signals = [
    {
      id: 'sig-1',
      tenant_id: 'default',
      timestamp: t0 - 2 * minNs,
      rule_id: 'sbx-waf-sqli-probe',
      rule_title: 'SQL Injection Probe Against Checkout API',
      severity: 'critical',
      dedup_key: 'sqli-198.51.100.7-checkout',
      status: 'open',
      mitre_tactics: ['TA0001'],
      mitre_techniques: ['T1190'],
      entity_type: 'ip',
      entity_id: '198.51.100.7',
      summary: 'UNION SELECT payload reached checkout-api and triggered DB syntax error',
      matched_log_seqs: [1, 2],
      matched_trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
      attrs: { src_ip: '198.51.100.7', service: 'checkout-api', http_path: '/api/checkout' },
    },
    {
      id: 'sig-2',
      tenant_id: 'default',
      timestamp: t0 - 4 * minNs,
      rule_id: 'sbx-anomalous-egress',
      rule_title: 'Anomalous External Egress From Checkout Container',
      severity: 'high',
      dedup_key: 'egress-checkout-evil',
      status: 'open',
      mitre_tactics: ['TA0010'],
      mitre_techniques: ['T1041'],
      entity_type: 'service',
      entity_id: 'checkout-api',
      summary: 'Unexpected outbound TLS connection to unbaselined host drop.bad-actor.example',
      matched_log_seqs: [3],
      matched_trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
      attrs: { service: 'checkout-api', dst_host: 'drop.bad-actor.example' },
    },
    {
      id: 'sig-3',
      tenant_id: 'default',
      timestamp: t0 - 6 * minNs,
      rule_id: 'sbx-cred-stuffing',
      rule_title: 'Credential Brute Force Surge',
      severity: 'high',
      dedup_key: 'brute-auth-198.51.100.7',
      status: 'triaging',
      mitre_tactics: ['TA0006'],
      mitre_techniques: ['T1110'],
      entity_type: 'ip',
      entity_id: '198.51.100.7',
      summary: '45 failed token validations in 60s from 198.51.100.7',
      matched_trace_ids: ['11223344556677889900aabbccddeeff'],
      attrs: { src_ip: '198.51.100.7', service: 'auth-service' },
    },
    {
      id: 'sig-4',
      tenant_id: 'default',
      timestamp: t0 - 8 * minNs,
      rule_id: 'sbx-secret-access',
      rule_title: 'Unsecured Credentials Read in Env',
      severity: 'critical',
      dedup_key: 'cred-env-checkout',
      status: 'escalated',
      mitre_tactics: ['TA0006'],
      mitre_techniques: ['T1552'],
      entity_type: 'service',
      entity_id: 'checkout-api',
      summary: 'Process read /proc/self/environ containing DB_PASSWORD',
      matched_trace_ids: ['9f0e1d2c3b4a59687766554433221100'],
      attrs: { service: 'checkout-api' },
    },
    {
      id: 'sig-5',
      tenant_id: 'default',
      timestamp: t0 - 10 * minNs,
      rule_id: 'sbx-container-drift',
      rule_title: 'Runtime Image Digest Drift Detected',
      severity: 'high',
      dedup_key: 'drift-checkout-api',
      status: 'open',
      mitre_tactics: ['TA0002'],
      mitre_techniques: ['T1059'],
      entity_type: 'service',
      entity_id: 'checkout-api',
      summary: 'Running container digest diverges from CI signed digest',
      attrs: { service: 'checkout-api' },
    },
    {
      id: 'sig-6',
      tenant_id: 'default',
      timestamp: t0 - 14 * minNs,
      rule_id: 'sbx-db-dump-query',
      rule_title: 'Large Table Scan on payments-db',
      severity: 'medium',
      dedup_key: 'dbscan-payments',
      status: 'open',
      mitre_tactics: ['TA0009'],
      mitre_techniques: ['T1005'],
      entity_type: 'service',
      entity_id: 'payments-db',
      summary: 'Full table read exceeding 100k rows on cards_vault',
      attrs: { service: 'payments-db' },
    },
    {
      id: 'sig-7',
      tenant_id: 'default',
      timestamp: t0 - 18 * minNs,
      rule_id: 'sbx-waf-xss',
      rule_title: 'Reflected XSS Probe Blocked at Edge',
      severity: 'medium',
      dedup_key: 'xss-edge-waf',
      status: 'benign',
      mitre_tactics: ['TA0001'],
      mitre_techniques: ['T1190'],
      entity_type: 'service',
      entity_id: 'edge-waf',
      summary: 'WAF blocked script tag in query parameter q',
      attrs: { service: 'edge-waf' },
    },
    {
      id: 'sig-8',
      tenant_id: 'default',
      timestamp: t0 - 22 * minNs,
      rule_id: 'sbx-tls-anomaly',
      rule_title: 'Unexpected Upstream TLS Issuer',
      severity: 'high',
      dedup_key: 'tls-checkout',
      status: 'open',
      mitre_tactics: ['TA0010'],
      mitre_techniques: ['T1041'],
      entity_type: 'service',
      entity_id: 'checkout-api',
      summary: 'Self-signed upstream cert observed on egress',
      attrs: { service: 'checkout-api' },
    },
    {
      id: 'sig-9',
      tenant_id: 'default',
      timestamp: t0 - 26 * minNs,
      rule_id: 'sbx-port-scan',
      rule_title: 'Internal Service Port Sweep',
      severity: 'medium',
      dedup_key: 'scan-10.0.4.12',
      status: 'triaging',
      mitre_tactics: ['TA0007'],
      mitre_techniques: ['T1046'],
      entity_type: 'ip',
      entity_id: '10.0.4.12',
      summary: 'Sequential connection attempts to ports 5432, 6379, 9200',
      attrs: { src_ip: '10.0.4.12' },
    },
    {
      id: 'sig-10',
      tenant_id: 'default',
      timestamp: t0 - 30 * minNs,
      rule_id: 'sbx-admin-token-reuse',
      rule_title: 'API Key Used From New ASN',
      severity: 'medium',
      dedup_key: 'asn-usr-1',
      status: 'open',
      mitre_tactics: ['TA0003'],
      mitre_techniques: ['T1078'],
      entity_type: 'user',
      entity_id: 'deploy-bot',
      summary: 'CI key seen from unfamiliar autonomous system',
      attrs: { actor: 'deploy-bot' },
    },
    {
      id: 'sig-11',
      tenant_id: 'default',
      timestamp: t0 - 34 * minNs,
      rule_id: 'sbx-dns-txt-burst',
      rule_title: 'Elevated DNS TXT Query Rate',
      severity: 'low',
      dedup_key: 'dns-txt-edge',
      status: 'open',
      mitre_tactics: ['TA0011'],
      mitre_techniques: ['T1071'],
      entity_type: 'service',
      entity_id: 'edge-waf',
      summary: 'DNS TXT lookup spike from worker pool',
      attrs: { service: 'edge-waf' },
    },
    {
      id: 'sig-12',
      tenant_id: 'default',
      timestamp: t0 - 38 * minNs,
      rule_id: 'sbx-sudo-exec',
      rule_title: 'Privileged Shell Invocation',
      severity: 'low',
      dedup_key: 'sudo-prod-app-1',
      status: 'benign',
      mitre_tactics: ['TA0004'],
      mitre_techniques: ['T1548'],
      entity_type: 'host',
      entity_id: 'prod-app-1',
      summary: 'Maintenance operator ran diagnostic shell',
      attrs: { host: 'prod-app-1' },
    },
  ];

  const findings = [
    {
      id: 'fnd-1',
      tenant_id: 'default',
      fingerprint: 'fp-sqli-checkout-1',
      last_scan_id: 'run-semgrep-1',
      scanner: 'semgrep',
      category: 'sast',
      rule_id: 'go.lang.security.audit.sqli',
      title: 'Unsanitized SQL String Concatenation in Checkout Handler',
      description: 'User-controlled coupon parameter concatenated directly into SELECT statement.',
      severity: 'critical',
      status: 'open',
      cwe: 'CWE-89',
      owasp: 'A03:2021',
      cvss_score: 9.8,
      file_path: 'services/checkout/handler.go',
      start_line: 142,
      end_line: 146,
      snippet_start_line: 138,
      code_snippet: 'func applyCoupon(db *sql.DB, code string) error {\n  // vulnerable query build\n  q := "SELECT discount FROM coupons WHERE code = \'" + code + "\'"\n  _, err := db.Exec(q)\n  return err\n}',
      remediation: 'Use parameterized queries ($1) instead of string concatenation.',
      repo: 'acme/checkout-api',
      branch: 'main',
      commit_sha: 'a1b2c3d4',
      service: 'checkout-api',
      environment: 'prod',
      occurrences: 4,
      first_seen_ts: t0 - 48 * hourNs,
      last_seen_ts: t0 - minNs,
      runtime_exposed: true,
      runtime_signal_count: 3,
    },
    {
      id: 'fnd-2',
      tenant_id: 'default',
      fingerprint: 'fp-cve-openssl-2',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2024-5535',
      title: 'OpenSSL SSL_select_next_proto Buffer Overread',
      description: 'Vulnerable openssl library in container base image.',
      severity: 'critical',
      status: 'open',
      cve: 'CVE-2024-5535',
      cwe: 'CWE-125',
      cvss_score: 9.1,
      package: 'libssl3',
      installed_version: '3.0.13-1',
      fixed_version: '3.0.14-1',
      purl: 'pkg:deb/debian/libssl3@3.0.13-1',
      remediation: 'Upgrade libssl3 to >= 3.0.14-1 and rebuild checkout-api container.',
      repo: 'acme/checkout-api',
      branch: 'main',
      service: 'checkout-api',
      environment: 'prod',
      occurrences: 2,
      first_seen_ts: t0 - 24 * hourNs,
      last_seen_ts: t0 - 2 * minNs,
      runtime_exposed: true,
      runtime_signal_count: 2,
    },
    {
      id: 'fnd-3',
      tenant_id: 'default',
      fingerprint: 'fp-secret-stripe-3',
      last_scan_id: 'run-gitleaks-1',
      scanner: 'gitleaks',
      category: 'secret',
      rule_id: 'stripe-access-token',
      title: 'Hardcoded Payment Gateway Secret in Test Fixture',
      severity: 'high',
      status: 'open',
      file_path: 'services/checkout/config_dev.yaml',
      start_line: 18,
      snippet_start_line: 16,
      code_snippet: 'payment:\n  timeout_ms: 2500\n  api_key: "sk_live_mock_redacted_example"\n',
      remediation: 'Rotate key immediately and load secret via runtime KMS.',
      repo: 'acme/checkout-api',
      branch: 'main',
      service: 'checkout-api',
      occurrences: 1,
      first_seen_ts: t0 - 12 * hourNs,
      last_seen_ts: t0 - 5 * minNs,
      runtime_exposed: false,
      runtime_signal_count: 0,
    },
    {
      id: 'fnd-4',
      tenant_id: 'default',
      fingerprint: 'fp-dast-ssrf-4',
      last_scan_id: 'run-nuclei-1',
      scanner: 'nuclei',
      category: 'dast',
      rule_id: 'http-ssrf-webhook-preview',
      title: 'Server-Side Request Forgery on Webhook Preview Endpoint',
      severity: 'high',
      status: 'open',
      cwe: 'CWE-918',
      cvss_score: 8.6,
      endpoint_url: 'https://checkout.acme.test/api/webhook/preview',
      remediation: 'Enforce egress allowlist and block link-local/RFC1918 metadata ranges.',
      repo: 'acme/checkout-api',
      service: 'checkout-api',
      occurrences: 1,
      first_seen_ts: t0 - 8 * hourNs,
      last_seen_ts: t0 - 3 * minNs,
      runtime_exposed: true,
      runtime_signal_count: 1,
    },
    {
      id: 'fnd-5',
      tenant_id: 'default',
      fingerprint: 'fp-sca-lodash-5',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2021-23337',
      title: 'Prototype Pollution in Utility Package',
      severity: 'high',
      status: 'open',
      cve: 'CVE-2021-23337',
      cvss_score: 7.4,
      package: 'lodash',
      installed_version: '4.17.20',
      fixed_version: '4.17.21',
      remediation: 'Bump lodash to 4.17.21.',
      repo: 'acme/edge-waf',
      service: 'edge-waf',
      occurrences: 3,
      first_seen_ts: t0 - 36 * hourNs,
      last_seen_ts: t0 - 10 * minNs,
      runtime_exposed: false,
    },
    {
      id: 'fnd-6',
      tenant_id: 'default',
      fingerprint: 'fp-sast-tls-6',
      last_scan_id: 'run-semgrep-1',
      scanner: 'semgrep',
      category: 'sast',
      rule_id: 'go.lang.security.tls.insecure-skip-verify',
      title: 'TLS Certificate Verification Disabled on Internal Client',
      severity: 'high',
      status: 'triaging',
      cwe: 'CWE-295',
      file_path: 'services/auth/upstream.go',
      start_line: 64,
      snippet_start_line: 62,
      code_snippet: 'tr := &http.Transport{\n  TLSClientConfig: &tls.Config{InsecureSkipVerify: true},\n}',
      remediation: 'Enable certificate verification with pinned internal CA bundle.',
      repo: 'acme/auth-service',
      service: 'auth-service',
      occurrences: 1,
      first_seen_ts: t0 - 20 * hourNs,
      last_seen_ts: t0 - 15 * minNs,
    },
    {
      id: 'fnd-7',
      tenant_id: 'default',
      fingerprint: 'fp-sca-pg-7',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2024-4340',
      title: 'PostgreSQL Driver Recursive Parser DoS',
      severity: 'medium',
      status: 'open',
      cve: 'CVE-2024-4340',
      cvss_score: 5.9,
      package: 'sqlparse',
      installed_version: '0.4.4',
      fixed_version: '0.5.0',
      remediation: 'Upgrade sqlparse to 0.5.0.',
      repo: 'acme/payments-db',
      service: 'payments-db',
      occurrences: 1,
      first_seen_ts: t0 - 30 * hourNs,
      last_seen_ts: t0 - 20 * minNs,
    },
    {
      id: 'fnd-8',
      tenant_id: 'default',
      fingerprint: 'fp-dast-cors-8',
      last_scan_id: 'run-nuclei-1',
      scanner: 'nuclei',
      category: 'dast',
      rule_id: 'http-cors-wildcard',
      title: 'Permissive CORS Origin Reflection',
      severity: 'medium',
      status: 'open',
      endpoint_url: 'https://edge.acme.test/api/public/catalog',
      remediation: 'Restrict Access-Control-Allow-Origin to explicit trusted domains.',
      repo: 'acme/edge-waf',
      service: 'edge-waf',
      occurrences: 1,
      first_seen_ts: t0 - 10 * hourNs,
      last_seen_ts: t0 - 25 * minNs,
    },
    {
      id: 'fnd-9',
      tenant_id: 'default',
      fingerprint: 'fp-sast-rand-9',
      last_scan_id: 'run-semgrep-1',
      scanner: 'semgrep',
      category: 'sast',
      rule_id: 'go.lang.security.math-rand',
      title: 'Non-Cryptographic PRNG Used for Correlation Nonce',
      severity: 'medium',
      status: 'open',
      file_path: 'services/checkout/nonce.go',
      start_line: 22,
      remediation: 'Use crypto/rand instead of math/rand.',
      repo: 'acme/checkout-api',
      service: 'checkout-api',
      occurrences: 2,
      first_seen_ts: t0 - 15 * hourNs,
      last_seen_ts: t0 - 30 * minNs,
    },
    {
      id: 'fnd-10',
      tenant_id: 'default',
      fingerprint: 'fp-sca-zlib-10',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2023-45853',
      title: 'MiniZip Integer Overflow in Zlib',
      severity: 'medium',
      status: 'open',
      cve: 'CVE-2023-45853',
      package: 'zlib1g',
      installed_version: '1.2.13',
      fixed_version: '1.3.1',
      remediation: 'Update base Debian image.',
      repo: 'acme/payments-db',
      service: 'payments-db',
      occurrences: 1,
      first_seen_ts: t0 - 40 * hourNs,
      last_seen_ts: t0 - 35 * minNs,
    },
    {
      id: 'fnd-11',
      tenant_id: 'default',
      fingerprint: 'fp-sca-curl-11',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2024-7264',
      title: 'libcurl ASN1 Date Parsing Out-of-Bounds Read',
      severity: 'low',
      status: 'open',
      cve: 'CVE-2024-7264',
      package: 'libcurl4',
      installed_version: '8.5.0',
      fixed_version: '8.9.1',
      remediation: 'Upgrade libcurl4 in image layer.',
      repo: 'acme/edge-waf',
      service: 'edge-waf',
      occurrences: 1,
      first_seen_ts: t0 - 50 * hourNs,
      last_seen_ts: t0 - 40 * minNs,
    },
    {
      id: 'fnd-12',
      tenant_id: 'default',
      fingerprint: 'fp-sast-log-12',
      last_scan_id: 'run-semgrep-1',
      scanner: 'semgrep',
      category: 'sast',
      rule_id: 'go.lang.audit.log-injection',
      title: 'Unescaped Newlines in Audit Log Message',
      severity: 'low',
      status: 'open',
      file_path: 'services/auth/audit.go',
      start_line: 88,
      remediation: 'Use structured JSON logger fields.',
      repo: 'acme/auth-service',
      service: 'auth-service',
      occurrences: 1,
      first_seen_ts: t0 - 60 * hourNs,
      last_seen_ts: t0 - 45 * minNs,
    },
    {
      id: 'fnd-13',
      tenant_id: 'default',
      fingerprint: 'fp-resolved-13',
      last_scan_id: 'run-trivy-1',
      scanner: 'trivy',
      category: 'sca',
      rule_id: 'CVE-2023-44487',
      title: 'HTTP/2 Rapid Reset Vulnerability',
      severity: 'high',
      status: 'resolved',
      cve: 'CVE-2023-44487',
      package: 'golang.org/x/net',
      installed_version: '0.15.0',
      fixed_version: '0.17.0',
      repo: 'acme/edge-waf',
      service: 'edge-waf',
      occurrences: 1,
      first_seen_ts: t0 - 96 * hourNs,
      last_seen_ts: t0 - 48 * hourNs,
      resolved_at: t0 - 24 * hourNs,
    },
  ];

  const scanRuns = [
    {
      id: 'run-semgrep-1',
      tenant_id: 'default',
      timestamp: t0 - 15 * minNs,
      scanner: 'semgrep',
      format: 'sarif',
      repo: 'acme/checkout-api',
      branch: 'main',
      commit_sha: 'a1b2c3d4',
      service: 'checkout-api',
      environment: 'prod',
      total_findings: 4,
      new_findings: 1,
      resolved_findings: 0,
      critical_count: 1,
      high_count: 1,
      medium_count: 1,
      low_count: 1,
      secret_count: 0,
      gate_failed: true,
    },
    {
      id: 'run-trivy-1',
      tenant_id: 'default',
      timestamp: t0 - 25 * minNs,
      scanner: 'trivy',
      format: 'trivy-json',
      repo: 'acme/checkout-api',
      branch: 'main',
      commit_sha: 'a1b2c3d4',
      service: 'checkout-api',
      environment: 'prod',
      image_digest: 'sha256:abcdef1234567890',
      artifact_type: 'container',
      total_findings: 5,
      new_findings: 1,
      resolved_findings: 1,
      critical_count: 1,
      high_count: 1,
      medium_count: 2,
      low_count: 1,
      secret_count: 0,
      gate_failed: true,
    },
    {
      id: 'run-gitleaks-1',
      tenant_id: 'default',
      timestamp: t0 - 40 * minNs,
      scanner: 'gitleaks',
      format: 'gitleaks-json',
      repo: 'acme/checkout-api',
      branch: 'main',
      service: 'checkout-api',
      total_findings: 1,
      new_findings: 1,
      resolved_findings: 0,
      critical_count: 0,
      high_count: 1,
      medium_count: 0,
      low_count: 0,
      secret_count: 1,
      gate_failed: true,
    },
    {
      id: 'run-nuclei-1',
      tenant_id: 'default',
      timestamp: t0 - 55 * minNs,
      scanner: 'nuclei',
      format: 'nuclei-jsonl',
      repo: 'acme/edge-waf',
      service: 'edge-waf',
      target: 'https://checkout.acme.test',
      total_findings: 2,
      new_findings: 0,
      resolved_findings: 0,
      critical_count: 0,
      high_count: 1,
      medium_count: 1,
      low_count: 0,
      secret_count: 0,
      gate_failed: false,
    },
  ];

  const stories = [
    {
      id: 'story-1',
      tenant_id: 'default',
      cluster_key: 'sqli-egress-checkout-api',
      title: 'SQLi Exploitation -> Anomalous Egress on checkout-api',
      severity: 'critical',
      status: 'open',
      primary_actor: '198.51.100.7',
      affected_services: ['edge-waf', 'checkout-api', 'payments-db'],
      affected_assets: ['service:checkout-api', 'datastore:payments-db'],
      mitre_tactics: ['TA0001', 'TA0010'],
      mitre_techniques: ['T1190', 'T1041'],
      signal_ids: ['sig-1', 'sig-2', 'sig-4'],
      trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
      finding_ids: ['fnd-1', 'fnd-2'],
      signal_count: 3,
      first_seen_ts: t0 - 8 * minNs,
      last_seen_ts: t0 - 2 * minNs,
      timeline: [
        {
          timestamp: t0 - 8 * minNs,
          kind: 'finding',
          label: 'SAST SQLi & Runtime Drift Linked',
          detail: 'Unsanitized SQL query in services/checkout/handler.go:142',
          service: 'checkout-api',
          finding_id: 'fnd-1',
          file_path: 'services/checkout/handler.go',
          start_line: 142,
        },
        {
          timestamp: t0 - 5 * minNs,
          kind: 'trace',
          label: 'WAF Pass-Through -> DB Error',
          detail: 'POST /api/checkout returned 500 with pg syntax error',
          service: 'checkout-api',
          trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
          span_id: 'span-api-002',
        },
        {
          timestamp: t0 - 2 * minNs,
          kind: 'anomaly',
          label: 'Anomalous Egress Observed',
          detail: 'Outbound TLS to drop.bad-actor.example',
          service: 'checkout-api',
          entity: 'drop.bad-actor.example',
        },
      ],
    },
    {
      id: 'story-2',
      tenant_id: 'default',
      cluster_key: 'brute-force-auth',
      title: 'Credential Stuffing Surge on auth-service',
      severity: 'high',
      status: 'investigating',
      primary_actor: '198.51.100.7',
      affected_services: ['auth-service'],
      affected_assets: ['service:auth-service'],
      mitre_tactics: ['TA0006'],
      mitre_techniques: ['T1110'],
      signal_ids: ['sig-3'],
      trace_ids: ['11223344556677889900aabbccddeeff'],
      finding_ids: ['fnd-6'],
      signal_count: 1,
      first_seen_ts: t0 - 15 * minNs,
      last_seen_ts: t0 - 6 * minNs,
      timeline: [
        {
          timestamp: t0 - 6 * minNs,
          kind: 'signal',
          label: '45 Failed Auth Attempts',
          detail: 'Source IP 198.51.100.7 exceeded threshold',
          service: 'auth-service',
          entity: '198.51.100.7',
        },
      ],
    },
  ];

  const toxicCombinations = [
    {
      service: 'checkout-api',
      environment: 'prod',
      score: 94,
      severity: 'critical',
      internet_facing: true,
      drift_status: 'drifted',
      open_findings: 5,
      critical_findings: 2,
      high_findings: 2,
      active_stories: 1,
      anomaly_count: 2,
      datastores: ['payments-db'],
      top_finding_id: 'fnd-1',
      top_story_id: 'story-1',
      factors: [
        { kind: 'exposure', label: 'Internet-facing via edge-waf', points: 25, detail: 'Direct public ingress' },
        { kind: 'sast', label: 'Critical SQLi in handler.go', points: 30, detail: 'CWE-89 runtime exposed' },
        { kind: 'drift', label: 'Container image digest drifted', points: 20, detail: 'Unverified sha256:abcdef1234567890' },
        { kind: 'anomaly', label: 'Anomalous outbound egress', points: 19, detail: 'drop.bad-actor.example' },
      ],
    },
    {
      service: 'auth-service',
      environment: 'prod',
      score: 62,
      severity: 'high',
      internet_facing: true,
      drift_status: 'verified',
      open_findings: 2,
      critical_findings: 0,
      high_findings: 1,
      active_stories: 1,
      anomaly_count: 0,
      datastores: ['payments-db'],
      top_finding_id: 'fnd-6',
      top_story_id: 'story-2',
      factors: [
        { kind: 'sast', label: 'InsecureSkipVerify enabled', points: 32, detail: 'services/auth/upstream.go:64' },
        { kind: 'story', label: 'Active brute-force story', points: 30, detail: '45 failed logins' },
      ],
    },
  ];

  const rules = [
    {
      id: 'sbx-waf-sqli-probe',
      title: 'SQL Injection Probe Against Checkout API',
      level: 'critical',
      enabled: true,
      builtin: true,
      type: 'stateless',
      mitre_tactics: ['TA0001'],
      mitre_techniques: ['T1190'],
      yaml_body: `id: sbx-waf-sqli-probe\ntitle: SQL Injection Probe Against Checkout API\nlevel: critical\ntype: stateless\nmitre:\n  tactics: [TA0001]\n  techniques: [T1190]\nmatch:\n  signal: logs\n  where: body contains "UNION SELECT"\n`,
    },
    {
      id: 'sbx-anomalous-egress',
      title: 'Anomalous External Egress From Checkout Container',
      level: 'high',
      enabled: true,
      builtin: true,
      type: 'first_seen',
      mitre_tactics: ['TA0010'],
      mitre_techniques: ['T1041'],
      yaml_body: `id: sbx-anomalous-egress\ntitle: Anomalous External Egress From Checkout Container\nlevel: high\ntype: first_seen\nmitre:\n  tactics: [TA0010]\n  techniques: [T1041]\nmatch:\n  signal: logs\n  where: service == "checkout-api"\n`,
    },
    {
      id: 'sbx-cred-stuffing',
      title: 'Credential Brute Force Surge',
      level: 'high',
      enabled: true,
      builtin: false,
      type: 'threshold',
      mitre_tactics: ['TA0006'],
      mitre_techniques: ['T1110'],
      yaml_body: `id: sbx-cred-stuffing\ntitle: Credential Brute Force Surge\nlevel: high\ntype: threshold\nthreshold: 20\nwindow: 60s\n`,
    },
  ];

  const cases = [
    {
      id: 'case-1',
      tenant_id: 'default',
      title: 'SQLi + Anomalous Egress on checkout-api',
      description: 'Investigating correlated WAF SQLi bypass and outbound egress to unbaselined host.',
      severity: 'critical',
      status: 'investigating',
      assignee: 'soc@siembox.local',
      signal_ids: ['sig-1', 'sig-2'],
      trace_ids: ['4bf92f3577b34da6a3ce929d0e0e4736'],
      ioc_tags: ['198.51.100.7', 'drop.bad-actor.example'],
      created_at: t0 - 30 * minNs,
      updated_at: t0 - 2 * minNs,
    },
  ];

  const caseComments = {
    'case-1': [
      {
        id: 'cmt-1',
        case_id: 'case-1',
        tenant_id: 'default',
        author: 'soc@siembox.local',
        body: 'Confirmed UNION SELECT trace hit payments-db via checkout-api.',
        kind: 'note',
        created_at: t0 - 10 * minNs,
      },
    ],
  };

  const keys = [
    {
      id: 'key-ingest-1',
      tenant_id: 'default',
      name: 'prod-otel-collector',
      prefix: 'sbx_ing_a1b2',
      scope: 'ingest',
      created_at: t0 - 72 * hourNs,
      last_used_at: t0 - minNs,
    },
    {
      id: 'key-agent-1',
      tenant_id: 'default',
      name: 'soc-copilot-readonly',
      prefix: 'sbx_agt_9f8e',
      scope: 'agent',
      agent_name: 'soc-copilot',
      agent_permissions: 'read',
      rate_limit_rpm: 120,
      created_at: t0 - 24 * hourNs,
      last_used_at: t0 - 5 * minNs,
    },
  ];

  const users = [
    {
      id: 'usr-owner-1',
      tenant_id: 'default',
      email: 'admin@siembox.local',
      role: 'owner',
      created_at: t0 - 96 * hourNs,
      last_login_at: t0 - minNs,
    },
    {
      id: 'usr-analyst-2',
      tenant_id: 'default',
      email: 'analyst@siembox.local',
      role: 'analyst',
      created_at: t0 - 48 * hourNs,
      last_login_at: t0 - 2 * hourNs,
    },
  ];

  const webhooks = [
    {
      id: 'wh-slack-1',
      tenant_id: 'default',
      name: 'SOC Critical Alerts',
      provider: 'slack',
      url: 'https://hooks.slack.test/services/T00/B00/XXX',
      has_secret: true,
      min_severity: 'high',
      events: ['signal.created', 'case.created', 'story.created'],
      enabled: true,
      last_status_code: 200,
      last_sent_ts: t0 - 15 * minNs,
      created_at: t0 - 72 * hourNs,
    },
  ];

  const integrations = [
    {
      id: 'int-gh-1',
      tenant_id: 'default',
      provider: 'github',
      name: 'acme-org-github',
      config: { org: 'acme' },
      has_secret: true,
      status: 'connected',
      last_sync_ts: t0 - 10 * minNs,
      discovered: [
        { id: 'repo-1', kind: 'repository', name: 'acme/checkout-api', default_branch: 'main', language: 'Go', url: 'https://github.com/acme/checkout-api' },
        { id: 'repo-2', kind: 'repository', name: 'acme/edge-waf', default_branch: 'main', language: 'TypeScript', url: 'https://github.com/acme/edge-waf' },
      ],
      selected: [
        { id: 'repo-1', kind: 'repository', name: 'acme/checkout-api', target_asset_type: 'service', target_asset_id: 'checkout-api' },
      ],
      created_at: t0 - 48 * hourNs,
      updated_at: t0 - 10 * minNs,
    },
    {
      id: 'int-cf-1',
      tenant_id: 'default',
      provider: 'cloudflare',
      name: 'prod-cloudflare-edge',
      config: { account_id: 'cf-acc-123' },
      has_secret: true,
      has_r2_keys: true,
      status: 'connected',
      last_sync_ts: t0 - 12 * minNs,
      discovered: [
        { id: 'k2-stream-1', kind: 'k2_stream', name: 'prod-http-edge-logs' },
        { id: 'r2-bkt-1', kind: 'r2_bucket', name: 'siembox-cold-lake' },
      ],
      selected: [],
      created_at: t0 - 48 * hourNs,
      updated_at: t0 - 12 * minNs,
    },
  ];

  const mappings = [
    {
      id: 'map-1',
      tenant_id: 'default',
      match_kind: 'repo',
      pattern: 'acme/checkout-api',
      target_asset_type: 'service',
      target_asset_id: 'checkout-api',
      created_at: t0 - 48 * hourNs,
    },
  ];

  const auditEntries = [
    {
      id: 'aud-1',
      tenant_id: 'default',
      seq: 1,
      timestamp: t0 - 30 * minNs,
      actor_type: 'user',
      actor_id: 'usr-owner-1',
      actor_name: 'admin@siembox.local',
      role: 'owner',
      action: 'settings.update',
      resource_type: 'tenant_settings',
      resource_id: 'default',
      status: 'ok',
      ip: '127.0.0.1',
      prev_hash: '0000000000000000',
      entry_hash: '9a8b7c6d5e4f3a2b',
    },
    {
      id: 'aud-2',
      tenant_id: 'default',
      seq: 2,
      timestamp: t0 - 10 * minNs,
      actor_type: 'agent',
      actor_id: 'key-agent-1',
      actor_name: 'soc-copilot',
      role: 'agent',
      action: 'query.run',
      resource_type: 'siql',
      resource_id: 'logs',
      status: 'ok',
      ip: '127.0.0.1',
      prev_hash: '9a8b7c6d5e4f3a2b',
      entry_hash: '1c2d3e4f5a6b7c8d',
    },
  ];

  const settings = {
    tenant_settings: {
      tenant_id: 'default',
      workspace_name: 'Siembox E2E',
      retention_logs_days: 30,
      retention_spans_days: 30,
      retention_metrics_days: 90,
      quota_bytes: 5368709120,
      platform_quota_bytes: 5368709120,
      onboarding_completed: true,
      k2_consume_enabled: false,
      has_k2_token: false,
      k2_produce_enabled: false,
      updated_at: t0,
    },
    instance_settings: {
      storage_backend: 'local',
      s3_region: 'auto',
      has_s3_credentials: false,
      s3_path_style: true,
      object_cache_bytes: 67108864,
      updated_at: t0,
    },
    can_manage_storage: true,
    active_backend: 'local',
  };

  return {
    authMode: 'owner', // 'owner' | 'demo' | 'unauthenticated'
    ownerPrincipal,
    traces,
    signals,
    findings,
    scanRuns,
    stories,
    toxicCombinations,
    rules,
    cases,
    caseComments,
    keys,
    users,
    webhooks,
    integrations,
    mappings,
    auditEntries,
    settings,
    trustedBaselines: [],
    mutations: [],
    nextSeq: 100,
  };
}

export class MockServer {
  constructor({ distDir }) {
    this.distDir = path.resolve(distDir);
    this.state = createInitialState();
    this.wsSockets = new Set();
    this.tailTimers = new Set();
    this.server = http.createServer((req, res) => {
      this.handleHttp(req, res).catch((err) => {
        sendJson(res, 500, { error: err?.message || 'Mock server error' });
      });
    });
    this.server.on('upgrade', (req, socket) => {
      this.handleUpgrade(req, socket);
    });
  }

  async start(port = 0) {
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, '127.0.0.1', () => {
        this.server.removeListener('error', reject);
        resolve();
      });
    });
    const addr = this.server.address();
    this.port = addr.port;
    this.baseUrl = `http://127.0.0.1:${this.port}`;
    return this.baseUrl;
  }

  reset() {
    this.state = createInitialState();
  }

  setAuthMode(mode) {
    this.state.authMode = mode;
  }

  setOnboardingCompleted(completed) {
    this.state.settings.tenant_settings.onboarding_completed = Boolean(completed);
  }

  getMutations() {
    return [...this.state.mutations];
  }

  clearMutations() {
    this.state.mutations.length = 0;
  }

  pushTailRecord(frame) {
    for (const sock of this.wsSockets) {
      sendWsText(sock, frame);
    }
  }

  recordMutation(method, pathname, body) {
    this.state.mutations.push({ method, path: pathname, body, ts: Date.now() });
  }

  handleUpgrade(req, socket) {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname !== '/api/v1/tail') {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    if (!key) {
      socket.destroy();
      return;
    }
    const accept = crypto.createHash('sha1').update(String(key) + WS_GUID).digest('base64');
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '',
        '',
      ].join('\r\n')
    );

    const signal = url.searchParams.get('signal') || 'logs';
    this.wsSockets.add(socket);

    const makeRecord = (seq) => {
      if (signal === 'spans') {
        return {
          signal: 'spans',
          record: {
            timestamp: nowNs(),
            duration_ns: 18_400_000,
            trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
            span_id: `tail-span-${seq}`,
            service: 'checkout-api',
            operation: 'POST /api/checkout',
            status_code: 'OK',
          },
        };
      }
      return {
        signal,
        record: {
          seq,
          timestamp: nowNs(),
          severity: seq % 2 === 0 ? 'WARN' : 'ERROR',
          service: seq % 2 === 0 ? 'edge-waf' : 'checkout-api',
          host: 'edge-1',
          trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
          span_id: 'span-api-002',
          body: `Live tail event #${seq} from edge-waf`,
          attrs: { src_ip: '198.51.100.7', stream: 'tail' },
        },
      };
    };

    const initialTimer = setTimeout(() => {
      sendWsText(socket, makeRecord(this.state.nextSeq++));
    }, 80);
    const interval = setInterval(() => {
      sendWsText(socket, makeRecord(this.state.nextSeq++));
    }, 1200);
    this.tailTimers.add(initialTimer);
    this.tailTimers.add(interval);

    socket.on('data', (buf) => {
      if (buf.length < 2) return;
      const opcode = buf[0] & 0x0f;
      if (opcode === 0x8) {
        socket.end(encodeWsFrame(0x8, Buffer.alloc(0)));
      } else if (opcode === 0x9) {
        socket.write(encodeWsFrame(0xA, Buffer.alloc(0)));
      }
    });

    const cleanup = () => {
      clearTimeout(initialTimer);
      clearInterval(interval);
      this.tailTimers.delete(initialTimer);
      this.tailTimers.delete(interval);
      this.wsSockets.delete(socket);
    };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  }

  buildExplorerRows(startNs, endNs) {
    const end = Number.isFinite(endNs) && endNs > 0 ? endNs : nowNs();
    const start = Number.isFinite(startNs) && startNs > 0 && startNs < end ? startNs : end - 3_600_000_000_000;
    const span = Math.max(24_000_000_000, end - start);
    const severities = ['ERROR', 'WARN', 'INFO', 'INFO', 'ERROR', 'WARN'];
    const services = ['checkout-api', 'edge-waf', 'payments-db', 'auth-service'];
    const hosts = ['prod-app-1', 'edge-1', 'db-primary-1', 'auth-pod-2'];
    const ips = ['198.51.100.7', '203.0.113.42', '10.0.4.12'];
    const rows = [];
    for (let i = 0; i < 96; i++) {
      const frac = (i + 0.5) / 96;
      const ts = Math.round(start + span * frac);
      const sev = severities[i % severities.length];
      const svc = services[i % services.length];
      const host = hosts[i % hosts.length];
      const ip = ips[i % ips.length];
      const status = sev === 'ERROR' ? '500' : sev === 'WARN' ? '429' : '200';
      rows.push({
        seq: i + 1,
        timestamp: ts,
        severity: sev,
        service: svc,
        host,
        trace_id: i % 3 === 0 ? '4bf92f3577b34da6a3ce929d0e0e4736' : '7a11b2c3d4e5f60718293a4b5c6d7e8f',
        span_id: i % 3 === 0 ? 'span-api-002' : 'span-root-001',
        body:
          sev === 'ERROR'
            ? `pq: syntax error near UNION SELECT from ${ip} on ${svc} (#${i + 1})`
            : `${svc} handled request from ${ip} status=${status} (#${i + 1})`,
        attrs: {
          src_ip: ip,
          'http.status_code': status,
          status_code: status,
          repo: `acme/${svc}`,
          category: svc === 'checkout-api' ? 'sast' : 'sca',
          scanner: svc === 'checkout-api' ? 'semgrep' : 'trivy',
        },
      });
    }
    return rows;
  }

  buildSitrep() {
    const t0 = nowNs();
    return {
      range: '24h',
      generated_at: t0,
      summary: {
        active_stories: this.state.stories.filter((s) => s.status === 'open' || s.status === 'investigating').length,
        critical_stories: this.state.stories.filter((s) => s.severity === 'critical').length,
        high_stories: this.state.stories.filter((s) => s.severity === 'high').length,
        toxic_count: this.state.toxicCombinations.length,
        top_toxic_service: 'checkout-api',
        top_toxic_score: 94,
        drifted_services: 1,
        unscanned_services: 0,
        verified_services: 2,
        anomalies_24h: 2,
        posture: {
          sast: 4,
          dast: 2,
          sca: 5,
          secret: 1,
          iac: 1,
          misconfig: 1,
          container: 2,
        },
      },
      stories: this.state.stories,
      toxic_combinations: this.state.toxicCombinations,
    };
  }

  buildGraph(range = '24h') {
    return {
      range,
      nodes: [
        {
          id: 'waf:edge-waf',
          asset_type: 'waf',
          asset_id: 'edge-waf',
          label: 'edge-waf',
          layer: 0,
          environment: 'prod',
          status: 'warn',
          drift_status: 'verified',
          internet_facing: true,
          calls: 14200,
          errors: 42,
          error_rate: 0.003,
          p95_ms: 18.4,
          p99_ms: 34.0,
          posture_counts: { sca: 2, dast: 1 },
          active_stories: 0,
          anomaly_count: 0,
          toxic_score: 32,
          waf_blocks: 19,
        },
        {
          id: 'service:checkout-api',
          asset_type: 'service',
          asset_id: 'checkout-api',
          label: 'checkout-api',
          layer: 1,
          environment: 'prod',
          status: 'critical',
          drift_status: 'drifted',
          internet_facing: true,
          calls: 8400,
          errors: 185,
          error_rate: 0.022,
          p95_ms: 142.0,
          p99_ms: 310.0,
          posture_counts: { sast: 2, sca: 1, dast: 1, secret: 1 },
          active_stories: 1,
          anomaly_count: 2,
          toxic_score: 94,
          image_digest: 'sha256:abcdef1234567890',
          running_containers: 3,
        },
        {
          id: 'service:auth-service',
          asset_type: 'service',
          asset_id: 'auth-service',
          label: 'auth-service',
          layer: 1,
          environment: 'prod',
          status: 'warn',
          drift_status: 'verified',
          internet_facing: true,
          calls: 5100,
          errors: 45,
          error_rate: 0.0088,
          p95_ms: 28.0,
          p99_ms: 62.0,
          posture_counts: { sast: 2 },
          active_stories: 1,
          anomaly_count: 0,
          toxic_score: 62,
          running_containers: 2,
        },
        {
          id: 'datastore:payments-db',
          asset_type: 'datastore',
          asset_id: 'payments-db',
          label: 'payments-db',
          layer: 2,
          environment: 'prod',
          status: 'ok',
          drift_status: 'verified',
          internet_facing: false,
          calls: 6100,
          errors: 18,
          error_rate: 0.003,
          p95_ms: 48.0,
          p99_ms: 95.0,
          posture_counts: { sca: 2 },
          active_stories: 0,
          anomaly_count: 0,
          toxic_score: 15,
        },
      ],
      edges: [
        {
          id: 'e1',
          source: 'waf:edge-waf',
          target: 'service:checkout-api',
          kind: 'waf_route',
          calls: 8400,
          errors: 42,
          p95_ms: 18.4,
          blocked_count: 19,
        },
        {
          id: 'e2',
          source: 'service:checkout-api',
          target: 'datastore:payments-db',
          kind: 'rpc',
          calls: 6100,
          errors: 18,
          p95_ms: 48.0,
          anomalous: true,
          badge: 'SQLi',
        },
        {
          id: 'e3',
          source: 'waf:edge-waf',
          target: 'service:auth-service',
          kind: 'waf_route',
          calls: 5100,
          errors: 45,
          p95_ms: 28.0,
          blocked_count: 12,
        },
        {
          id: 'e4',
          source: 'service:auth-service',
          target: 'datastore:payments-db',
          kind: 'rpc',
          calls: 2200,
          errors: 2,
          p95_ms: 14.0,
        },
      ],
    };
  }

  buildDossier(assetType, assetId) {
    const t0 = nowNs();
    const minNs = 60_000_000_000;
    const assetFindings = this.state.findings.filter((f) => f.service === assetId || assetId === 'checkout-api');
    const byCat = {};
    for (const f of assetFindings) {
      if (!byCat[f.category]) byCat[f.category] = [];
      byCat[f.category].push(f);
    }
    const toxic = this.state.toxicCombinations.find((t) => t.service === assetId) || this.state.toxicCombinations[0];
    return {
      asset_type: assetType,
      asset_id: assetId,
      resolved_target: `${assetType}:${assetId}`,
      asset: {
        tenant_id: 'default',
        asset_type: assetType,
        asset_id: assetId,
        service: assetId,
        environment: 'prod',
        host: 'prod-app-1',
        region: 'us-east-1',
        image_name: `ghcr.io/acme/${assetId}`,
        image_digest: 'sha256:abcdef1234567890',
        commit_sha: 'a1b2c3d4',
        version: 'v2.1.0',
        internet_facing: assetType !== 'datastore',
        observed_hosts: ['checkout.acme.test'],
        first_seen_ts: t0 - 48 * 3_600_000_000_000,
        last_seen_ts: t0 - minNs,
      },
      drift: {
        service: assetId,
        status: assetId === 'checkout-api' ? 'drifted' : 'verified',
        running_digest: 'sha256:abcdef1234567890',
        expected_digest: 'sha256:1111222233334444',
        reason: assetId === 'checkout-api' ? 'Container restarted with unsigned hotfix image' : 'Matches CI artifact',
        active_containers: 3,
        drifted_containers: assetId === 'checkout-api' ? 1 : 0,
        unscanned_containers: 0,
      },
      toxic,
      red: { calls: 8400, errors: 185, error_rate: 0.022, p95_ms: 142.0, p99_ms: 310.0 },
      waf: { blocked_count: 19, allowed_count: 8381, range: '24h' },
      containers: [
        {
          tenant_id: 'default',
          asset_type: 'container',
          asset_id: 'ctr-checkout-01',
          service: assetId,
          host: 'prod-app-1',
          image_name: `ghcr.io/acme/${assetId}`,
          image_digest: 'sha256:abcdef1234567890',
          internet_facing: true,
          first_seen_ts: t0 - 10 * minNs,
          last_seen_ts: t0 - minNs,
        },
      ],
      observed_egress: [
        {
          host: 'drop.bad-actor.example',
          first_seen_ts: t0 - 15 * minNs,
          last_seen_ts: t0 - 2 * minNs,
          hit_count: 7,
          state: 'anomalous',
          scope_key: `service:${assetId}`,
        },
        {
          host: 'api.stripe.com',
          first_seen_ts: t0 - 24 * 3_600_000_000_000,
          last_seen_ts: t0 - minNs,
          hit_count: 4200,
          state: 'baseline',
          scope_key: `service:${assetId}`,
        },
      ],
      observed_tls_issuers: [
        {
          upstream_host: 'drop.bad-actor.example',
          issuer: 'CN=untrusted-selfsigned',
          first_seen_ts: t0 - 15 * minNs,
          last_seen_ts: t0 - 2 * minNs,
          hit_count: 7,
          state: 'anomalous',
          scope_key: `service:${assetId}`,
        },
      ],
      findings: assetFindings,
      findings_by_category: byCat,
      stories: this.state.stories,
      recent_signals: this.state.signals.slice(0, 4),
      recent_traces: [
        {
          trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
          span_id: 'span-api-002',
          operation: 'POST /api/checkout',
          status_code: 'ERROR',
          duration_ms: 215.4,
          timestamp: t0 - 5 * minNs,
        },
      ],
      mappings: this.state.mappings,
    };
  }

  async handleHttp(req, res) {
    const url = new URL(req.url, 'http://127.0.0.1');
    const p = url.pathname;
    const method = req.method || 'GET';

    // Public infra
    if (p === '/healthz') return sendJson(res, 200, { status: 'ok', runtime: 'e2e-mock', storage_backend: 'local' });
    if (p === '/readyz') return sendJson(res, 200, { status: 'ready', storage_backend: 'local' });
    if (p === '/mcp') return sendJson(res, 200, { jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-03-26', tools: [] } });
    if (p.startsWith('/v1/') || p.startsWith('/api/v1/ingest/')) {
      await readJsonBody(req).catch(() => ({}));
      return sendJson(res, 200, {});
    }

    // Enforce agent-key restriction on /api/v1/*
    const authHdr = String(req.headers.authorization || '');
    if (p.startsWith('/api/v1/') && authHdr.includes('sbx_agt_')) {
      return sendJson(res, 403, { error: 'agent keys are restricted to /mcp' });
    }

    // Auth endpoints
    if (p === '/api/v1/auth/status' && method === 'GET') {
      if (this.state.authMode === 'demo') {
        return sendJson(res, 200, { demo_enabled: true, demo_api_key: DEMO_KEY, single_org: true, principal: null });
      }
      if (this.state.authMode === 'unauthenticated') {
        return sendJson(res, 200, { demo_enabled: false, single_org: false, principal: null });
      }
      return sendJson(res, 200, { demo_enabled: false, single_org: true, principal: this.state.ownerPrincipal });
    }

    if (p === '/api/v1/auth/login' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      if (body.api_key && String(body.api_key).startsWith('sbx_agt_')) {
        return sendJson(res, 403, { error: 'agent keys are restricted to /mcp' });
      }
      if (body.password === 'wrong' || body.api_key === 'invalid') {
        return sendJson(res, 401, { error: 'invalid credentials' });
      }
      this.state.authMode = 'owner';
      return sendJson(res, 200, { token: 'sbx_ses_e2e_mock', principal: this.state.ownerPrincipal });
    }

    if (p === '/api/v1/auth/logout' && method === 'POST') {
      this.recordMutation(method, p, {});
      this.state.authMode = 'demo';
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/v1/auth/me' && method === 'GET') {
      return sendJson(res, 200, { principal: this.state.authMode === 'owner' ? this.state.ownerPrincipal : null });
    }

    // Overview
    if (p === '/api/v1/overview' && method === 'GET') {
      const t0 = nowNs();
      return sendJson(res, 200, {
        tenant_id: 'default',
        ingest_eps: 42.5,
        ingest_bytes_per_sec: 65536,
        ingest_logs_eps: 25.0,
        ingest_spans_eps: 12.5,
        ingest_metrics_eps: 5.0,
        storage_bytes: 104857600,
        storage_raw_bytes: 524288000,
        storage_saved_bytes: 419430400,
        compression_ratio: 5.0,
        compression_pct: 80.0,
        quota_bytes: 5368709120,
        hot_ring_bytes: 8388608,
        hot_ring_cap_bytes: 67108864,
        hot_events: 1240,
        live_subscribers: 1,
        wal_bytes: 65536,
        l0_buffered_rows: 120,
        l0_buffered_bytes: 32768,
        segment_count: 14,
        l0_segments: 4,
        l1_segments: 10,
        cold_rows: 250000,
        signals_by_severity: { critical: 2, high: 4, medium: 4, low: 2 },
        signals_by_status: { open: 7, triaging: 2, escalated: 1, benign: 2 },
        enabled_rules: this.state.rules.filter((r) => r.enabled).length,
        total_rules: this.state.rules.length,
        correlation_keys: 18,
        tracked_entities: 12,
        open_cases: this.state.cases.filter((c) => c.status === 'open' || c.status === 'investigating').length,
        cases_by_status: { open: 0, investigating: 1, resolved: 3, false_positive: 0 },
        active_services: 4,
        active_hosts: 3,
        metric_series: 12,
        metric_names: 3,
        retention_logs_days: 30,
        retention_metrics_days: 90,
        streams: [
          { signal: 'logs', ingest_eps: 25.0, total_rows: 150000, cold_rows: 149000, l0_rows: 100, hot_rows: 900, raw_bytes: 300000000, storage_bytes: 60000000, saved_bytes: 240000000, compression_ratio: 5.0, compression_pct: 80, segment_count: 6, l0_segments: 2, l1_segments: 4, retention_days: 30 },
          { signal: 'spans', ingest_eps: 12.5, total_rows: 80000, cold_rows: 79800, l0_rows: 20, hot_rows: 180, raw_bytes: 180000000, storage_bytes: 36000000, saved_bytes: 144000000, compression_ratio: 5.0, compression_pct: 80, segment_count: 5, l0_segments: 1, l1_segments: 4, retention_days: 30 },
          { signal: 'metrics', ingest_eps: 5.0, total_rows: 20000, cold_rows: 19900, l0_rows: 0, hot_rows: 100, raw_bytes: 44288000, storage_bytes: 8857600, saved_bytes: 35430400, compression_ratio: 5.0, compression_pct: 80, segment_count: 3, l0_segments: 1, l1_segments: 2, retention_days: 90 },
        ],
        top_entities: [
          { tenant_id: 'default', entity_type: 'ip', entity_id: '198.51.100.7', score: 92.5, signal_count: 6, last_seen_ts: t0, recent_rules: ['sbx-waf-sqli-probe'] },
          { tenant_id: 'default', entity_type: 'service', entity_id: 'checkout-api', score: 78.0, signal_count: 4, last_seen_ts: t0, recent_rules: ['sbx-anomalous-egress'] },
          { tenant_id: 'default', entity_type: 'service', entity_id: 'auth-service', score: 61.0, signal_count: 2, last_seen_ts: t0, recent_rules: ['sbx-cred-stuffing'] },
        ],
        services: [
          { service: 'edge-waf', requests: 14200, errors: 42, error_rate: 0.003, p50_ms: 4.2, p95_ms: 18.4, p99_ms: 34.0 },
          { service: 'checkout-api', requests: 8400, errors: 185, error_rate: 0.022, p50_ms: 24.0, p95_ms: 142.0, p99_ms: 310.0 },
          { service: 'payments-db', requests: 6100, errors: 18, error_rate: 0.003, p50_ms: 8.5, p95_ms: 48.0, p99_ms: 95.0 },
          { service: 'auth-service', requests: 5100, errors: 45, error_rate: 0.0088, p50_ms: 11.0, p95_ms: 28.0, p99_ms: 62.0 },
        ],
        service_edges: 4,
      });
    }

    // Explorer Query
    if (p === '/api/v1/query' && method === 'POST') {
      const body = await readJsonBody(req);
      const q = String(body.query || '').trim();
      if (!q || /^(invalid|bad_source|unknown_sig)\b/i.test(q) || /\|\s*$/.test(q)) {
        return sendJson(res, 400, { error: `SiQL syntax error near "${q || '<empty>'}"` });
      }
      const lower = q.toLowerCase();
      let signal = 'logs';
      if (lower.startsWith('spans')) signal = 'spans';
      else if (lower.startsWith('metrics')) signal = 'metrics';
      else if (lower.startsWith('signals')) signal = 'signals';
      else if (lower.startsWith('findings')) signal = 'findings';
      else if (lower.startsWith('stories')) signal = 'stories';
      else if (lower.startsWith('audit')) signal = 'audit';

      if (signal === 'signals') {
        return sendJson(res, 200, {
          signal: 'signals',
          columns: ['timestamp', 'severity', 'rule_id', 'entity_id', 'summary'],
          rows: this.state.signals,
          stats: { segments_evaluated: 2, segments_pruned: 1, rows_scanned: 120, hot_rows_scanned: 12, duration_ms: 1.9 },
        });
      }
      if (signal === 'findings') {
        return sendJson(res, 200, {
          signal: 'findings',
          columns: ['severity', 'scanner', 'category', 'service', 'title'],
          rows: this.state.findings,
          stats: { segments_evaluated: 2, segments_pruned: 0, rows_scanned: 50, hot_rows_scanned: 13, duration_ms: 2.1 },
        });
      }
      if (signal === 'spans') {
        const t0 = nowNs();
        return sendJson(res, 200, {
          signal: 'spans',
          columns: ['timestamp', 'service', 'operation', 'status_code', 'duration_ns', 'trace_id'],
          rows: [
            { timestamp: t0 - 120_000_000_000, service: 'edge-waf', operation: 'POST /api/checkout', status_code: 'OK', duration_ns: 215400000, trace_id: '4bf92f3577b34da6a3ce929d0e0e4736', span_id: 'span-root-001' },
            { timestamp: t0 - 90_000_000_000, service: 'checkout-api', operation: 'applyCoupon', status_code: 'ERROR', duration_ns: 165000000, trace_id: '4bf92f3577b34da6a3ce929d0e0e4736', span_id: 'span-api-002' },
            { timestamp: t0 - 60_000_000_000, service: 'payments-db', operation: 'SELECT coupons', status_code: 'ERROR', duration_ns: 95000000, trace_id: '4bf92f3577b34da6a3ce929d0e0e4736', span_id: 'span-db-003' },
          ],
          stats: { segments_evaluated: 4, segments_pruned: 2, rows_scanned: 1200, hot_rows_scanned: 45, duration_ms: 2.4 },
        });
      }
      if (signal === 'metrics') {
        return sendJson(res, 200, {
          signal: 'metrics',
          columns: ['service', 'count', 'p95_ms'],
          rows: [
            { service: 'checkout-api', count: 8400, p95_ms: 142.0 },
            { service: 'edge-waf', count: 14200, p95_ms: 18.4 },
            { service: 'payments-db', count: 6100, p95_ms: 48.0 },
          ],
          stats: { segments_evaluated: 3, segments_pruned: 1, rows_scanned: 900, hot_rows_scanned: 30, duration_ms: 1.8 },
        });
      }
      if (signal === 'audit') {
        return sendJson(res, 200, {
          signal: 'audit',
          columns: ['seq', 'timestamp', 'actor_name', 'action', 'resource_type', 'status'],
          rows: this.state.auditEntries,
          stats: { segments_evaluated: 1, segments_pruned: 0, rows_scanned: 2, hot_rows_scanned: 2, duration_ms: 1.1 },
        });
      }

      let rows = this.buildExplorerRows(body.start_ns, body.end_ns);
      const sevMatch = q.match(/severity\s*==?\s*['"]?([A-Za-z]+)['"]?/i);
      if (sevMatch) rows = rows.filter((r) => r.severity.toLowerCase() === sevMatch[1].toLowerCase());
      const svcMatch = q.match(/service\s*==?\s*['"]?([A-Za-z0-9_-]+)['"]?/i);
      if (svcMatch) rows = rows.filter((r) => r.service === svcMatch[1]);
      const traceMatch = q.match(/trace_id\s*==?\s*['"]?([a-f0-9]+)['"]?/i);
      if (traceMatch) rows = rows.filter((r) => r.trace_id === traceMatch[1]);
      const ipMatch = q.match(/src_ip\s*==?\s*['"]?([0-9.]+)['"]?/i);
      if (ipMatch) rows = rows.filter((r) => r.attrs?.src_ip === ipMatch[1]);

      const limit = Number(body.limit) || 200;
      return sendJson(res, 200, {
        signal: 'logs',
        columns: ['timestamp', 'severity', 'service', 'host', 'trace_id', 'body'],
        rows: rows.slice(0, limit),
        stats: { segments_evaluated: 6, segments_pruned: 4, rows_scanned: 4200, hot_rows_scanned: 120, duration_ms: 3.8 },
      });
    }

    // Traces
    if (p === '/api/v1/traces' && method === 'GET') {
      let list = [...this.state.traces];
      const svc = url.searchParams.get('service');
      const status = url.searchParams.get('status');
      const minMs = Number(url.searchParams.get('min_duration_ms') || 0);
      if (svc) list = list.filter((t) => t.services.includes(svc));
      if (status === 'ERROR') list = list.filter((t) => t.error_count > 0);
      if (status === 'OK') list = list.filter((t) => t.error_count === 0);
      if (minMs > 0) list = list.filter((t) => t.duration_ms >= minMs);
      return sendJson(res, 200, { traces: list });
    }

    if (p.startsWith('/api/v1/traces/') && method === 'GET') {
      const traceId = decodeURIComponent(p.slice('/api/v1/traces/'.length));
      const baseTs = nowNs() - 300_000_000;
      const ms = 1_000_000;
      return sendJson(res, 200, {
        trace_id: traceId,
        start_ts: baseTs,
        duration_ns: 215.4 * ms,
        critical_path_span_ids: ['span-root-001', 'span-api-002', 'span-db-003'],
        spans: [
          {
            trace_id: traceId,
            span_id: 'span-root-001',
            service: 'edge-waf',
            operation: 'POST /api/checkout',
            kind: 'SERVER',
            status_code: 'OK',
            host: 'edge-1',
            timestamp: baseTs,
            end_timestamp: baseTs + 215 * ms,
            duration_ns: 215 * ms,
            attrs: { 'http.method': 'POST', 'http.route': '/api/checkout', 'net.peer.ip': '198.51.100.7' },
            events: [{ timestamp: baseTs + 2 * ms, name: 'waf.inspect', attrs: { rule: 'sqli-check' } }],
          },
          {
            trace_id: traceId,
            span_id: 'span-api-002',
            parent_span_id: 'span-root-001',
            service: 'checkout-api',
            operation: 'applyCoupon',
            kind: 'SERVER',
            status_code: 'ERROR',
            status_msg: 'pq: syntax error near UNION SELECT',
            host: 'prod-app-1',
            timestamp: baseTs + 10 * ms,
            end_timestamp: baseTs + 195 * ms,
            duration_ns: 185 * ms,
            attrs: { 'code.filepath': 'services/checkout/handler.go', 'code.lineno': '142' },
            events: [{ timestamp: baseTs + 140 * ms, name: 'exception', attrs: { 'exception.type': 'SQLError' } }],
          },
          {
            trace_id: traceId,
            span_id: 'span-auth-004',
            parent_span_id: 'span-api-002',
            service: 'auth-service',
            operation: 'verifySession',
            kind: 'CLIENT',
            status_code: 'OK',
            host: 'auth-pod-2',
            timestamp: baseTs + 18 * ms,
            end_timestamp: baseTs + 42 * ms,
            duration_ns: 24 * ms,
            attrs: { 'rpc.system': 'grpc' },
          },
          {
            trace_id: traceId,
            span_id: 'span-db-003',
            parent_span_id: 'span-api-002',
            service: 'payments-db',
            operation: 'SELECT coupons',
            kind: 'CLIENT',
            status_code: 'ERROR',
            status_msg: 'syntax error at or near UNION',
            host: 'db-primary-1',
            timestamp: baseTs + 50 * ms,
            end_timestamp: baseTs + 170 * ms,
            duration_ns: 120 * ms,
            attrs: { 'db.system': 'postgresql', 'db.statement': "SELECT discount FROM coupons WHERE code = '' UNION SELECT" },
          },
          {
            trace_id: traceId,
            span_id: 'span-egress-005',
            parent_span_id: 'span-api-002',
            service: 'checkout-api',
            operation: 'TLS connect drop.bad-actor.example',
            kind: 'CLIENT',
            status_code: 'OK',
            host: 'prod-app-1',
            timestamp: baseTs + 172 * ms,
            end_timestamp: baseTs + 194 * ms,
            duration_ns: 22 * ms,
            attrs: { 'net.peer.name': 'drop.bad-actor.example' },
          },
        ],
        logs: [
          {
            seq: 1,
            timestamp: baseTs + 125 * ms,
            trace_id: traceId,
            span_id: 'span-api-002',
            severity: 'ERROR',
            service: 'checkout-api',
            host: 'prod-app-1',
            body: 'pq: syntax error near UNION SELECT from 198.51.100.7',
            attrs: { src_ip: '198.51.100.7' },
          },
          {
            seq: 2,
            timestamp: baseTs + 175 * ms,
            trace_id: traceId,
            span_id: 'span-egress-005',
            severity: 'WARN',
            service: 'checkout-api',
            host: 'prod-app-1',
            body: 'Outbound TLS handshake to unbaselined host drop.bad-actor.example',
            attrs: { dst_host: 'drop.bad-actor.example' },
          },
        ],
      });
    }

    if (p === '/api/v1/topology' && method === 'GET') {
      return sendJson(res, 200, {
        nodes: [
          { service: 'edge-waf', calls: 14200, errors: 42, p50_ms: 4.2, p95_ms: 18.4, p99_ms: 34.0 },
          { service: 'checkout-api', calls: 8400, errors: 185, p50_ms: 24.0, p95_ms: 142.0, p99_ms: 310.0 },
          { service: 'payments-db', calls: 6100, errors: 18, p50_ms: 8.5, p95_ms: 48.0, p99_ms: 95.0 },
          { service: 'auth-service', calls: 5100, errors: 45, p50_ms: 11.0, p95_ms: 28.0, p99_ms: 62.0 },
        ],
        edges: [
          { source: 'edge-waf', target: 'checkout-api', calls: 8400, errors: 185, p50_ms: 24.0, p95_ms: 142.0, p99_ms: 310.0 },
          { source: 'checkout-api', target: 'payments-db', calls: 6100, errors: 18, p50_ms: 8.5, p95_ms: 48.0, p99_ms: 95.0 },
          { source: 'edge-waf', target: 'auth-service', calls: 5100, errors: 45, p50_ms: 11.0, p95_ms: 28.0, p99_ms: 62.0 },
          { source: 'auth-service', target: 'payments-db', calls: 2200, errors: 2, p50_ms: 5.0, p95_ms: 14.0, p99_ms: 25.0 },
        ],
      });
    }

    // Metrics
    if (p === '/api/v1/metrics/names' && method === 'GET') {
      return sendJson(res, 200, {
        names: ['http.server.duration_ms', 'db.client.duration_ms', 'process.cpu.utilization'],
      });
    }

    if (p === '/api/v1/metrics/series' && method === 'GET') {
      const name = url.searchParams.get('name') || 'http.server.duration_ms';
      const endNs = Number(url.searchParams.get('end_ns')) || nowNs();
      const startNs = Number(url.searchParams.get('start_ns')) || endNs - 3_600_000_000_000;
      const span = Math.max(60_000_000_000, endNs - startNs);
      const makePoints = (base, spike) => {
        const pts = [];
        for (let i = 0; i < 16; i++) {
          const ts = Math.round(startNs + (span * i) / 15);
          const val = Number((base + Math.sin(i * 0.7) * 8 + (i === 10 ? spike : 0)).toFixed(2));
          pts.push({
            timestamp: ts,
            value: val,
            p50: Number((val * 0.85).toFixed(2)),
            p95: Number((val * 1.9).toFixed(2)),
            p99: Number((val * 2.8).toFixed(2)),
            ...(i % 5 === 0
              ? {
                  exemplar_trace_id: '4bf92f3577b34da6a3ce929d0e0e4736',
                  exemplar_span_id: 'span-api-002',
                }
              : {}),
          });
        }
        return pts;
      };
      return sendJson(res, 200, {
        name,
        series: [
          { service: 'checkout-api', points: makePoints(45, 95) },
          { service: 'edge-waf', points: makePoints(14, 18) },
          { service: 'payments-db', points: makePoints(22, 30) },
        ],
      });
    }

    // SIEM
    if (p === '/api/v1/siem/signals' && method === 'GET') {
      let list = [...this.state.signals];
      const status = url.searchParams.get('status');
      const severity = url.searchParams.get('severity');
      if (status && status !== 'all') list = list.filter((s) => s.status === status);
      if (severity && severity !== 'all') list = list.filter((s) => s.severity === severity);
      return sendJson(res, 200, { signals: list });
    }

    if (p.startsWith('/api/v1/siem/signals/') && method === 'PATCH') {
      const id = decodeURIComponent(p.slice('/api/v1/siem/signals/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const item = this.state.signals.find((s) => s.id === id);
      if (!item) return sendJson(res, 404, { error: 'signal not found' });
      item.status = body.status || item.status;
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/v1/siem/mitre' && method === 'GET') {
      return sendJson(res, 200, {
        tactics: [
          {
            id: 'TA0001',
            name: 'Initial Access',
            techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application', rule_count: 2, active_signals: 2 }],
          },
          {
            id: 'TA0002',
            name: 'Execution',
            techniques: [{ id: 'T1059', name: 'Command and Scripting Interpreter', rule_count: 1, active_signals: 1 }],
          },
          {
            id: 'TA0003',
            name: 'Persistence',
            techniques: [{ id: 'T1078', name: 'Valid Accounts', rule_count: 1, active_signals: 1 }],
          },
          {
            id: 'TA0004',
            name: 'Privilege Escalation',
            techniques: [{ id: 'T1548', name: 'Abuse Elevation Control Mechanism', rule_count: 1, active_signals: 1 }],
          },
          {
            id: 'TA0006',
            name: 'Credential Access',
            techniques: [
              { id: 'T1110', name: 'Brute Force', rule_count: 1, active_signals: 1 },
              { id: 'T1552', name: 'Unsecured Credentials', rule_count: 1, active_signals: 1 },
            ],
          },
          {
            id: 'TA0007',
            name: 'Discovery',
            techniques: [{ id: 'T1046', name: 'Network Service Discovery', rule_count: 1, active_signals: 1 }],
          },
          {
            id: 'TA0009',
            name: 'Collection',
            techniques: [{ id: 'T1005', name: 'Data from Local System', rule_count: 1, active_signals: 1 }],
          },
          {
            id: 'TA0010',
            name: 'Exfiltration',
            techniques: [{ id: 'T1041', name: 'Exfiltration Over C2 Channel', rule_count: 1, active_signals: 2 }],
          },
          {
            id: 'TA0011',
            name: 'Command and Control',
            techniques: [{ id: 'T1071', name: 'Application Layer Protocol', rule_count: 1, active_signals: 1 }],
          },
        ],
      });
    }

    if (p === '/api/v1/siem/entities' && method === 'GET') {
      const t0 = nowNs();
      return sendJson(res, 200, {
        entities: [
          { tenant_id: 'default', entity_type: 'ip', entity_id: '198.51.100.7', score: 92.5, signal_count: 6, last_seen_ts: t0, recent_rules: ['sbx-waf-sqli-probe', 'sbx-cred-stuffing'] },
          { tenant_id: 'default', entity_type: 'service', entity_id: 'checkout-api', score: 84.0, signal_count: 4, last_seen_ts: t0, recent_rules: ['sbx-anomalous-egress', 'sbx-secret-access'] },
          { tenant_id: 'default', entity_type: 'service', entity_id: 'payments-db', score: 54.0, signal_count: 2, last_seen_ts: t0, recent_rules: ['sbx-db-dump-query'] },
          { tenant_id: 'default', entity_type: 'ip', entity_id: '10.0.4.12', score: 38.0, signal_count: 1, last_seen_ts: t0, recent_rules: ['sbx-port-scan'] },
        ],
      });
    }

    if (p === '/api/v1/siem/rules' && method === 'GET') {
      return sendJson(res, 200, { rules: this.state.rules });
    }

    if (p === '/api/v1/siem/rules' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const yaml = String(body.yaml_body || '');
      if (!yaml.trim() || !yaml.includes('title:')) {
        return sendJson(res, 400, { error: 'Rule YAML must define a title' });
      }
      const idMatch = yaml.match(/^id:\s*(.+)$/m);
      const titleMatch = yaml.match(/^title:\s*(.+)$/m);
      const id = idMatch ? idMatch[1].trim() : `custom-rule-${this.state.rules.length + 1}`;
      const existing = this.state.rules.find((r) => r.id === id);
      const rule = {
        id,
        title: titleMatch ? titleMatch[1].trim() : id,
        level: 'high',
        enabled: body.enabled !== false,
        builtin: false,
        type: 'stateless',
        yaml_body: yaml,
      };
      if (existing) Object.assign(existing, rule);
      else this.state.rules.push(rule);
      return sendJson(res, 200, { rule });
    }

    if (p === '/api/v1/siem/replay' && method === 'POST') {
      const body = await readJsonBody(req);
      const yaml = String(body.yaml_body || '');
      if (!yaml.trim() || yaml.includes('INVALID_YAML') || !yaml.includes('title:')) {
        return sendJson(res, 200, {
          valid: false,
          matched_count: 0,
          signals: [],
          diagnostics: ['YAML validation failed: missing title or invalid rule syntax'],
        });
      }
      return sendJson(res, 200, {
        valid: true,
        matched_count: 1,
        signals: [this.state.signals[0]],
        diagnostics: ['Rule syntax valid', 'Matched 1 correlated attack sequence'],
      });
    }

    if (p === '/api/v1/siem/cases' && method === 'GET') {
      return sendJson(res, 200, { cases: this.state.cases });
    }

    if (p === '/api/v1/siem/cases' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const t0 = nowNs();
      const created = {
        id: `case-${this.state.cases.length + 1}`,
        tenant_id: 'default',
        title: body.title || 'Untitled Case',
        description: body.description || '',
        severity: body.severity || 'high',
        status: 'open',
        assignee: body.assignee || 'soc@siembox.local',
        signal_ids: body.signal_ids || [],
        trace_ids: body.trace_ids || [],
        ioc_tags: body.ioc_tags || [],
        created_at: t0,
        updated_at: t0,
      };
      this.state.cases.unshift(created);
      this.state.caseComments[created.id] = [];
      return sendJson(res, 201, { case: created });
    }

    if (p.startsWith('/api/v1/siem/cases/') && p.endsWith('/comments') && method === 'POST') {
      const caseId = decodeURIComponent(p.slice('/api/v1/siem/cases/'.length, -'/comments'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const comment = {
        id: `cmt-${Date.now()}`,
        case_id: caseId,
        tenant_id: 'default',
        author: body.author || 'admin@siembox.local',
        body: body.body || '',
        kind: 'note',
        created_at: nowNs(),
      };
      if (!this.state.caseComments[caseId]) this.state.caseComments[caseId] = [];
      this.state.caseComments[caseId].push(comment);
      return sendJson(res, 201, { comment });
    }

    if (p.startsWith('/api/v1/siem/cases/') && method === 'GET') {
      const caseId = decodeURIComponent(p.slice('/api/v1/siem/cases/'.length));
      const found = this.state.cases.find((c) => c.id === caseId);
      if (!found) return sendJson(res, 404, { error: 'case not found' });
      return sendJson(res, 200, { case: found, comments: this.state.caseComments[caseId] || [] });
    }

    if (p.startsWith('/api/v1/siem/cases/') && method === 'PATCH') {
      const caseId = decodeURIComponent(p.slice('/api/v1/siem/cases/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const found = this.state.cases.find((c) => c.id === caseId);
      if (!found) return sendJson(res, 404, { error: 'case not found' });
      found.status = body.status || found.status;
      found.updated_at = nowNs();
      return sendJson(res, 200, { ok: true });
    }

    // Scans
    if (p === '/api/v1/scans/summary' && method === 'GET') {
      const open = this.state.findings.filter((f) => f.status === 'open' || f.status === 'triaging');
      return sendJson(res, 200, {
        tenant_id: 'default',
        open_findings: open.length,
        critical_open: open.filter((f) => f.severity === 'critical').length,
        high_open: open.filter((f) => f.severity === 'high').length,
        medium_open: open.filter((f) => f.severity === 'medium').length,
        low_open: open.filter((f) => f.severity === 'low').length,
        secrets_open: open.filter((f) => f.category === 'secret').length,
        fixable_open: open.filter((f) => Boolean(f.fixed_version)).length,
        resolved_total: this.state.findings.filter((f) => f.status === 'resolved').length,
        repos_monitored: 3,
        runtime_exposed_count: open.filter((f) => f.runtime_exposed).length,
        by_scanner: { trivy: 5, semgrep: 4, gitleaks: 1, nuclei: 2 },
        by_category: { sca: 5, sast: 4, secret: 1, dast: 2 },
        recent_runs: this.state.scanRuns,
      });
    }

    if (p === '/api/v1/scans/runs' && method === 'GET') {
      return sendJson(res, 200, { runs: this.state.scanRuns });
    }

    if (p === '/api/v1/scans/findings' && method === 'GET') {
      let list = [...this.state.findings];
      const status = url.searchParams.get('status');
      const severity = url.searchParams.get('severity');
      const scanner = url.searchParams.get('scanner');
      const category = url.searchParams.get('category');
      const search = url.searchParams.get('search');
      const runtime = url.searchParams.get('runtime');
      if (status && status !== 'all') list = list.filter((f) => f.status === status);
      if (severity && severity !== 'all') list = list.filter((f) => f.severity === severity);
      if (scanner && scanner !== 'all') list = list.filter((f) => f.scanner === scanner);
      if (category && category !== 'all') list = list.filter((f) => f.category === category);
      if (runtime === '1' || runtime === 'true') list = list.filter((f) => f.runtime_exposed);
      if (search) {
        const s = search.toLowerCase();
        list = list.filter((f) => `${f.title} ${f.cve || ''} ${f.package || ''} ${f.service || ''}`.toLowerCase().includes(s));
      }
      return sendJson(res, 200, { findings: list });
    }

    if (p.startsWith('/api/v1/scans/findings/') && method === 'PATCH') {
      const id = decodeURIComponent(p.slice('/api/v1/scans/findings/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const item = this.state.findings.find((f) => f.id === id);
      if (!item) return sendJson(res, 404, { error: 'finding not found' });
      item.status = body.status || item.status;
      return sendJson(res, 200, { ok: true });
    }

    // Posture / Command
    if (p === '/api/v1/command/sitrep' && method === 'GET') {
      return sendJson(res, 200, this.buildSitrep());
    }

    if (p === '/api/v1/command/graph' && method === 'GET') {
      return sendJson(res, 200, this.buildGraph(url.searchParams.get('range') || '24h'));
    }

    if (p.startsWith('/api/v1/command/assets/') && method === 'GET') {
      const rest = p.slice('/api/v1/command/assets/'.length);
      const slash = rest.indexOf('/');
      const assetType = slash >= 0 ? decodeURIComponent(rest.slice(0, slash)) : 'service';
      const assetId = slash >= 0 ? decodeURIComponent(rest.slice(slash + 1)) : 'checkout-api';
      return sendJson(res, 200, this.buildDossier(assetType, assetId));
    }

    if (p === '/api/v1/command/stories' && method === 'GET') {
      return sendJson(res, 200, { stories: this.state.stories });
    }

    if (p.startsWith('/api/v1/command/stories/') && p.endsWith('/promote') && method === 'POST') {
      const storyId = decodeURIComponent(p.slice('/api/v1/command/stories/'.length, -'/promote'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const story = this.state.stories.find((s) => s.id === storyId);
      if (!story) return sendJson(res, 404, { error: 'story not found' });
      const t0 = nowNs();
      const createdCase = {
        id: `case-${this.state.cases.length + 1}`,
        tenant_id: 'default',
        title: story.title,
        description: `Promoted from Attack Story ${story.id}`,
        severity: story.severity,
        status: 'investigating',
        assignee: body.assignee || 'soc@siembox.local',
        signal_ids: story.signal_ids,
        trace_ids: story.trace_ids,
        ioc_tags: [story.primary_actor].filter(Boolean),
        created_at: t0,
        updated_at: t0,
      };
      story.case_id = createdCase.id;
      story.status = 'investigating';
      this.state.cases.unshift(createdCase);
      this.state.caseComments[createdCase.id] = [];
      return sendJson(res, 200, { case: createdCase, story });
    }

    if (p.startsWith('/api/v1/command/stories/') && method === 'GET') {
      const storyId = decodeURIComponent(p.slice('/api/v1/command/stories/'.length));
      const story = this.state.stories.find((s) => s.id === storyId);
      if (!story) return sendJson(res, 404, { error: 'story not found' });
      return sendJson(res, 200, { story });
    }

    if (p.startsWith('/api/v1/command/stories/') && method === 'PATCH') {
      const storyId = decodeURIComponent(p.slice('/api/v1/command/stories/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const story = this.state.stories.find((s) => s.id === storyId);
      if (!story) return sendJson(res, 404, { error: 'story not found' });
      story.status = body.status || story.status;
      return sendJson(res, 200, { story });
    }

    if (p === '/api/v1/command/baselines/trust' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const t0 = nowNs();
      const baseline = {
        tenant_id: 'default',
        scope_key: body.scope_key || 'service:checkout-api',
        kind: body.kind || 'egress_dest',
        value: body.value || 'unknown',
        state: 'trusted',
        first_seen_ts: t0,
        last_seen_ts: t0,
        last_alert_ts: t0,
        hit_count: 1,
      };
      this.state.trustedBaselines.push(baseline);
      return sendJson(res, 200, { baseline });
    }

    if (p === '/api/v1/command/mappings' && method === 'GET') {
      return sendJson(res, 200, { mappings: this.state.mappings });
    }

    if (p === '/api/v1/command/mappings' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const mapping = {
        id: `map-${this.state.mappings.length + 1}`,
        tenant_id: 'default',
        match_kind: body.match_kind || 'repo',
        pattern: body.pattern || '',
        target_asset_type: body.target_asset_type || 'service',
        target_asset_id: body.target_asset_id || 'checkout-api',
        created_at: nowNs(),
      };
      this.state.mappings.push(mapping);
      return sendJson(res, 201, { mapping });
    }

    if (p.startsWith('/api/v1/command/mappings/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/v1/command/mappings/'.length));
      this.recordMutation(method, p, {});
      this.state.mappings = this.state.mappings.filter((m) => m.id !== id);
      return sendJson(res, 200, { ok: true });
    }

    // Settings & Integrations
    if (p === '/api/v1/settings' && method === 'GET') {
      return sendJson(res, 200, this.state.settings);
    }

    if (p === '/api/v1/settings' && method === 'PATCH') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const ts = this.state.settings.tenant_settings;
      const is = this.state.settings.instance_settings;
      if (body.workspace_name !== undefined) ts.workspace_name = body.workspace_name;
      if (body.retention_logs_days !== undefined) ts.retention_logs_days = Number(body.retention_logs_days);
      if (body.retention_spans_days !== undefined) ts.retention_spans_days = Number(body.retention_spans_days);
      if (body.retention_metrics_days !== undefined) ts.retention_metrics_days = Number(body.retention_metrics_days);
      if (body.quota_bytes !== undefined) ts.quota_bytes = Number(body.quota_bytes);
      if (body.onboarding_completed !== undefined) ts.onboarding_completed = Boolean(body.onboarding_completed);
      if (body.k2_consume_enabled !== undefined) ts.k2_consume_enabled = Boolean(body.k2_consume_enabled);
      if (body.k2_produce_enabled !== undefined) ts.k2_produce_enabled = Boolean(body.k2_produce_enabled);
      if (body.storage_backend !== undefined) {
        is.storage_backend = body.storage_backend;
        this.state.settings.active_backend = body.storage_backend;
      }
      if (body.s3_path_style !== undefined) is.s3_path_style = Boolean(body.s3_path_style);
      ts.updated_at = nowNs();
      is.updated_at = nowNs();
      return sendJson(res, 200, {
        tenant_settings: ts,
        instance_settings: is,
        quota_clamped: false,
        active_backend: this.state.settings.active_backend,
      });
    }

    if (p === '/api/v1/settings/cleanup' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const plan = {
        tenant_id: 'default',
        expired_segments: 3,
        expired_segment_ids: ['seg-old-1', 'seg-old-2', 'seg-old-3'],
        reclaimable_bytes: 12582912,
        l0_compactable_segments: 2,
        expired_containers: 4,
        expired_waf_stats: 1,
        expired_closed_stories: 0,
        expired_sessions: 2,
        audit_logs_preserved: true,
        plan_hash: 'sha256:cleanup-plan-e2e',
        confirm_token: 'cln_tok_e2e_1234',
        confirm_expires_at: nowNs() + 300_000_000_000,
      };
      return sendJson(res, 200, {
        dry_run: Boolean(body.dry_run),
        plan,
        deleted_segments: body.dry_run ? 0 : 3,
        compacted_segments: body.dry_run ? 0 : 2,
        freed_bytes: body.dry_run ? 0 : 12582912,
        pruned_containers: body.dry_run ? 0 : 4,
        pruned_waf_stats: body.dry_run ? 0 : 1,
        pruned_closed_stories: 0,
        pruned_sessions: body.dry_run ? 0 : 2,
        audit_logs_preserved: true,
      });
    }

    if (p === '/api/v1/integrations' && method === 'GET') {
      return sendJson(res, 200, { integrations: this.state.integrations });
    }

    if (p === '/api/v1/integrations' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const t0 = nowNs();
      const created = {
        id: `int-${this.state.integrations.length + 1}`,
        tenant_id: 'default',
        provider: body.provider || 'github',
        name: body.name || 'new-integration',
        config: body.config || {},
        has_secret: Boolean(body.secrets),
        status: 'connected',
        last_sync_ts: t0,
        discovered: [],
        selected: body.selected || [],
        created_at: t0,
        updated_at: t0,
      };
      this.state.integrations.push(created);
      return sendJson(res, 201, { integration: created, synced_mappings: 0, k2_attached: false });
    }

    if (p.startsWith('/api/v1/integrations/') && p.endsWith('/discover') && method === 'POST') {
      const id = decodeURIComponent(p.slice('/api/v1/integrations/'.length, -'/discover'.length));
      this.recordMutation(method, p, {});
      const item = this.state.integrations.find((it) => it.id === id);
      if (!item) return sendJson(res, 404, { error: 'integration not found' });
      return sendJson(res, 200, {
        integration: item,
        discovery: { provider: item.provider, resources: item.discovered, synced_at: nowNs() },
      });
    }

    if (p.startsWith('/api/v1/integrations/') && method === 'PATCH') {
      const id = decodeURIComponent(p.slice('/api/v1/integrations/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const item = this.state.integrations.find((it) => it.id === id);
      if (!item) return sendJson(res, 404, { error: 'integration not found' });
      if (body.name) item.name = body.name;
      if (body.selected) item.selected = body.selected;
      item.updated_at = nowNs();
      return sendJson(res, 200, { integration: item, synced_mappings: 1, k2_attached: false });
    }

    if (p.startsWith('/api/v1/integrations/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/v1/integrations/'.length));
      this.recordMutation(method, p, {});
      this.state.integrations = this.state.integrations.filter((it) => it.id !== id);
      return sendJson(res, 200, { ok: true });
    }

    // Admin Keys, Users, Audit, Webhooks
    if (p === '/api/v1/admin/keys' && method === 'GET') {
      return sendJson(res, 200, { keys: this.state.keys });
    }

    if (p === '/api/v1/admin/keys' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const scope = body.scope || 'ingest';
      const prefix = scope === 'agent' ? 'sbx_agt_e2e1' : 'sbx_ing_e2e1';
      const record = {
        id: `key-${Date.now()}`,
        tenant_id: 'default',
        name: body.name || 'e2e-key',
        prefix,
        scope,
        agent_name: body.agent_name,
        agent_permissions: body.agent_permissions,
        rate_limit_rpm: body.rate_limit_rpm,
        created_at: nowNs(),
      };
      this.state.keys.push(record);
      return sendJson(res, 201, { plain_key: `${prefix}_secret_once_token`, record });
    }

    if (p.startsWith('/api/v1/admin/keys/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/v1/admin/keys/'.length));
      this.recordMutation(method, p, {});
      this.state.keys = this.state.keys.filter((k) => k.id !== id);
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/v1/admin/users' && method === 'GET') {
      return sendJson(res, 200, { users: this.state.users });
    }

    if (p === '/api/v1/admin/users' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const user = {
        id: `usr-${Date.now()}`,
        tenant_id: 'default',
        email: body.email || 'user@siembox.local',
        role: body.role || 'analyst',
        created_at: nowNs(),
      };
      this.state.users.push(user);
      return sendJson(res, 201, { user });
    }

    if (p.startsWith('/api/v1/admin/users/') && method === 'PATCH') {
      const id = decodeURIComponent(p.slice('/api/v1/admin/users/'.length));
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return sendJson(res, 404, { error: 'user not found' });
      if (body.role) user.role = body.role;
      if (body.disabled !== undefined) user.disabled_at = body.disabled ? nowNs() : undefined;
      return sendJson(res, 200, { user });
    }

    if (p.startsWith('/api/v1/admin/users/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/v1/admin/users/'.length));
      this.recordMutation(method, p, {});
      this.state.users = this.state.users.filter((u) => u.id !== id);
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/v1/admin/audit' && method === 'GET') {
      let entries = [...this.state.auditEntries];
      const actorType = url.searchParams.get('actor_type');
      if (actorType && actorType !== 'all') entries = entries.filter((e) => e.actor_type === actorType);
      return sendJson(res, 200, { entries });
    }

    if (p === '/api/v1/admin/audit/verify' && method === 'GET') {
      return sendJson(res, 200, { valid: true, checked_entries: this.state.auditEntries.length, broken_at_seq: 0 });
    }

    if (p === '/api/v1/admin/webhooks' && method === 'GET') {
      return sendJson(res, 200, { webhooks: this.state.webhooks });
    }

    if (p === '/api/v1/admin/webhooks' && method === 'POST') {
      const body = await readJsonBody(req);
      this.recordMutation(method, p, body);
      const webhook = {
        id: `wh-${Date.now()}`,
        tenant_id: 'default',
        name: body.name || 'Webhook',
        provider: body.provider || 'generic',
        url: body.url || 'https://example.test/hook',
        has_secret: Boolean(body.secret),
        min_severity: body.min_severity || 'high',
        events: body.events || ['signal.created'],
        enabled: body.enabled !== false,
        created_at: nowNs(),
      };
      this.state.webhooks.push(webhook);
      return sendJson(res, 201, { webhook });
    }

    if (p.startsWith('/api/v1/admin/webhooks/') && p.endsWith('/test') && method === 'POST') {
      this.recordMutation(method, p, {});
      return sendJson(res, 200, { ok: true, status_code: 200 });
    }

    if (p.startsWith('/api/v1/admin/webhooks/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/v1/admin/webhooks/'.length));
      this.recordMutation(method, p, {});
      this.state.webhooks = this.state.webhooks.filter((w) => w.id !== id);
      return sendJson(res, 200, { ok: true });
    }

    if (p.startsWith('/api/')) {
      return sendJson(res, 404, { error: `Unknown mock API route: ${method} ${p}` });
    }

    // Static SPA asset serving from distDir
    let relPath = decodeURIComponent(p).replace(/^\/+/, '');
    if (!relPath) relPath = 'index.html';
    const candidate = path.resolve(this.distDir, relPath);
    if (!candidate.startsWith(this.distDir)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    let filePath = candidate;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      filePath = path.join(this.distDir, 'index.html');
    }
    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const data = fs.readFileSync(filePath);
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': data.length,
      'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=60',
    });
    res.end(data);
  }

  async close() {
    for (const timer of this.tailTimers) {
      clearTimeout(timer);
      clearInterval(timer);
    }
    this.tailTimers.clear();
    for (const sock of this.wsSockets) {
      try {
        sock.destroy();
      } catch {
        // ignore
      }
    }
    this.wsSockets.clear();
    await new Promise((resolve) => this.server.close(() => resolve()));
  }
}
