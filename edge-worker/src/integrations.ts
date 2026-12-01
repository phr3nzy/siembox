import { randomId, sha256Hex, toHex, type SecretVault } from './crypto';
import {
  asNum,
  asStr,
  firstNonEmpty,
  nowNs,
  safeJsonParse,
  validIntegrationProvider,
  type DiscoveredResource,
  type DiscoveryResult,
  type Integration,
  type SelectedResource,
  type SqlAdapter,
} from './types';

// --- SSRF Protection (mirrors internal/integrations/discover.go) ---

export class BlockedURLError extends Error {
  constructor(host: string) {
    super(`integrations: target URL resolves to blocked private/loopback/link-local/metadata host: ${host}`);
    this.name = 'BlockedURLError';
  }
}

function isObfuscatedNumericIP(host: string): boolean {
  const parts = host.split('.');
  if (parts.length === 0 || parts.length > 4) return false;
  for (const part of parts) {
    if (!part) return false;
    if (/^0x[0-9a-f]+$/i.test(part)) continue;
    if (/^[0-9]+$/.test(part)) continue;
    return false;
  }
  return true;
}

function isBlockedIPv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // link-local / cloud metadata 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
  if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // RFC 2544 benchmarking 198.18.0.0/15
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isBlockedIPv6(rawHost: string): boolean {
  const h = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (!h.includes(':')) return false;
  if (h === '::' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '0:0:0:0:0:0:0:0') {
    return true;
  }
  // RFC 6052 / RFC 8215 NAT64 prefixes (64:ff9b::/96 and 64:ff9b:1::/48)
  if (h.startsWith('64:ff9b:') || h.startsWith('0064:ff9b:')) {
    return true;
  }
  // IPv4-mapped IPv6 ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (h.startsWith('::ffff:')) {
    const tail = h.slice('::ffff:'.length);
    if (tail.includes('.') && isBlockedIPv4(tail)) return true;
    const hexParts = tail.split(':');
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0], 16);
      const lo = Number.parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        if (isBlockedIPv4(ipv4)) return true;
      }
    }
  }
  const firstGroup = h.split(':')[0] ?? '';
  const firstNum = Number.parseInt(firstGroup, 16);
  if (Number.isFinite(firstNum)) {
    if ((firstNum & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstNum & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstNum & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (firstNum === 0x0100) return true; // 100::/64 discard
  }
  return false;
}

export function validateBaseURL(rawURL: string, allowPrivate = false): void {
  const s = rawURL.trim();
  if (!s) return;
  let u: URL;
  try {
    u = new URL(s);
  } catch (e) {
    throw new Error(`integrations: invalid base URL: ${(e as Error).message}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`integrations: unsupported URL scheme "${u.protocol}" (expected http or https)`);
  }
  const host = u.hostname.trim().toLowerCase().replace(/\.+$/, '');
  if (!host) throw new Error('integrations: URL missing hostname');

  if (!allowPrivate) {
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal' ||
      host === 'metadata'
    ) {
      throw new BlockedURLError(host);
    }
    if (host.includes(':')) {
      if (isBlockedIPv6(host)) throw new BlockedURLError(host);
    } else if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      if (isBlockedIPv4(host)) throw new BlockedURLError(host);
    } else if (isObfuscatedNumericIP(host)) {
      throw new BlockedURLError(host);
    }
  }
}

export function validateIntegrationConfig(
  cfg: Record<string, unknown> | undefined,
  allowPrivate = false
): void {
  if (!cfg) return;
  for (const key of [
    'base_url',
    'ecs_endpoint',
    'rds_endpoint',
    'elasticache_endpoint',
    'wafv2_endpoint',
  ]) {
    const val = asStr(cfg[key]).trim();
    if (val) validateBaseURL(val, allowPrivate);
  }
}

function configString(cfg: Record<string, unknown>, key: string): string {
  const v = cfg[key];
  return typeof v === 'string' ? v.trim() : '';
}

function firstSecret(secrets: Record<string, string> | undefined, ...keys: string[]): string {
  if (!secrets) return '';
  for (const k of keys) {
    const v = (secrets[k] ?? '').trim();
    if (v) return v;
  }
  return '';
}

async function safeFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  allowPrivate = false
): Promise<{ status: number; text: string }> {
  validateBaseURL(url, allowPrivate);
  const timeoutSignal =
    !init.signal &&
    typeof AbortSignal !== 'undefined' &&
    typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(15_000)
      : init.signal;
  const resp = await fetchImpl(url, {
    ...init,
    signal: timeoutSignal,
    redirect: 'manual',
  });
  if (resp.status >= 300 && resp.status < 400) {
    throw new Error('integrations: HTTP redirects are disallowed');
  }
  const text = await resp.text();
  return { status: resp.status, text };
}

// --- Provider Discovery ---

export function githubActionsSnippet(): string {
  return `name: Siembox Security Posture
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy + Semgrep + Gitleaks & upload to Siembox
        env:
          SIEMBOX_URL: \${{ secrets.SIEMBOX_URL }}
          SIEMBOX_API_KEY: \${{ secrets.SIEMBOX_INGEST_KEY }}
        run: |
          trivy fs --format json -o trivy.json .
          siembox scan upload trivy.json --format trivy --repo "$GITHUB_REPOSITORY" --branch "$GITHUB_REF_NAME" --attach-source`;
}

export function gitlabCISnippet(): string {
  return `siembox_posture:
  stage: test
  script:
    - trivy fs --format json -o trivy.json .
    - siembox scan upload trivy.json --format trivy --repo "$CI_PROJECT_PATH" --branch "$CI_COMMIT_REF_NAME" --attach-source`;
}

async function discoverGitHub(
  integ: Integration,
  fetchImpl: typeof fetch,
  allowPrivate: boolean
): Promise<DiscoveryResult> {
  const token = firstSecret(integ.secrets, 'token', 'api_token', 'pat');
  const baseURL = (configString(integ.config, 'base_url') || 'https://api.github.com').replace(
    /\/+$/,
    ''
  );
  validateBaseURL(baseURL, allowPrivate);

  const orgOrUser = configString(integ.config, 'org') || configString(integ.config, 'owner');
  const explicitRepo = configString(integ.config, 'repo');

  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'siembox-edge/2.1.0',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let repos: Array<{
    id: number;
    full_name: string;
    default_branch?: string;
    language?: string;
    html_url?: string;
    private?: boolean;
  }> = [];

  if (explicitRepo && explicitRepo.includes('/')) {
    const [owner, name] = explicitRepo.split('/', 2);
    const ep = `${baseURL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
    const res = await safeFetch(fetchImpl, ep, { method: 'GET', headers }, allowPrivate);
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`integrations: github API returned HTTP ${res.status}: ${res.text.slice(0, 200)}`);
    }
    repos = [JSON.parse(res.text)];
  } else if (orgOrUser && orgOrUser.includes('/')) {
    const [owner, name] = orgOrUser.split('/', 2);
    const ep = `${baseURL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
    const res = await safeFetch(fetchImpl, ep, { method: 'GET', headers }, allowPrivate);
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`integrations: github API returned HTTP ${res.status}: ${res.text.slice(0, 200)}`);
    }
    repos = [JSON.parse(res.text)];
  } else if (orgOrUser) {
    const orgEp = `${baseURL}/orgs/${encodeURIComponent(orgOrUser)}/repos?per_page=100&sort=updated`;
    let res = await safeFetch(fetchImpl, orgEp, { method: 'GET', headers }, allowPrivate);
    // Automatically fall back to /users/{owner}/repos for personal GitHub accounts!
    if (res.status === 404) {
      const userEp = `${baseURL}/users/${encodeURIComponent(orgOrUser)}/repos?per_page=100&sort=updated`;
      res = await safeFetch(fetchImpl, userEp, { method: 'GET', headers }, allowPrivate);
    }
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`integrations: github API returned HTTP ${res.status}: ${res.text.slice(0, 200)}`);
    }
    repos = JSON.parse(res.text);
  } else if (token) {
    const ep = `${baseURL}/user/repos?per_page=100&sort=updated`;
    const res = await safeFetch(fetchImpl, ep, { method: 'GET', headers }, allowPrivate);
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`integrations: github API returned HTTP ${res.status}: ${res.text.slice(0, 200)}`);
    }
    repos = JSON.parse(res.text);
  } else {
    throw new Error(
      'integrations: github discovery requires either a personal access token or a public org/user/repo in config'
    );
  }

  const resources: DiscoveredResource[] = repos.map((r) => ({
    id: `gh:${r.id}`,
    kind: 'repo',
    name: r.full_name,
    default_branch: r.default_branch,
    language: r.language ?? undefined,
    url: r.html_url,
    meta: { visibility: r.private ? 'private' : 'public' },
  }));

  return {
    provider: 'github',
    resources,
    ci_snippet: githubActionsSnippet(),
    synced_at: nowNs(),
  };
}

async function discoverGitLab(
  integ: Integration,
  fetchImpl: typeof fetch,
  allowPrivate: boolean
): Promise<DiscoveryResult> {
  const token = firstSecret(integ.secrets, 'token', 'api_token', 'pat');
  const baseURL = (configString(integ.config, 'base_url') || 'https://gitlab.com').replace(
    /\/+$/,
    ''
  );
  validateBaseURL(baseURL, allowPrivate);
  const group = configString(integ.config, 'group') || configString(integ.config, 'org');
  if (!token && !group) {
    throw new Error('integrations: gitlab token or public group is required');
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'siembox-edge/2.1.0',
  };
  if (token) headers['PRIVATE-TOKEN'] = token;

  const ep = group
    ? `${baseURL}/api/v4/groups/${encodeURIComponent(group)}/projects?per_page=100&order_by=last_activity_at`
    : `${baseURL}/api/v4/projects?membership=true&per_page=100&order_by=last_activity_at`;

  const res = await safeFetch(fetchImpl, ep, { method: 'GET', headers }, allowPrivate);
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`integrations: gitlab API returned HTTP ${res.status}: ${res.text.slice(0, 200)}`);
  }
  const projects = JSON.parse(res.text) as Array<{
    id: number;
    path_with_namespace: string;
    default_branch?: string;
    web_url?: string;
    visibility?: string;
  }>;

  return {
    provider: 'gitlab',
    resources: projects.map((p) => ({
      id: `gl:${p.id}`,
      kind: 'repo',
      name: p.path_with_namespace,
      default_branch: p.default_branch,
      url: p.web_url,
      meta: p.visibility ? { visibility: p.visibility } : undefined,
    })),
    ci_snippet: gitlabCISnippet(),
    synced_at: nowNs(),
  };
}

async function discoverCloudflare(
  integ: Integration,
  fetchImpl: typeof fetch,
  allowPrivate: boolean
): Promise<DiscoveryResult> {
  const token = firstSecret(integ.secrets, 'api_token', 'token');
  if (!token) throw new Error('integrations: cloudflare api_token is required');
  const baseURL = (
    configString(integ.config, 'base_url') || 'https://api.cloudflare.com/client/v4'
  ).replace(/\/+$/, '');
  validateBaseURL(baseURL, allowPrivate);
  const accountId = configString(integ.config, 'account_id');
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
    'User-Agent': 'siembox-edge/2.1.0',
  };

  const resources: DiscoveredResource[] = [];
  let firstBucket = '';
  let succeeded = 0;
  const errs: string[] = [];

  try {
    const zRes = await safeFetch(
      fetchImpl,
      `${baseURL}/zones?per_page=50`,
      { method: 'GET', headers },
      allowPrivate
    );
    if (zRes.status >= 200 && zRes.status < 300) {
      succeeded++;
      const parsed = JSON.parse(zRes.text) as {
        result?: Array<{ id: string; name: string; status?: string }>;
      };
      for (const z of parsed.result ?? []) {
        resources.push({
          id: `cf-zone:${z.id}`,
          kind: 'cf_zone',
          name: z.name,
          meta: { status: z.status ?? 'active', zone_id: z.id },
        });
      }
    } else {
      errs.push(`zones: HTTP ${zRes.status}`);
    }
  } catch (e) {
    errs.push(`zones: ${(e as Error).message}`);
  }

  if (accountId) {
    try {
      const r2Res = await safeFetch(
        fetchImpl,
        `${baseURL}/accounts/${encodeURIComponent(accountId)}/r2/buckets`,
        { method: 'GET', headers },
        allowPrivate
      );
      if (r2Res.status >= 200 && r2Res.status < 300) {
        succeeded++;
        const parsed = JSON.parse(r2Res.text) as {
          result?: { buckets?: Array<{ name: string; location?: string }> };
        };
        for (const b of parsed.result?.buckets ?? []) {
          if (!firstBucket) firstBucket = b.name;
          resources.push({
            id: `cf-r2:${b.name}`,
            kind: 'cf_r2_bucket',
            name: b.name,
            region: b.location || 'auto',
            endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
          });
        }
      }
    } catch (e) {
      errs.push(`r2: ${(e as Error).message}`);
    }

    try {
      const k2Res = await safeFetch(
        fetchImpl,
        `${baseURL}/accounts/${encodeURIComponent(accountId)}/k2/streams`,
        { method: 'GET', headers },
        allowPrivate
      );
      if (k2Res.status >= 200 && k2Res.status < 300) {
        succeeded++;
        const parsed = JSON.parse(k2Res.text) as {
          result?: Array<{ id?: string; name?: string; endpoint?: string }>;
        };
        for (const st of parsed.result ?? []) {
          const streamId = firstNonEmpty(st.id, st.name);
          if (!streamId) continue;
          resources.push({
            id: streamId,
            kind: 'cf_k2_stream',
            name: firstNonEmpty(st.name, streamId),
            endpoint: st.endpoint || `https://${streamId}.k2.cloudflarestorage.com`,
          });
        }
      }
    } catch (e) {
      errs.push(`k2: ${(e as Error).message}`);
    }
  }

  if (succeeded === 0 && errs.length > 0) {
    throw new Error(`integrations: cloudflare discovery failed (${errs.join('; ')})`);
  }

  return {
    provider: 'cloudflare',
    resources,
    suggested_r2: accountId
      ? {
          endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
          region: 'auto',
          bucket: firstBucket || undefined,
          has_r2_keys:
            Boolean(integ.has_r2_keys) ||
            Boolean(
              firstSecret(integ.secrets, 'r2_access_key') &&
                firstSecret(integ.secrets, 'r2_secret_key')
            ),
        }
      : undefined,
    synced_at: nowNs(),
  };
}

// --- AWS SigV4 Zero-SDK Discovery (Web Crypto HMAC-SHA256) ---

async function hmacSha256(key: Uint8Array, msg: string): Promise<Uint8Array> {
  const keyCopy = new Uint8Array(key.byteLength);
  keyCopy.set(key);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(msg));
  return new Uint8Array(sig);
}

async function signAWSHeaders(opts: {
  method: string;
  url: string;
  service: string;
  region: string;
  accessKey: string;
  secretKey: string;
  sessionToken?: string;
  body: string;
  contentType: string;
  amzTarget?: string;
}): Promise<Record<string, string>> {
  const now = new Date();
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const amzDate = iso.slice(0, 15) + 'Z';
  const dateStamp = iso.slice(0, 8);
  const u = new URL(opts.url);
  const payloadHash = await sha256Hex(opts.body);

  const signed: Record<string, string> = {
    'content-type': opts.contentType,
    host: u.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
  };
  if (opts.amzTarget) signed['x-amz-target'] = opts.amzTarget;
  if (opts.sessionToken) signed['x-amz-security-token'] = opts.sessionToken;

  const keys = Object.keys(signed).sort();
  const canonHeaders = keys.map((k) => `${k}:${signed[k]}\n`).join('');
  const signedHeaders = keys.join(';');
  const canonReq = [
    opts.method,
    u.pathname || '/',
    '',
    canonHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const scope = `${dateStamp}/${opts.region}/${opts.service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    scope,
    await sha256Hex(canonReq),
  ].join('\n');

  const enc = new TextEncoder();
  const kDate = await hmacSha256(enc.encode(`AWS4${opts.secretKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, opts.region);
  const kService = await hmacSha256(kRegion, opts.service);
  const kSigning = await hmacSha256(kService, 'aws4_request');
  const sig = toHex(await hmacSha256(kSigning, stringToSign));

  const out: Record<string, string> = {
    'Content-Type': opts.contentType,
    'X-Amz-Date': amzDate,
    'X-Amz-Content-Sha256': payloadHash,
    Authorization: `AWS4-HMAC-SHA256 Credential=${opts.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`,
  };
  if (opts.amzTarget) out['X-Amz-Target'] = opts.amzTarget;
  if (opts.sessionToken) out['X-Amz-Security-Token'] = opts.sessionToken;
  return out;
}

async function discoverAWS(
  integ: Integration,
  fetchImpl: typeof fetch,
  allowPrivate: boolean
): Promise<DiscoveryResult> {
  const accessKey = firstSecret(integ.secrets, 'access_key', 'access_key_id');
  const secretKey = firstSecret(integ.secrets, 'secret_key', 'secret_access_key');
  const sessionToken = firstSecret(integ.secrets, 'session_token');
  if (!accessKey || !secretKey) {
    throw new Error('integrations: aws access_key and secret_key are required');
  }
  const region = configString(integ.config, 'region') || 'us-east-1';
  const resources: DiscoveredResource[] = [];
  const errs: string[] = [];
  let succeeded = 0;

  // 1. ECS Clusters
  const ecsEndpoint =
    configString(integ.config, 'ecs_endpoint') || `https://ecs.${region}.amazonaws.com/`;
  try {
    const body = '{}';
    const hdrs = await signAWSHeaders({
      method: 'POST',
      url: ecsEndpoint,
      service: 'ecs',
      region,
      accessKey,
      secretKey,
      sessionToken,
      body,
      contentType: 'application/x-amz-json-1.1',
      amzTarget: 'AmazonEC2ContainerServiceV20141113.ListClusters',
    });
    const res = await safeFetch(
      fetchImpl,
      ecsEndpoint,
      { method: 'POST', headers: hdrs, body },
      allowPrivate
    );
    if (res.status >= 200 && res.status < 300) {
      succeeded++;
      const parsed = JSON.parse(res.text) as { clusterArns?: string[] };
      for (const arn of parsed.clusterArns ?? []) {
        const name = arn.split('/').pop() ?? arn;
        resources.push({ id: arn, kind: 'ecs_service', name, region, arn });
      }
    } else {
      errs.push(`ecs: HTTP ${res.status}`);
    }
  } catch (e) {
    errs.push(`ecs: ${(e as Error).message}`);
  }

  // 2. WAFv2 Regional WebACLs
  const wafEndpoint =
    configString(integ.config, 'wafv2_endpoint') || `https://wafv2.${region}.amazonaws.com/`;
  try {
    const body = JSON.stringify({ Scope: 'REGIONAL', Limit: 50 });
    const hdrs = await signAWSHeaders({
      method: 'POST',
      url: wafEndpoint,
      service: 'wafv2',
      region,
      accessKey,
      secretKey,
      sessionToken,
      body,
      contentType: 'application/x-amz-json-1.1',
      amzTarget: 'AWSWAF_20190729.ListWebACLs',
    });
    const res = await safeFetch(
      fetchImpl,
      wafEndpoint,
      { method: 'POST', headers: hdrs, body },
      allowPrivate
    );
    if (res.status >= 200 && res.status < 300) {
      succeeded++;
      const parsed = JSON.parse(res.text) as {
        WebACLs?: Array<{ Name: string; Id: string; ARN: string }>;
      };
      for (const w of parsed.WebACLs ?? []) {
        resources.push({
          id: firstNonEmpty(w.ARN, w.Id),
          kind: 'waf_webacl',
          name: w.Name,
          region,
          arn: w.ARN,
        });
      }
    } else {
      errs.push(`wafv2: HTTP ${res.status}`);
    }
  } catch (e) {
    errs.push(`wafv2: ${(e as Error).message}`);
  }

  if (succeeded === 0 && errs.length > 0) {
    throw new Error(`integrations: aws discovery failed (${errs.join('; ')})`);
  }
  return { provider: 'aws', resources, synced_at: nowNs() };
}

export async function discoverIntegrationResources(
  integ: Integration,
  opts?: { fetchImpl?: typeof fetch; allowPrivate?: boolean }
): Promise<DiscoveryResult> {
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const allowPrivate = Boolean(opts?.allowPrivate);
  validateIntegrationConfig(integ.config, allowPrivate);

  switch (integ.provider.toLowerCase()) {
    case 'github':
      return discoverGitHub(integ, fetchImpl, allowPrivate);
    case 'gitlab':
      return discoverGitLab(integ, fetchImpl, allowPrivate);
    case 'cloudflare':
      return discoverCloudflare(integ, fetchImpl, allowPrivate);
    case 'aws':
      return discoverAWS(integ, fetchImpl, allowPrivate);
    default:
      throw new Error(`integrations: unsupported provider "${integ.provider}"`);
  }
}

export function syntheticDemoDiscovery(provider: string, integ?: Integration): DiscoveryResult {
  const synced_at = nowNs();
  switch (provider.toLowerCase()) {
    case 'github':
      return {
        provider: 'github',
        synthetic_preview: true,
        ci_snippet: githubActionsSnippet(),
        synced_at,
        resources: [
          {
            id: 'gh:1001',
            kind: 'repo',
            name: 'acme/commerce-mono',
            default_branch: 'main',
            language: 'TypeScript',
            url: 'https://github.com/acme/commerce-mono',
          },
          {
            id: 'gh:1002',
            kind: 'repo',
            name: 'acme/storefront-web',
            default_branch: 'main',
            language: 'TypeScript',
            url: 'https://github.com/acme/storefront-web',
          },
        ],
      };
    case 'gitlab':
      return {
        provider: 'gitlab',
        synthetic_preview: true,
        ci_snippet: gitlabCISnippet(),
        synced_at,
        resources: [
          {
            id: 'gl:2001',
            kind: 'repo',
            name: 'acme/commerce-mono',
            default_branch: 'main',
            url: 'https://gitlab.com/acme/commerce-mono',
          },
        ],
      };
    case 'aws':
      return {
        provider: 'aws',
        synthetic_preview: true,
        synced_at,
        resources: [
          {
            id: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api',
            kind: 'ecs_service',
            name: 'ecs-prod-checkout-api',
            region: 'eu-west-1',
            arn: 'arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api',
          },
        ],
      };
    default: {
      const accountId = (integ?.config?.account_id as string | undefined) || 'cf-demo-account-01';
      return {
        provider: 'cloudflare',
        synthetic_preview: true,
        synced_at,
        suggested_r2: {
          endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
          region: 'auto',
          bucket: 'siembox-storage',
          has_r2_keys: false,
        },
        resources: [
          { id: 'cf-zone:demo-01', kind: 'cf_zone', name: 'siembox.com', meta: { status: 'active' } },
          {
            id: 'cf-r2:siembox-storage',
            kind: 'cf_r2_bucket',
            name: 'siembox-storage',
            region: 'auto',
            endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
          },
        ],
      };
    }
  }
}

// --- DO SQLite Persistence for Integrations ---

export function sanitizeIntegrationForAPI(it: Integration): Integration {
  return {
    ...it,
    secrets: undefined,
    config: it.config ?? {},
    discovered: it.discovered ?? [],
    selected: it.selected ?? [],
  };
}

export async function listIntegrations(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  includeSecrets = false
): Promise<Integration[]> {
  const rows = sql.exec(
    `SELECT * FROM integrations WHERE tenant_id = ? ORDER BY created_at DESC`,
    tenantId
  );
  const out: Integration[] = [];
  for (const r of rows) {
    const secrets = includeSecrets
      ? await vault.decryptJSON(asStr(r.secrets_enc))
      : undefined;
    out.push({
      id: asStr(r.id),
      tenant_id: asStr(r.tenant_id),
      provider: asStr(r.provider),
      name: asStr(r.name),
      config: safeJsonParse<Record<string, unknown>>(r.config_json, {}),
      secrets,
      has_secret: asNum(r.has_secret) === 1,
      has_r2_keys: asNum(r.has_r2_keys) === 1,
      status: asStr(r.status),
      last_sync_ts: asNum(r.last_sync_ts) || undefined,
      last_error: asStr(r.last_error) || undefined,
      discovered: safeJsonParse<DiscoveredResource[]>(r.discovered_json, []),
      selected: safeJsonParse<SelectedResource[]>(r.selected_json, []),
      created_at: asNum(r.created_at),
      updated_at: asNum(r.updated_at),
    });
  }
  return out;
}

export async function getIntegration(
  sql: SqlAdapter,
  vault: SecretVault,
  tenantId: string,
  id: string
): Promise<Integration | null> {
  const rows = sql.exec(
    `SELECT * FROM integrations WHERE tenant_id = ? AND id = ?`,
    tenantId,
    id
  );
  if (rows.length === 0) return null;
  const r = rows[0];
  const secrets = await vault.decryptJSON(asStr(r.secrets_enc));
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    provider: asStr(r.provider),
    name: asStr(r.name),
    config: safeJsonParse<Record<string, unknown>>(r.config_json, {}),
    secrets,
    has_secret: asNum(r.has_secret) === 1,
    has_r2_keys: asNum(r.has_r2_keys) === 1,
    status: asStr(r.status),
    last_sync_ts: asNum(r.last_sync_ts) || undefined,
    last_error: asStr(r.last_error) || undefined,
    discovered: safeJsonParse<DiscoveredResource[]>(r.discovered_json, []),
    selected: safeJsonParse<SelectedResource[]>(r.selected_json, []),
    created_at: asNum(r.created_at),
    updated_at: asNum(r.updated_at),
  };
}

export async function saveIntegration(
  sql: SqlAdapter,
  vault: SecretVault,
  integ: Integration
): Promise<Integration> {
  if (!validIntegrationProvider(integ.provider)) {
    throw new Error('invalid provider (expected github, gitlab, aws, or cloudflare)');
  }
  const now = nowNs();
  const id = integ.id || randomId();
  const createdAt = integ.created_at || now;
  const secrets = integ.secrets ?? {};
  const hasSecret = Object.values(secrets).some((v) => v.trim().length > 0) || integ.has_secret;
  const hasR2 =
    Boolean(secrets.r2_access_key && secrets.r2_secret_key) || Boolean(integ.has_r2_keys);
  const encSecrets = Object.keys(secrets).length > 0 ? await vault.encryptJSON(secrets) : '';

  sql.exec(
    `INSERT INTO integrations (
      id, tenant_id, provider, name, config_json, secrets_enc, has_secret, has_r2_keys,
      status, last_sync_ts, last_error, discovered_json, selected_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      config_json = excluded.config_json,
      secrets_enc = CASE WHEN excluded.secrets_enc != '' THEN excluded.secrets_enc ELSE integrations.secrets_enc END,
      has_secret = CASE WHEN excluded.has_secret = 1 THEN 1 ELSE integrations.has_secret END,
      has_r2_keys = CASE WHEN excluded.has_r2_keys = 1 THEN 1 ELSE integrations.has_r2_keys END,
      status = excluded.status,
      last_sync_ts = excluded.last_sync_ts,
      last_error = excluded.last_error,
      discovered_json = excluded.discovered_json,
      selected_json = excluded.selected_json,
      updated_at = excluded.updated_at`,
    id,
    integ.tenant_id,
    integ.provider.toLowerCase(),
    integ.name.trim() || `${integ.provider}-integration`,
    JSON.stringify(integ.config ?? {}),
    encSecrets,
    hasSecret ? 1 : 0,
    hasR2 ? 1 : 0,
    integ.status || 'pending',
    integ.last_sync_ts ?? 0,
    integ.last_error ?? '',
    JSON.stringify(integ.discovered ?? []),
    JSON.stringify(integ.selected ?? []),
    createdAt,
    now
  );

  return {
    ...integ,
    id,
    has_secret: hasSecret,
    has_r2_keys: hasR2,
    created_at: createdAt,
    updated_at: now,
  };
}

export async function applyIntegrationSelections(
  sql: SqlAdapter,
  vault: SecretVault,
  integ: Integration,
  allowPrivate = false
): Promise<{ syncedMappings: number; k2Attached: boolean }> {
  if (!integ.selected?.length) return { syncedMappings: 0, k2Attached: false };
  const discoveredById = new Map<string, DiscoveredResource>();
  for (const d of integ.discovered ?? []) {
    discoveredById.set(d.id, d);
    if (d.name) discoveredById.set(d.name, d);
  }

  let syncedMappings = 0;
  let k2Attached = false;
  const now = nowNs();

  for (const sel of integ.selected) {
    const kind = (sel.kind ?? '').trim().toLowerCase();
    const disc = discoveredById.get(sel.id) ?? (sel.name ? discoveredById.get(sel.name) : undefined);

    if (integ.provider === 'cloudflare' && kind === 'cf_k2_stream' && sel.attach_k2) {
      const streamId = firstNonEmpty(sel.id, sel.name);
      if (streamId) {
        const endpoint = (disc?.endpoint ?? '').trim();
        if (endpoint) validateBaseURL(endpoint, allowPrivate);
        const k2Token = firstSecret(integ.secrets, 'api_token', 'token');
        const k2TokenEnc = k2Token ? await vault.encrypt(k2Token) : '';
        sql.exec(
          `UPDATE tenant_settings SET
              k2_consume_enabled = 1,
              k2_stream_id = ?,
              k2_endpoint = ?,
              k2_start_at = ?,
              k2_token_enc = CASE WHEN ? != '' THEN ? ELSE k2_token_enc END,
              has_k2_token = CASE WHEN ? != '' THEN 1 ELSE has_k2_token END,
              updated_at = ?
           WHERE tenant_id = ?`,
          streamId,
          endpoint,
          sel.k2_start_at || 'latest',
          k2TokenEnc,
          k2TokenEnc,
          k2TokenEnc,
          now,
          integ.tenant_id
        );
        k2Attached = true;
      }
      continue;
    }

    const targetId = (sel.target_asset_id ?? '').trim();
    if (!targetId) continue;
    const targetType =
      (sel.target_asset_type ?? '').trim().toLowerCase() ||
      (kind === 'rds_instance' || kind === 'elasticache' ? 'datastore' : 'service');

    const toCreate: Array<{ match_kind: string; pattern: string; target_type: string; target_id: string }> = [];
    if (kind === 'repo' || kind === '') {
      const pat = firstNonEmpty(sel.name, disc?.name, sel.id);
      if (pat) toCreate.push({ match_kind: 'repo', pattern: pat, target_type: targetType, target_id: targetId });
    } else if (kind === 'waf_webacl') {
      const pat = firstNonEmpty(disc?.arn, sel.name, sel.id);
      if (pat) toCreate.push({ match_kind: 'waf_webacl', pattern: pat, target_type: targetType, target_id: targetId });
    } else if (kind === 'ecs_service' || kind === 'rds_instance' || kind === 'elasticache') {
      const arn = firstNonEmpty(disc?.arn, sel.id);
      if (arn.toLowerCase().startsWith('arn:')) {
        toCreate.push({ match_kind: 'cloud_arn_prefix', pattern: arn, target_type: targetType, target_id: targetId });
      }
      if (disc?.endpoint && (kind === 'rds_instance' || kind === 'elasticache')) {
        toCreate.push({
          match_kind: 'db_host',
          pattern: disc.endpoint,
          target_type: 'datastore',
          target_id: targetId,
        });
      }
    }

    for (const m of toCreate) {
      sql.exec(
        `INSERT INTO asset_mappings (id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, match_kind, pattern) DO UPDATE SET
           target_asset_type = excluded.target_asset_type,
           target_asset_id = excluded.target_asset_id`,
        randomId(),
        integ.tenant_id,
        m.match_kind,
        m.pattern,
        m.target_type,
        m.target_id,
        now
      );
      syncedMappings++;
    }
  }

  return { syncedMappings, k2Attached };
}
