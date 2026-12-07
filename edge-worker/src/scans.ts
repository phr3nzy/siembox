import { randomId, sha256Hex } from './crypto';
import type { BlobStorage } from './storage';
import { assertTenantQuota } from './telemetry';
import {
  asNum,
  asStr,
  firstNonEmpty,
  nowNs,
  safeJsonParse,
  type AssetMapping,
  type ScanFinding,
  type ScanIngestMetadata,
  type ScanRun,
  type ScanSummaryResponse,
  type SqlAdapter,
} from './types';

export interface SnippetAttachment {
  code_snippet: string;
  snippet_start_line: number;
}

export interface ParsedScan {
  run: ScanRun;
  findings: ScanFinding[];
  reconcile: boolean;
  gate_failed_override?: boolean;
}

export interface ScanUploadResponse {
  run: ScanRun;
  ingested_findings: number;
  new_findings: number;
  resolved_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  secret_count: number;
  gate_failed: boolean;
}

// --- Secret Redaction Helpers (matching internal/scans/parsers_extended.go) ---

const RE_PEM_CLOSED =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const RE_PEM_OPEN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*/g;
const RE_AWS_KEY_ID = /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g;
const RE_STRIPE_KEY = /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g;
const RE_GITHUB_TOK =
  /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const RE_SLACK_TOK = /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
const RE_SIEMBOX_TOK = /\bsbx_(?:adm|ing|qry|agt|dem|ses|cfm)_[A-Za-z0-9_-]{8,}\b/g;
const RE_JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const RE_BEARER = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi;
const RE_URI_CREDS = /\b([a-z][a-z0-9+.-]{1,20}:\/\/)([^:@/\s"']*:)([^@/\s"']{4,})@/g;
const RE_SECRET_KV_QUOTED =
  /([A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY)[A-Z0-9_.-]*)(\s*[:=]\s*)(?:"([^"\n]{6,})"|'([^'\n]{6,})'|`([^`\n]{6,})`)/gi;
const RE_SECRET_KV =
  /([A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY)[A-Z0-9_.-]*)(\s*[:=]\s*)(['"`]?)([^\s'"`,;}\])]{6,})(['"`]?)/gi;

function applySecretRegexRedactions(raw: string): string {
  return raw
    .replace(RE_PEM_CLOSED, '-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----')
    .replace(RE_PEM_OPEN, '-----BEGIN PRIVATE KEY----- [REDACTED]')
    .replace(RE_AWS_KEY_ID, '[REDACTED_AWS_KEY]')
    .replace(RE_STRIPE_KEY, '[REDACTED_STRIPE_KEY]')
    .replace(RE_GITHUB_TOK, '[REDACTED_GITHUB_TOKEN]')
    .replace(RE_SLACK_TOK, '[REDACTED_SLACK_TOKEN]')
    .replace(RE_SIEMBOX_TOK, '[REDACTED_SIEMBOX_TOKEN]')
    .replace(RE_JWT, '[REDACTED_JWT]')
    .replace(RE_BEARER, '$1 [REDACTED]')
    .replace(RE_URI_CREDS, (match, proto: string, userColon: string, pass: string) =>
      pass.includes('REDACTED') ? match : `${proto}${userColon}[REDACTED]@`
    )
    .replace(
      RE_SECRET_KV_QUOTED,
      (match, key: string, sep: string, d?: string, sq?: string, bt?: string) => {
        const quote = d !== undefined ? '"' : sq !== undefined ? "'" : '`';
        const val = d ?? sq ?? bt ?? '';
        if (val.includes('REDACTED')) return match;
        const low = val.trim().toLowerCase();
        if (
          low.startsWith('process.env.') ||
          low.startsWith('os.getenv') ||
          low.startsWith('env.')
        ) {
          return match;
        }
        return `${key}${sep}${quote}[REDACTED]${quote}`;
      }
    )
    .replace(
      RE_SECRET_KV,
      (match, key: string, sep: string, q1: string, val: string, q2: string) => {
        if (val.includes('REDACTED')) return match;
        const low = val.toLowerCase();
        if (
          low.startsWith('process.env.') ||
          low.startsWith('os.getenv') ||
          low.startsWith('env.')
        ) {
          return match;
        }
        return `${key}${sep}${q1}[REDACTED]${q2}`;
      }
    );
}

export function redactCodeSnippet(raw: string, maxBytes = 1024): string {
  if (!raw) return '';
  let s = raw.replace(/\r\n/g, '\n').replace(/[\n\t ]+$/, '');
  if (!s.trim()) return '';

  s = applySecretRegexRedactions(s);

  const enc = new TextEncoder();
  if (enc.encode(s).byteLength > maxBytes) {
    let out = s.slice(0, maxBytes);
    while (enc.encode(out).byteLength > maxBytes - 3 && out.length > 0) {
      out = out.slice(0, -1);
    }
    s = `${out}…`;
  }
  return s;
}

function collectLiteralSecrets(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) collectLiteralSecrets(item, out);
    return;
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const kl = k.trim().toLowerCase();
    if (
      typeof v === 'string' &&
      v.trim().length >= 4 &&
      !v.includes('REDACTED') &&
      (kl === 'secret' || kl === 'raw_secret' || kl === 'private_key' || kl === 'password')
    ) {
      out.add(v.trim());
    } else if (v && typeof v === 'object') {
      collectLiteralSecrets(v, out);
    }
  }
}

export function redactRawScanPayload(rawText: string): string {
  if (!rawText) return '';
  const secrets = new Set<string>();
  try {
    const parsed = parseJsonOrJsonl(rawText);
    collectLiteralSecrets(parsed, secrets);
  } catch {
    // Non-JSON or malformed payload still gets pattern-redacted below.
  }
  let out = rawText;
  for (const s of secrets) {
    out = out.split(s).join(maskSecretPreview(s));
  }
  // Also redact JSON `"Secret": "..."` / `"Match": "..."` fields even if short
  out = out.replace(
    /("(?:Secret|raw_secret|private_key)"\s*:\s*")([^"\n]{1,512})(")/gi,
    (_m, pre: string, val: string, post: string) =>
      val.includes('REDACTED') ? _m : `${pre}${maskSecretPreview(val)}${post}`
  );
  return applySecretRegexRedactions(out);
}

function maskSecretPreview(secret: string): string {
  if (secret.length <= 8) return 'REDACTED';
  return `${secret.slice(0, 4)}****REDACTED`;
}

function maskInlineSecretAssignments(text: string): string {
  if (!text) return '';
  for (const sep of ['=', ':']) {
    const idx = text.indexOf(sep);
    if (idx > 0 && idx + 1 < text.length) {
      const rhs = text.slice(idx + 1).trim();
      const unq = rhs.replace(/^["']+|["']+$/g, '');
      if (
        unq.length >= 16 &&
        unq.toLowerCase() !== 'redacted' &&
        !unq.includes(' ') &&
        !unq.includes('****REDACTED')
      ) {
        return `${text.slice(0, idx + 1)}REDACTED`;
      }
    }
  }
  return text;
}

export function redactSecretFromText(text: string, secret: string): string {
  let clean = text.trim();
  const cleanSecret = secret.trim();
  if (cleanSecret && cleanSecret.toLowerCase() !== 'redacted') {
    clean = clean.split(cleanSecret).join(maskSecretPreview(cleanSecret));
  }
  return maskInlineSecretAssignments(clean);
}

// --- Normalization Helpers ---

export function normalizeScannerName(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (s.includes('trivy')) return 'trivy';
  if (s.includes('semgrep')) return 'semgrep';
  if (s.includes('gitleaks')) return 'gitleaks';
  if (s.includes('govulncheck')) return 'govulncheck';
  if (s.includes('codeql')) return 'codeql';
  if (s.includes('grype')) return 'grype';
  if (s.includes('checkov')) return 'checkov';
  if (s.includes('nuclei')) return 'nuclei';
  if (s.includes('zap')) return 'zap';
  if (s.includes('prowler')) return 'prowler';
  if (s.includes('security-hub') || s.includes('securityhub') || s === 'asff') {
    return 'aws-security-hub';
  }
  if (!s) return 'sarif';
  return s.replace(/\s+/g, '-');
}

export function normalizeRepoSlug(raw: string): string {
  let s = raw.trim();
  if (!s) return '';
  s = s.replace(/\.git$/i, '');
  const protoIdx = s.indexOf('://');
  if (protoIdx >= 0) {
    s = s.slice(protoIdx + 3);
    const slash = s.indexOf('/');
    if (slash >= 0) s = s.slice(slash + 1);
  } else if (s.startsWith('git@')) {
    const colon = s.indexOf(':');
    if (colon >= 0) s = s.slice(colon + 1);
  }
  return s.replace(/^\/+|\/+$/g, '');
}

export function normalizeSeverity(raw: string, cvss = 0): string {
  switch (raw.trim().toUpperCase()) {
    case 'CRITICAL':
    case 'CRIT':
    case 'FATAL':
      return 'critical';
    case 'HIGH':
    case 'ERROR':
      return 'high';
    case 'MEDIUM':
    case 'MED':
    case 'WARNING':
    case 'WARN':
      return 'medium';
    case 'LOW':
    case 'INFO':
    case 'NOTE':
    case 'NEGLIGIBLE':
    case 'UNKNOWN':
      if (cvss >= 9.0) return 'critical';
      if (cvss >= 7.0) return 'high';
      return 'low';
    default:
      if (cvss >= 9.0) return 'critical';
      if (cvss >= 7.0) return 'high';
      if (cvss >= 4.0) return 'medium';
      return 'low';
  }
}

export function severityRank(sev: string): number {
  switch (sev.trim().toLowerCase()) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    default:
      return 1;
  }
}

function truncateText(s: string, maxLen: number): string {
  if (s.length <= maxLen) return s;
  return `${s.slice(0, maxLen - 1)}…`;
}

function inferMonorepoService(filePath?: string): string {
  if (!filePath) return '';
  const p = filePath.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\//, '');
  for (const root of ['apps/', 'services/']) {
    if (p.startsWith(root)) {
      const rem = p.slice(root.length);
      const slash = rem.indexOf('/');
      if (slash > 0) {
        const cand = rem.slice(0, slash).trim();
        if (cand && cand !== 'node_modules' && cand !== 'shared') return cand;
      }
    }
  }
  return '';
}

export function scopedTargetForFingerprint(
  repo: string,
  isContainer: boolean,
  target: string
): string {
  if (repo && !isContainer) return '';
  return target;
}

export async function buildFingerprint(...parts: string[]): Promise<string> {
  const joined = parts.map((p) => p.trim()).join('\0');
  const full = await sha256Hex(joined);
  return full.slice(0, 32);
}

function extractCodePrefix(items: string[], prefix: string): string {
  const upperPfx = prefix.toUpperCase();
  for (const it of items) {
    const up = it.trim().toUpperCase();
    const idx = up.indexOf(upperPfx);
    if (idx >= 0) {
      const rem = up.slice(idx);
      let end = rem.length;
      for (let k = upperPfx.length; k < rem.length; k++) {
        const ch = rem[k];
        if ((ch < '0' || ch > '9') && ch !== '-') {
          end = k;
          break;
        }
      }
      if (end > upperPfx.length) return rem.slice(0, end);
    }
  }
  return '';
}

function anyToStringArray(v: unknown): string[] {
  if (typeof v === 'string' && v.trim()) return [v.trim()];
  if (Array.isArray(v)) {
    return v
      .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
      .map((x) => x.trim());
  }
  return [];
}

function hasKeyFold(obj: Record<string, unknown>, target: string): boolean {
  if (target in obj) return true;
  const low = target.toLowerCase();
  return Object.keys(obj).some((k) => k.toLowerCase() === low);
}

function getKeyFold(obj: Record<string, unknown>, target: string): unknown {
  if (target in obj) return obj[target];
  const low = target.toLowerCase();
  for (const [k, v] of Object.entries(obj)) {
    if (k.toLowerCase() === low) return v;
  }
  return undefined;
}

function normalizeContainerImageTarget(
  rawTarget: string,
  isImage: boolean
): { cleanTarget: string; embeddedDigest: string } {
  let t = rawTarget.trim();
  if (!t || t === '.') return { cleanTarget: 'repo', embeddedDigest: '' };
  let embeddedDigest = '';
  const atIdx = t.indexOf('@sha256:');
  if (atIdx >= 0) {
    embeddedDigest = t.slice(atIdx + 1);
    t = t.slice(0, atIdx);
    isImage = true;
  }
  if (isImage) {
    const lastSlash = t.lastIndexOf('/');
    const colon = t.lastIndexOf(':');
    if (colon > lastSlash) t = t.slice(0, colon);
  }
  return { cleanTarget: t || 'repo', embeddedDigest };
}

function detectFormat(parsed: unknown, scannerHint = ''): string {
  const hint = scannerHint.trim().toLowerCase();
  if (Array.isArray(parsed)) {
    const first = parsed[0];
    if (first && typeof first === 'object' && !Array.isArray(first)) {
      const fObj = first as Record<string, unknown>;
      if (hasKeyFold(fObj, 'template-id') || hasKeyFold(fObj, 'matched-at')) return 'nuclei';
      if (hasKeyFold(fObj, 'check_type') && hasKeyFold(fObj, 'results')) return 'checkov';
      if (
        (hasKeyFold(fObj, 'CheckID') && hasKeyFold(fObj, 'CheckTitle')) ||
        hasKeyFold(fObj, 'finding_info') ||
        (hasKeyFold(fObj, 'status_code') && hasKeyFold(fObj, 'unmapped'))
      ) {
        return 'prowler';
      }
    }
    if (hint.includes('nuclei')) return 'nuclei';
    if (hint.includes('checkov')) return 'checkov';
    if (hint.includes('prowler')) return 'prowler';
    return 'gitleaks';
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('scans: payload must be a JSON object or array');
  }
  const probe = parsed as Record<string, unknown>;
  if (hasKeyFold(probe, '$schema') || (hasKeyFold(probe, 'runs') && hasKeyFold(probe, 'version'))) {
    const ver = asStr(getKeyFold(probe, 'version'));
    if (ver.startsWith('2.1') || hasKeyFold(probe, 'runs')) return 'sarif';
  }
  if (hasKeyFold(probe, 'check_type')) return 'checkov';
  if (hasKeyFold(probe, 'template-id') || hasKeyFold(probe, 'matched-at')) return 'nuclei';
  if (
    (hasKeyFold(probe, 'CheckID') && hasKeyFold(probe, 'CheckTitle')) ||
    hasKeyFold(probe, 'finding_info')
  ) {
    return 'prowler';
  }
  if (
    hasKeyFold(probe, 'SchemaVersion') ||
    hasKeyFold(probe, 'ArtifactType') ||
    hasKeyFold(probe, 'Results')
  ) {
    if (!('results' in probe) || hasKeyFold(probe, 'SchemaVersion') || hasKeyFold(probe, 'ArtifactType')) {
      return 'trivy';
    }
  }
  if ('results' in probe) return 'semgrep';

  if (hint.includes('trivy')) return 'trivy';
  if (hint.includes('semgrep')) return 'semgrep';
  if (hint.includes('gitleaks')) return 'gitleaks';
  if (hint.includes('nuclei')) return 'nuclei';
  if (hint.includes('prowler')) return 'prowler';
  if (hint.includes('sarif') || hint.includes('govulncheck') || hint.includes('codeql')) {
    return 'sarif';
  }
  throw new Error(
    'scans: unable to auto-detect report format (specify format=sarif|trivy|semgrep|gitleaks|checkov|nuclei|prowler)'
  );
}

// --- Format Parsers ---

async function parseTrivy(
  meta: ScanIngestMetadata,
  doc: Record<string, unknown>,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const artifactTypeRaw = asStr(doc.ArtifactType);
  const artifactName = asStr(doc.ArtifactName);
  const artifactID = asStr(doc.ArtifactID);
  const trivyMeta = (doc.Metadata as Record<string, unknown> | undefined) ?? {};
  const isImage = artifactTypeRaw.toLowerCase() === 'container_image';
  const { cleanTarget, embeddedDigest } = normalizeContainerImageTarget(artifactName, isImage);
  let imgDigest = embeddedDigest;
  if (isImage && artifactID.startsWith('sha256:')) imgDigest = artifactID;

  let artifactType = 'filesystem';
  if (isImage || imgDigest) artifactType = 'container';
  else if (artifactTypeRaw.toLowerCase() === 'repository') artifactType = 'repo';

  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'trivy'),
    format: 'trivy',
    artifact_type: artifactType,
    repo: normalizeRepoSlug(asStr(trivyMeta.RepoURL)),
    branch: asStr(trivyMeta.Branch).trim(),
    commit_sha: asStr(trivyMeta.Commit).trim(),
    target: cleanTarget,
    image_digest: imgDigest,
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };

  const effRepo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
  const effBranch = firstNonEmpty(meta.branch, run.branch);
  const effTarget = firstNonEmpty(meta.target, run.target);
  const fpTarget = scopedTargetForFingerprint(effRepo, isImage || Boolean(imgDigest), effTarget);
  const findings: ScanFinding[] = [];
  const results = Array.isArray(doc.Results) ? (doc.Results as Record<string, unknown>[]) : [];

  for (const res of results) {
    const fileTarget = asStr(res.Target).trim();
    const resClass = asStr(res.Class).toLowerCase();

    const vulns = Array.isArray(res.Vulnerabilities)
      ? (res.Vulnerabilities as Record<string, unknown>[])
      : [];
    for (const v of vulns) {
      const cat = isImage || resClass === 'os-pkgs' ? 'container' : 'sca';
      let maxCvss = 0;
      if (v.CVSS && typeof v.CVSS === 'object') {
        for (const src of Object.values(v.CVSS as Record<string, Record<string, unknown>>)) {
          const v3 = asNum(src?.V3Score);
          const v2 = asNum(src?.V2Score);
          if (v3 > maxCvss) maxCvss = v3;
          else if (v2 > maxCvss) maxCvss = v2;
        }
      }
      const vulnId = asStr(v.VulnerabilityID);
      const pkgName = asStr(v.PkgName);
      const installed = asStr(v.InstalledVersion);
      const fixed = asStr(v.FixedVersion);
      const cweIDs = anyToStringArray(v.CweIDs);
      const cve = vulnId.toUpperCase().startsWith('CVE-') ? vulnId.toUpperCase() : '';
      const title =
        asStr(v.Title).trim() || `${vulnId} in ${pkgName} ${installed}`.trim();
      const purl = asStr((v.PkgIdentifier as Record<string, unknown> | undefined)?.PURL);
      const fp = await buildFingerprint(
        'trivy',
        cat,
        vulnId,
        effRepo,
        effBranch,
        fpTarget,
        fileTarget,
        pkgName,
        installed
      );
      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: 'trivy',
        category: cat,
        rule_id: vulnId,
        title: truncateText(title, 280),
        description: truncateText(asStr(v.Description).trim(), 1200),
        severity: normalizeSeverity(asStr(v.Severity), maxCvss),
        status: 'open',
        cve,
        cwe: cweIDs[0] ?? '',
        cvss_score: maxCvss,
        package: pkgName,
        installed_version: installed,
        fixed_version: fixed,
        purl,
        file_path: fileTarget,
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }

    const misconfigs = Array.isArray(res.Misconfigurations)
      ? (res.Misconfigurations as Record<string, unknown>[])
      : [];
    for (const m of misconfigs) {
      const ruleId = firstNonEmpty(asStr(m.AVDID), asStr(m.ID), 'trivy-misconfig');
      const title = firstNonEmpty(asStr(m.Title), asStr(m.Message), ruleId);
      const resolution = asStr(m.Resolution).trim();
      let desc = asStr(m.Message).trim();
      if (resolution) desc = `${desc} Remediation: ${resolution}`.trim();
      const cause = (m.CauseMetadata as Record<string, unknown> | undefined) ?? {};
      const startLine = asNum(cause.StartLine);
      const endLine = asNum(cause.EndLine);
      const codeLines = Array.isArray((cause.Code as Record<string, unknown> | undefined)?.Lines)
        ? ((cause.Code as Record<string, unknown>).Lines as Record<string, unknown>[])
        : [];
      let snipStart = startLine;
      const snippetArr: string[] = [];
      for (let idx = 0; idx < codeLines.length; idx++) {
        const ln = codeLines[idx];
        if (idx === 0 && asNum(ln.Number) > 0) snipStart = asNum(ln.Number);
        snippetArr.push(asStr(ln.Content));
      }
      const fp = await buildFingerprint(
        'trivy',
        'iac',
        ruleId,
        effRepo,
        effBranch,
        fpTarget,
        fileTarget,
        String(startLine),
        String(endLine)
      );
      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: 'trivy',
        category: 'iac',
        rule_id: ruleId,
        title: truncateText(title, 280),
        description: truncateText(desc, 1200),
        severity: normalizeSeverity(asStr(m.Severity)),
        status: 'open',
        file_path: fileTarget,
        start_line: startLine,
        end_line: endLine,
        code_snippet: redactCodeSnippet(snippetArr.join('\n'), 1024),
        snippet_start_line: snipStart,
        resource_id: asStr(cause.Resource).trim(),
        remediation: truncateText(resolution, 1024),
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }

    const secrets = Array.isArray(res.Secrets)
      ? (res.Secrets as Record<string, unknown>[])
      : [];
    for (const s of secrets) {
      const ruleId = firstNonEmpty(asStr(s.RuleID), asStr(s.Category), 'trivy-secret');
      const title = firstNonEmpty(asStr(s.Title), `Exposed secret (${ruleId})`);
      const startLine = asNum(s.StartLine);
      const endLine = asNum(s.EndLine);
      const offset = asNum(s.Offset);
      const fp = await buildFingerprint(
        'trivy',
        'secret',
        ruleId,
        effRepo,
        effBranch,
        fpTarget,
        fileTarget,
        String(startLine),
        String(endLine),
        String(offset)
      );
      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: 'trivy',
        category: 'secret',
        rule_id: ruleId,
        title: truncateText(title, 280),
        description: `Secret detected by Trivy rule ${ruleId} in ${fileTarget}:${startLine} (match redacted)`,
        severity: normalizeSeverity(firstNonEmpty(asStr(s.Severity), 'HIGH')),
        status: 'open',
        file_path: fileTarget,
        start_line: startLine,
        end_line: endLine,
        code_snippet: redactCodeSnippet(redactSecretFromText(asStr(s.Match), ''), 1024),
        snippet_start_line: startLine,
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }

    const licenses = Array.isArray(res.Licenses)
      ? (res.Licenses as Record<string, unknown>[])
      : [];
    for (const lic of licenses) {
      const licName = firstNonEmpty(asStr(lic.Name), 'restricted');
      const ruleId = `license:${licName}`;
      const pkg = asStr(lic.PkgName);
      const fpPath = firstNonEmpty(asStr(lic.FilePath), fileTarget);
      const fp = await buildFingerprint(
        'trivy',
        'license',
        ruleId,
        effRepo,
        effBranch,
        fpTarget,
        fpPath,
        pkg
      );
      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: 'trivy',
        category: 'license',
        rule_id: ruleId,
        title: `Restricted license ${licName} in ${firstNonEmpty(pkg, fileTarget)}`,
        description: `Category: ${asStr(lic.Category)}`,
        severity: normalizeSeverity(asStr(lic.Severity)),
        status: 'open',
        package: pkg,
        file_path: fpPath,
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }
  }

  return { run, findings };
}

function mapSemgrepSeverity(sev: string, impact: string, likelihood: string): string {
  const s = sev.trim().toUpperCase();
  const imp = impact.trim().toUpperCase();
  const lik = likelihood.trim().toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'ERROR') {
    if (imp === 'HIGH' && (lik === 'HIGH' || lik === 'MEDIUM')) return 'critical';
    return 'high';
  }
  if (s === 'WARNING' || s === 'WARN') {
    return imp === 'HIGH' ? 'high' : 'medium';
  }
  return 'low';
}

function shortRuleTitle(checkId: string, msg: string): string {
  if (msg) {
    const dot = msg.indexOf('. ');
    if (dot > 0 && dot <= 140) return msg.slice(0, dot);
    if (msg.length <= 140) return msg;
  }
  const idx = checkId.lastIndexOf('.');
  if (idx >= 0 && idx + 1 < checkId.length) return checkId.slice(idx + 1);
  return checkId;
}

async function parseSemgrep(
  meta: ScanIngestMetadata,
  doc: Record<string, unknown>,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'semgrep'),
    format: 'semgrep',
    target: firstNonEmpty(meta.target, 'repo'),
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };

  const effRepo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
  const effBranch = firstNonEmpty(meta.branch, run.branch);
  const fpTarget = scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.target, run.target));
  const results = Array.isArray(doc.results) ? (doc.results as Record<string, unknown>[]) : [];
  const findings: ScanFinding[] = [];

  for (const r of results) {
    const checkId = asStr(r.check_id);
    const filePath = asStr(r.path);
    const start = (r.start as Record<string, unknown> | undefined) ?? {};
    const end = (r.end as Record<string, unknown> | undefined) ?? {};
    const extra = (r.extra as Record<string, unknown> | undefined) ?? {};
    const md = (extra.metadata as Record<string, unknown> | undefined) ?? {};

    const startLine = asNum(start.line);
    const endLine = asNum(end.line);
    const startCol = asNum(start.col);
    const endCol = asNum(end.col);
    const sev = mapSemgrepSeverity(
      asStr(extra.severity),
      asStr(md.impact),
      asStr(md.likelihood)
    );
    const cwe = extractCodePrefix(anyToStringArray(md.cwe), 'CWE-');
    const owasp = anyToStringArray(md.owasp)[0] ?? '';

    let cat = 'sast';
    const checkLow = checkId.toLowerCase();
    if (
      checkLow.includes('docker') ||
      checkLow.includes('terraform') ||
      checkLow.includes('kubernetes')
    ) {
      cat = 'iac';
    } else if (checkLow.includes('secret') || checkLow.includes('hardcoded')) {
      cat = 'secret';
    }

    const rawFP = asStr(extra.fingerprint).trim();
    const fp =
      rawFP && rawFP.toLowerCase() !== 'requires login'
        ? await buildFingerprint('semgrep', cat, checkId, effRepo, effBranch, fpTarget, rawFP)
        : await buildFingerprint(
            'semgrep',
            cat,
            checkId,
            effRepo,
            effBranch,
            fpTarget,
            filePath,
            String(startLine),
            String(endLine),
            String(startCol),
            String(endCol)
          );

    let msg = asStr(extra.message).trim();
    let title = shortRuleTitle(checkId, msg);
    if (cat === 'secret') {
      msg = maskInlineSecretAssignments(msg);
      title = maskInlineSecretAssignments(title);
    }
    const rawLines = asStr(extra.lines).trim();
    let snippet = '';
    let snipStart = 0;
    if (rawLines && rawLines.toLowerCase() !== 'requires login') {
      snippet = redactCodeSnippet(asStr(extra.lines), 1024);
      snipStart = startLine;
    }

    findings.push({
      id: '',
      tenant_id: '',
      fingerprint: fp,
      scanner: 'semgrep',
      category: cat,
      rule_id: checkId,
      title: truncateText(title, 280),
      description: truncateText(msg, 1200),
      severity: sev,
      status: 'open',
      cwe,
      owasp,
      file_path: filePath,
      start_line: startLine,
      end_line: endLine,
      code_snippet: snippet,
      snippet_start_line: snipStart,
      remediation: truncateText(firstNonEmpty(asStr(extra.fix), asStr(md.fix)), 1024),
      occurrences: 1,
      first_seen_ts: tsNs,
      last_seen_ts: tsNs,
    });
  }
  return { run, findings };
}

async function parseGitleaks(
  meta: ScanIngestMetadata,
  items: unknown[],
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'gitleaks'),
    format: 'gitleaks',
    target: firstNonEmpty(meta.target, 'repo'),
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };

  const effRepo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
  const effBranch = firstNonEmpty(meta.branch, run.branch);
  const fpTarget = scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.target, run.target));
  const findings: ScanFinding[] = [];

  for (const rawIt of items) {
    if (!rawIt || typeof rawIt !== 'object') continue;
    const it = rawIt as Record<string, unknown>;
    const ruleId = firstNonEmpty(asStr(it.RuleID), 'hardcoded-secret');
    const commit = asStr(it.Commit);
    if (!run.commit_sha && commit) run.commit_sha = commit;
    const secret = asStr(it.Secret);
    const safeMatch = redactSecretFromText(asStr(it.Match), secret);
    let desc = redactSecretFromText(asStr(it.Description).trim(), secret);
    if (safeMatch) desc = `${desc} Match: ${safeMatch}`.trim();

    const rl = ruleId.toLowerCase();
    const sev =
      rl.includes('private-key') ||
      rl.includes('aws') ||
      rl.includes('stripe') ||
      rl.includes('gcp') ||
      rl.includes('github')
        ? 'critical'
        : 'high';

    const file = asStr(it.File);
    const startLine = asNum(it.StartLine);
    const endLine = asNum(it.EndLine);
    const startCol = asNum(it.StartColumn);
    const rawFP =
      asStr(it.Fingerprint).trim() || `${file}:${ruleId}:${startLine}:${startCol}`;
    const fp = await buildFingerprint(
      'gitleaks',
      'secret',
      ruleId,
      effRepo,
      effBranch,
      fpTarget,
      rawFP
    );

    const title = redactSecretFromText(
      firstNonEmpty(asStr(it.Description), `Hardcoded secret (${ruleId})`),
      secret
    );
    const author = asStr(it.Author);

    findings.push({
      id: '',
      tenant_id: '',
      fingerprint: fp,
      scanner: 'gitleaks',
      category: 'secret',
      rule_id: ruleId,
      title: truncateText(title, 280),
      description: truncateText(desc, 1200),
      severity: sev,
      status: 'open',
      cwe: 'CWE-798',
      file_path: file,
      start_line: startLine,
      end_line: endLine,
      code_snippet: redactCodeSnippet(safeMatch, 1024),
      snippet_start_line: startLine,
      commit_sha: commit,
      occurrences: 1,
      first_seen_ts: tsNs,
      last_seen_ts: tsNs,
      attrs: author ? { 'git.author': author } : undefined,
    });
  }

  return { run, findings };
}

function deterministicSARIFFingerprintSeed(m: unknown): string {
  if (!m || typeof m !== 'object' || Array.isArray(m)) return '';
  const entries = Object.entries(m as Record<string, unknown>)
    .map(([k, v]) => [k, asStr(v).trim()] as [string, string])
    .filter(([, v]) => v.length > 0 && v.toLowerCase() !== 'requires login')
    .sort((a, b) => a[0].localeCompare(b[0]));
  return entries.map(([k, v]) => `${k}=${v}`).join('\x1f');
}

function mapSARIFSeverity(level: string, cvss: number, tags: string[] = []): string {
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  if (cvss > 0) return 'low';
  if (tags.some((t) => t.trim().toUpperCase() === 'CRITICAL')) return 'critical';
  switch (level.trim().toLowerCase()) {
    case 'error':
      return 'high';
    case 'warning':
      return 'medium';
    default:
      return 'low';
  }
}

function inferSARIFCategory(toolName: string, ruleId: string, tags: string[]): string {
  const tl = toolName.toLowerCase();
  const rl = ruleId.toLowerCase();
  if (tl.includes('gitleaks') || tl.includes('trufflehog') || rl.includes('secret')) {
    return 'secret';
  }
  if (
    tl.includes('grype') ||
    tl.includes('govulncheck') ||
    rl.startsWith('cve-') ||
    rl.startsWith('ghsa-') ||
    rl.startsWith('go-')
  ) {
    return 'sca';
  }
  if (
    tl.includes('checkov') ||
    tl.includes('tfsec') ||
    rl.startsWith('avd-') ||
    /^ds\d/i.test(rl) ||
    /^ksv\d/i.test(rl) ||
    rl.includes('dockerfile')
  ) {
    return 'iac';
  }
  for (const t of tags) {
    const lt = t.toLowerCase();
    if (lt.includes('secret')) return 'secret';
    if (lt.includes('iac') || lt.includes('misconfig') || lt.includes('dockerfile')) return 'iac';
    if (lt.includes('vulnerability') || lt.includes('cve') || lt.includes('sca')) return 'sca';
    if (lt.includes('container')) return 'container';
  }
  if (tl.includes('trivy')) return 'sca';
  return 'sast';
}

async function parseSARIF(
  meta: ScanIngestMetadata,
  doc: Record<string, unknown>,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: '',
    format: 'sarif',
    target: firstNonEmpty(meta.target, 'repo'),
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };

  const runs = Array.isArray(doc.runs) ? (doc.runs as Record<string, unknown>[]) : [];
  const findings: ScanFinding[] = [];

  for (const sr of runs) {
    const tool = (sr.tool as Record<string, unknown> | undefined) ?? {};
    const driver = (tool.driver as Record<string, unknown> | undefined) ?? {};
    const extensions = Array.isArray(tool.extensions)
      ? (tool.extensions as Record<string, unknown>[])
      : [];

    const toolName = normalizeScannerName(
      firstNonEmpty(meta.scanner, asStr(driver.name), 'sarif')
    );
    if (!run.scanner) run.scanner = toolName;

    const vcp = Array.isArray(sr.versionControlProvenance)
      ? (sr.versionControlProvenance as Record<string, unknown>[])
      : [];
    if (vcp.length > 0) {
      if (!run.repo) run.repo = normalizeRepoSlug(asStr(vcp[0].repositoryUri));
      if (!run.branch) run.branch = asStr(vcp[0].branch).trim();
      if (!run.commit_sha) run.commit_sha = asStr(vcp[0].revisionId).trim();
    }

    const effRepo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
    const effBranch = firstNonEmpty(meta.branch, run.branch);
    const effTarget = firstNonEmpty(meta.target, run.target);
    const fpTarget = scopedTargetForFingerprint(
      effRepo,
      Boolean(meta.image_digest) || effTarget.toLowerCase().includes('@sha256:'),
      effTarget
    );

    const rulesById = new Map<string, Record<string, unknown>>();
    const collectRules = (arr: unknown) => {
      if (!Array.isArray(arr)) return;
      for (const rl of arr) {
        if (rl && typeof rl === 'object' && asStr((rl as Record<string, unknown>).id)) {
          rulesById.set(asStr((rl as Record<string, unknown>).id), rl as Record<string, unknown>);
        }
      }
    };
    collectRules(driver.rules);
    for (const ext of extensions) collectRules(ext.rules);

    const results = Array.isArray(sr.results) ? (sr.results as Record<string, unknown>[]) : [];
    for (const res of results) {
      const ruleId = firstNonEmpty(asStr(res.ruleId), 'sarif-finding');
      const ruleDef = rulesById.get(ruleId) ?? {};
      const props = (ruleDef.properties as Record<string, unknown> | undefined) ?? {};
      const defaultCfg = (ruleDef.defaultConfiguration as Record<string, unknown> | undefined) ?? {};

      const secSevRaw = asStr(props['security-severity']).trim();
      const cvss = secSevRaw ? Number.parseFloat(secSevRaw) || 0 : 0;
      const lvl = firstNonEmpty(asStr(res.level), asStr(defaultCfg.level));
      const tags = anyToStringArray(props.tags);
      const sev = mapSARIFSeverity(lvl, cvss, tags);
      const cwe = extractCodePrefix(tags, 'CWE-');
      let cve = extractCodePrefix(tags, 'CVE-');
      if (!cve && ruleId.toUpperCase().startsWith('CVE-')) cve = ruleId.toUpperCase();
      const cat = inferSARIFCategory(toolName, ruleId, tags);

      let filePath = '';
      let startLine = 0;
      let endLine = 0;
      let startCol = 0;
      let endCol = 0;
      let snippet = '';
      let snipStart = 0;
      const locs = Array.isArray(res.locations) ? (res.locations as Record<string, unknown>[]) : [];
      if (locs.length > 0) {
        const pl = (locs[0].physicalLocation as Record<string, unknown> | undefined) ?? {};
        const art = (pl.artifactLocation as Record<string, unknown> | undefined) ?? {};
        const reg = (pl.region as Record<string, unknown> | undefined) ?? {};
        const ctxReg = (pl.contextRegion as Record<string, unknown> | undefined) ?? {};
        filePath = asStr(art.uri).replace(/^file:\/\//i, '');
        startLine = asNum(reg.startLine);
        endLine = asNum(reg.endLine);
        startCol = asNum(reg.startColumn);
        endCol = asNum(reg.endColumn);
        const ctxSnip = asStr((ctxReg.snippet as Record<string, unknown> | undefined)?.text);
        const regSnip = asStr((reg.snippet as Record<string, unknown> | undefined)?.text);
        if (ctxSnip.trim()) {
          snippet = redactCodeSnippet(ctxSnip, 1024);
          snipStart = asNum(ctxReg.startLine) || startLine;
        } else if (regSnip.trim()) {
          snippet = redactCodeSnippet(regSnip, 1024);
          snipStart = startLine;
        }
      }

      const msg = asStr((res.message as Record<string, unknown> | undefined)?.text).trim();
      const shortDesc = asStr(
        (ruleDef.shortDescription as Record<string, unknown> | undefined)?.text
      ).trim();
      const fullDesc = asStr(
        (ruleDef.fullDescription as Record<string, unknown> | undefined)?.text
      ).trim();
      const helpText = asStr((ruleDef.help as Record<string, unknown> | undefined)?.text).trim();
      let title = firstNonEmpty(shortDesc, msg, ruleId);
      let desc = firstNonEmpty(msg, fullDesc, helpText);
      if (cat === 'secret') {
        desc = maskInlineSecretAssignments(desc);
        title = maskInlineSecretAssignments(title);
      }

      const fpSeed =
        deterministicSARIFFingerprintSeed(res.partialFingerprints) ||
        deterministicSARIFFingerprintSeed(res.fingerprints);
      const fp = fpSeed
        ? await buildFingerprint(toolName, cat, ruleId, effRepo, effBranch, fpTarget, fpSeed)
        : await buildFingerprint(
            toolName,
            cat,
            ruleId,
            effRepo,
            effBranch,
            fpTarget,
            filePath,
            String(startLine),
            String(endLine),
            String(startCol),
            String(endCol)
          );

      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: toolName,
        category: cat,
        rule_id: ruleId,
        title: truncateText(title, 280),
        description: truncateText(desc, 1200),
        severity: sev,
        status: 'open',
        cve,
        cwe,
        cvss_score: cvss,
        file_path: filePath,
        start_line: startLine,
        end_line: endLine,
        code_snippet: snippet,
        snippet_start_line: snipStart,
        remediation: truncateText(helpText, 1024),
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }
  }

  if (!run.scanner) run.scanner = normalizeScannerName(firstNonEmpty(meta.scanner, 'sarif'));
  return { run, findings };
}

function extractCheckovCodeBlock(
  rows: unknown,
  fallbackStart: number
): { snippet: string; startLine: number } {
  if (!Array.isArray(rows) || rows.length === 0) {
    return { snippet: '', startLine: 0 };
  }
  const lines: string[] = [];
  let startLine = fallbackStart;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    if (!Array.isArray(row) || row.length < 2) continue;
    if (i === 0) {
      const n = asNum(row[0]);
      if (n > 0) startLine = n;
    }
    if (typeof row[1] === 'string') {
      lines.push(row[1].replace(/[\r\n]+$/, ''));
    }
  }
  if (lines.length === 0) return { snippet: '', startLine: 0 };
  return { snippet: lines.join('\n'), startLine };
}

function hostFromUrl(raw: string): string {
  const trimmed = raw.trim().replace(/^[A-Z]+\s+/, '');
  if (!trimmed) return '';
  try {
    const withProto = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
    return new URL(withProto).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function parseJsonOrJsonl(rawText: string): unknown {
  const trimmed = rawText.trim();
  try {
    return JSON.parse(trimmed);
  } catch (e) {
    if (!trimmed.startsWith('{')) {
      throw e;
    }
    const records: unknown[] = [];
    for (const rawLine of trimmed.split('\n')) {
      const line = rawLine.trim();
      if (!line) continue;
      records.push(JSON.parse(line));
    }
    if (records.length === 0) throw e;
    return records;
  }
}

async function parseCheckov(
  meta: ScanIngestMetadata,
  parsed: unknown,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const docs = Array.isArray(parsed)
    ? (parsed as Record<string, unknown>[])
    : [parsed as Record<string, unknown>];
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'checkov'),
    format: 'checkov',
    target: firstNonEmpty(meta.target, 'repo'),
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };
  const effRepo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
  const effBranch = firstNonEmpty(meta.branch, run.branch);
  const fpTarget = scopedTargetForFingerprint(effRepo, false, firstNonEmpty(meta.target, run.target));
  const findings: ScanFinding[] = [];

  for (const doc of docs) {
    const ct = asStr(doc.check_type).trim().toLowerCase();
    const cat =
      ct === 'aws' || ct === 'gcp' || ct === 'azure' || ct.includes('cloud') ? 'misconfig' : 'iac';
    const res = (doc.results as Record<string, unknown> | undefined) ?? {};
    const failed = Array.isArray(res.failed_checks)
      ? (res.failed_checks as Record<string, unknown>[])
      : [];
    for (const c of failed) {
      const ruleId = firstNonEmpty(asStr(c.check_id), asStr(c.bc_check_id), 'checkov-check');
      const filePath = firstNonEmpty(asStr(c.repo_file_path), asStr(c.file_path)).replace(
        /^\/+/,
        ''
      );
      const range = Array.isArray(c.file_line_range) ? (c.file_line_range as number[]) : [];
      const startLine = asNum(range[0]);
      const endLine = asNum(range[1]);
      const cb = extractCheckovCodeBlock(c.code_block, startLine);
      const fp = await buildFingerprint(
        'checkov',
        cat,
        ruleId,
        effRepo,
        effBranch,
        fpTarget,
        filePath,
        asStr(c.resource),
        String(startLine)
      );
      const checkName = firstNonEmpty(asStr(c.check_name), ruleId);
      const guideline = asStr(c.guideline).trim();
      findings.push({
        id: '',
        tenant_id: '',
        fingerprint: fp,
        scanner: 'checkov',
        category: cat,
        rule_id: ruleId,
        title: truncateText(checkName, 280),
        description: truncateText(
          guideline || `${checkName} on ${firstNonEmpty(asStr(c.resource), filePath)}`,
          1200
        ),
        severity: normalizeSeverity(firstNonEmpty(asStr(c.severity), 'MEDIUM')),
        status: 'open',
        file_path: filePath,
        start_line: startLine,
        end_line: endLine,
        code_snippet: redactCodeSnippet(cb.snippet, 1024),
        snippet_start_line: cb.startLine,
        resource_id: asStr(c.resource).trim(),
        remediation: truncateText(guideline, 1024),
        occurrences: 1,
        first_seen_ts: tsNs,
        last_seen_ts: tsNs,
      });
    }
  }
  return { run, findings };
}

async function parseNuclei(
  meta: ScanIngestMetadata,
  parsed: unknown,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const docs = Array.isArray(parsed)
    ? (parsed as Record<string, unknown>[])
    : [parsed as Record<string, unknown>];
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'nuclei'),
    format: 'nuclei',
    artifact_type: 'dast',
    target: '',
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };
  let firstHost = '';
  const effEnv = firstNonEmpty(meta.environment, run.environment);
  const findings: ScanFinding[] = [];

  for (const it of docs) {
    if (!it || typeof it !== 'object') continue;
    const templateId = asStr(it['template-id']);
    const matchedAt = asStr(it['matched-at']);
    const info = (it.info as Record<string, unknown> | undefined) ?? {};
    const infoName = asStr(info.name);
    if (!templateId && !matchedAt && !infoName) continue;

    const endpoint = firstNonEmpty(matchedAt, asStr(it.url), asStr(it.host));
    if (!firstHost) firstHost = firstNonEmpty(asStr(it.host), endpoint);
    const ruleId = firstNonEmpty(templateId, asStr(it.template), 'nuclei-finding');
    const title = firstNonEmpty(infoName, ruleId);
    const cls = (info.classification as Record<string, unknown> | undefined) ?? {};
    const cve = extractCodePrefix(anyToStringArray(cls['cve-id']), 'CVE-');
    const cwe = extractCodePrefix(anyToStringArray(cls['cwe-id']), 'CWE-');
    const cvss = asNum(cls['cvss-score']);
    const sev = normalizeSeverity(asStr(info.severity), cvss);
    const effTarget = firstNonEmpty(meta.target, firstHost, 'dast');
    const matcherName = asStr(it['matcher-name']);

    const attrs: Record<string, string> = {};
    const h = hostFromUrl(endpoint);
    if (h) attrs['dast.host'] = h;
    if (asStr(it.ip)) attrs['dast.ip'] = asStr(it.ip);
    if (matcherName) attrs['dast.matcher'] = matcherName;
    if (asStr(it['curl-command'])) attrs.curl_hint = redactCodeSnippet(asStr(it['curl-command']), 512);

    const fp = await buildFingerprint(
      'nuclei',
      'dast',
      ruleId,
      effTarget,
      effEnv,
      endpoint,
      matcherName
    );
    findings.push({
      id: '',
      tenant_id: '',
      fingerprint: fp,
      scanner: 'nuclei',
      category: 'dast',
      rule_id: ruleId,
      title: truncateText(title, 280),
      description: truncateText(asStr(info.description).trim(), 1200),
      severity: sev,
      status: 'open',
      cve,
      cwe,
      cvss_score: cvss,
      endpoint_url: endpoint,
      remediation: truncateText(asStr(info.remediation).trim(), 1024),
      target: effTarget,
      occurrences: 1,
      first_seen_ts: tsNs,
      last_seen_ts: tsNs,
      attrs: Object.keys(attrs).length ? attrs : undefined,
    });
  }

  run.target = firstNonEmpty(meta.target, firstHost, 'dast');
  return { run, findings };
}

async function parseProwler(
  meta: ScanIngestMetadata,
  parsed: unknown,
  tsNs: number
): Promise<{ run: ScanRun; findings: ScanFinding[] }> {
  const docs = Array.isArray(parsed)
    ? (parsed as Record<string, unknown>[])
    : [parsed as Record<string, unknown>];
  const run: ScanRun = {
    id: '',
    tenant_id: '',
    timestamp: tsNs,
    scanner: firstNonEmpty(meta.scanner, 'prowler'),
    format: 'prowler',
    artifact_type: 'cloud',
    target: '',
    total_findings: 0,
    new_findings: 0,
    resolved_findings: 0,
    critical_count: 0,
    high_count: 0,
    medium_count: 0,
    low_count: 0,
    secret_count: 0,
    gate_failed: false,
  };
  let firstScope = '';
  const findings: ScanFinding[] = [];

  for (const it of docs) {
    if (!it || typeof it !== 'object') continue;
    let ruleId = '';
    let title = '';
    let desc = '';
    let sev = 'medium';
    let statusRaw = '';
    let resourceId = '';
    let region = '';
    let accountId = '';
    let remediation = '';
    let complianceObj: Record<string, unknown> | undefined;

    if ('finding_info' in it || hasKeyFold(it, 'status_code')) {
      const fi = (it.finding_info as Record<string, unknown> | undefined) ?? {};
      const unmapped = (it.unmapped as Record<string, unknown> | undefined) ?? {};
      const cloud = (it.cloud as Record<string, unknown> | undefined) ?? {};
      const resources = Array.isArray(it.resources)
        ? (it.resources as Record<string, unknown>[])
        : [];
      const rem = (it.remediation as Record<string, unknown> | undefined) ?? {};

      ruleId = firstNonEmpty(asStr(unmapped.check_id), asStr(fi.uid), 'prowler-check');
      title = firstNonEmpty(asStr(fi.title), ruleId);
      desc = firstNonEmpty(asStr(it.status_detail), asStr(fi.desc));
      sev = normalizeSeverity(asStr(it.severity));
      statusRaw = asStr(it.status_code).trim().toUpperCase();
      accountId = asStr((cloud.account as Record<string, unknown> | undefined)?.uid).trim();
      region = asStr(cloud.region).trim();
      if (resources.length > 0) {
        resourceId = firstNonEmpty(asStr(resources[0].uid), asStr(resources[0].name));
        if (!region) region = asStr(resources[0].region).trim();
      }
      remediation = asStr(rem.desc).trim();
      complianceObj = unmapped.compliance as Record<string, unknown> | undefined;
    } else {
      const checkId = asStr(it.CheckID);
      const checkTitle = asStr(it.CheckTitle);
      if (!checkId && !checkTitle) continue;
      ruleId = firstNonEmpty(checkId, 'prowler-check');
      title = firstNonEmpty(checkTitle, ruleId);
      desc = firstNonEmpty(asStr(it.StatusExtended), checkTitle);
      sev = normalizeSeverity(asStr(it.Severity));
      statusRaw = asStr(it.Status).trim().toUpperCase();
      resourceId = firstNonEmpty(asStr(it.ResourceArn), asStr(it.ResourceId));
      region = asStr(it.Region).trim();
      accountId = asStr(it.AccountId).trim();
      const rec =
        ((it.Remediation as Record<string, unknown> | undefined)?.Recommendation as
          | Record<string, unknown>
          | undefined) ?? {};
      remediation = firstNonEmpty(asStr(rec.Text), asStr(rec.Url));
      complianceObj = it.Compliance as Record<string, unknown> | undefined;
    }

    if (!firstScope && (accountId || region)) {
      firstScope = ['cloud', accountId, region].filter(Boolean).join(':');
    }

    let incomingStatus = '';
    if (statusRaw === 'PASS' || statusRaw === 'PASSED' || statusRaw === 'RESOLVED') {
      incomingStatus = 'resolved';
    } else if (statusRaw === 'MUTED' || statusRaw === 'SUPPRESSED') {
      incomingStatus = 'false_positive';
    }

    const attrs: Record<string, string> = {};
    if (region) attrs['cloud.region'] = region;
    if (accountId) attrs['cloud.account_id'] = accountId;
    if (complianceObj && typeof complianceObj === 'object') {
      const keys = Object.keys(complianceObj).sort();
      if (keys.length > 0) attrs.compliance = keys.join(', ');
    }

    const fp = await buildFingerprint(
      'prowler',
      'misconfig',
      ruleId,
      accountId,
      region,
      resourceId
    );
    findings.push({
      id: '',
      tenant_id: '',
      fingerprint: fp,
      scanner: 'prowler',
      category: 'misconfig',
      rule_id: ruleId,
      title: truncateText(title, 280),
      description: truncateText(desc, 1200),
      severity: sev,
      status: incomingStatus || 'open',
      incoming_status: incomingStatus || undefined,
      resource_id: resourceId,
      remediation: truncateText(remediation, 1024),
      occurrences: 1,
      first_seen_ts: tsNs,
      last_seen_ts: tsNs,
      attrs: Object.keys(attrs).length ? attrs : undefined,
    });
  }

  run.target = firstNonEmpty(meta.target, firstScope, 'cloud');
  return { run, findings };
}

// --- Top-Level Parse Entrypoint ---

export async function parseScanReport(
  metaIn: ScanIngestMetadata,
  rawText: string,
  tsNs = nowNs()
): Promise<ParsedScan> {
  const meta: ScanIngestMetadata = { ...metaIn };
  let trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('scans: empty scan report payload');
  }

  let envSnippets: Record<string, SnippetAttachment> | undefined;
  let parsed: unknown;

  if (trimmed === 'null') {
    if (
      meta.format?.toLowerCase() === 'gitleaks' ||
      meta.scanner?.toLowerCase() === 'gitleaks'
    ) {
      parsed = [];
    } else {
      throw new Error('scans: empty report content');
    }
  } else {
    try {
      parsed = parseJsonOrJsonl(trimmed);
    } catch (e) {
      throw new Error(`scans: invalid JSON report: ${(e as Error).message}`);
    }
  }

  // Unwrap optional upload envelope ({ report | payload, snippets, format, ... })
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const env = parsed as Record<string, unknown>;
    const innerRaw = env.report !== undefined ? env.report : env.payload;
    if (innerRaw !== undefined && innerRaw !== null) {
      if (!meta.format || meta.format.toLowerCase() === 'auto') {
        if (typeof env.format === 'string' && env.format.trim()) meta.format = env.format.trim();
      }
      if (!meta.scanner && typeof env.scanner === 'string') meta.scanner = env.scanner;
      if (!meta.repo && typeof env.repo === 'string') meta.repo = env.repo;
      if (!meta.branch && typeof env.branch === 'string') meta.branch = env.branch;
      if (!meta.commit_sha && typeof env.commit_sha === 'string') meta.commit_sha = env.commit_sha;
      if (!meta.pipeline_id && typeof env.pipeline_id === 'string') meta.pipeline_id = env.pipeline_id;
      if (!meta.service && typeof env.service === 'string') meta.service = env.service;
      if (!meta.environment && typeof env.environment === 'string') meta.environment = env.environment;
      if (!meta.target && typeof env.target === 'string') meta.target = env.target;
      if (!meta.image_digest && typeof env.image_digest === 'string') {
        meta.image_digest = env.image_digest;
      }
      if (meta.reconcile === undefined && typeof env.reconcile === 'boolean') {
        meta.reconcile = env.reconcile;
      }
      if (meta.gate_failed === undefined && typeof env.gate_failed === 'boolean') {
        meta.gate_failed = env.gate_failed;
      }
      if (env.snippets && typeof env.snippets === 'object' && !Array.isArray(env.snippets)) {
        envSnippets = env.snippets as Record<string, SnippetAttachment>;
      }
      if (typeof innerRaw === 'string') {
        const innerStr = innerRaw.trim();
        if (!innerStr || innerStr === 'null') {
          if (
            meta.format?.toLowerCase() === 'gitleaks' ||
            meta.scanner?.toLowerCase() === 'gitleaks'
          ) {
            parsed = [];
          } else {
            throw new Error('scans: empty report content');
          }
        } else {
          parsed = parseJsonOrJsonl(innerStr);
        }
      } else {
        parsed = innerRaw;
      }
    }
  }

  if (parsed === null || parsed === undefined) {
    if (
      meta.format?.toLowerCase() === 'gitleaks' ||
      meta.scanner?.toLowerCase() === 'gitleaks'
    ) {
      parsed = [];
    } else {
      throw new Error('scans: empty report content');
    }
  }

  let format = (meta.format ?? '').trim().toLowerCase();
  if (!format || format === 'auto') {
    format = detectFormat(parsed, meta.scanner);
  }

  const defaultReconcile = !['nuclei', 'zap', 'prowler', 'asff'].includes(format);
  const reconcile = meta.reconcile !== undefined ? meta.reconcile : defaultReconcile;

  let result: { run: ScanRun; findings: ScanFinding[] };
  switch (format) {
    case 'sarif':
      result = await parseSARIF(meta, parsed as Record<string, unknown>, tsNs);
      break;
    case 'trivy':
      result = await parseTrivy(meta, parsed as Record<string, unknown>, tsNs);
      break;
    case 'semgrep':
      result = await parseSemgrep(meta, parsed as Record<string, unknown>, tsNs);
      break;
    case 'gitleaks':
      result = await parseGitleaks(meta, Array.isArray(parsed) ? parsed : [], tsNs);
      break;
    case 'checkov':
      result = await parseCheckov(meta, parsed, tsNs);
      break;
    case 'nuclei':
      result = await parseNuclei(meta, parsed, tsNs);
      break;
    case 'prowler':
      result = await parseProwler(meta, parsed, tsNs);
      break;
    default:
      throw new Error(
        `scans: unsupported scan format "${format}" (expected auto, sarif, trivy, semgrep, gitleaks, checkov, nuclei, or prowler)`
      );
  }

  const { run, findings } = result;
  run.format = format;
  run.scanner = normalizeScannerName(firstNonEmpty(run.scanner, meta.scanner, format));
  run.repo = normalizeRepoSlug(firstNonEmpty(meta.repo, run.repo));
  run.branch = firstNonEmpty(meta.branch, run.branch);
  run.commit_sha = firstNonEmpty(meta.commit_sha, run.commit_sha);
  run.pipeline_id = firstNonEmpty(meta.pipeline_id, run.pipeline_id);
  run.service = firstNonEmpty(meta.service, run.service);
  run.environment = firstNonEmpty(meta.environment, run.environment);
  run.target = firstNonEmpty(meta.target, run.target, 'repo');
  run.image_digest = firstNonEmpty(meta.image_digest, run.image_digest);
  if (!run.artifact_type) {
    run.artifact_type = run.image_digest ? 'container' : 'repo';
  }
  run.timestamp = tsNs;

  let critOrSecret = false;
  for (const f of findings) {
    f.scanner = run.scanner;
    f.repo = firstNonEmpty(f.repo, run.repo);
    f.branch = firstNonEmpty(f.branch, run.branch);
    f.commit_sha = firstNonEmpty(f.commit_sha, run.commit_sha);
    f.service = firstNonEmpty(f.service, run.service, inferMonorepoService(f.file_path));
    f.environment = firstNonEmpty(f.environment, run.environment);
    f.target = firstNonEmpty(f.target, run.target);
    f.image_digest = firstNonEmpty(f.image_digest, run.image_digest);
    if (!f.fingerprint) {
      const isContainer = Boolean(f.image_digest) || run.artifact_type === 'container';
      f.fingerprint = await buildFingerprint(
        f.scanner,
        f.category,
        f.rule_id,
        f.repo ?? '',
        f.branch ?? '',
        scopedTargetForFingerprint(f.repo ?? '', isContainer || !f.file_path, f.target ?? ''),
        f.file_path ?? '',
        f.package ?? '',
        f.cve ?? '',
        String(f.start_line ?? 0),
        String(f.end_line ?? 0)
      );
    }

    if (!f.code_snippet && envSnippets) {
      const byFp = envSnippets[f.fingerprint];
      if (byFp?.code_snippet) {
        f.code_snippet = byFp.code_snippet;
        f.snippet_start_line = byFp.snippet_start_line;
      } else if (f.file_path && (f.start_line ?? 0) > 0) {
        const locKey = `${f.file_path.replace(/\\/g, '/').replace(/^\.\//, '')}:${f.start_line}`;
        const byLoc = envSnippets[locKey];
        if (byLoc?.code_snippet) {
          f.code_snippet = byLoc.code_snippet;
          f.snippet_start_line = byLoc.snippet_start_line;
        }
      }
    }
    if (f.code_snippet) {
      f.code_snippet = redactCodeSnippet(f.code_snippet, 1024);
      if ((!f.snippet_start_line || f.snippet_start_line <= 0) && (f.start_line ?? 0) > 0) {
        f.snippet_start_line = f.start_line;
      }
    }

    if (f.severity === 'critical' || f.category === 'secret') {
      critOrSecret = true;
    }
  }

  run.gate_failed = meta.gate_failed !== undefined ? meta.gate_failed : critOrSecret;

  return {
    run,
    findings,
    reconcile,
    gate_failed_override: meta.gate_failed,
  };
}

// --- Persistence, Deduplication, Reconciliation & Queries ---

export function extractScanMetadataFromRequest(
  request: Request,
  formFields?: Record<string, string>
): ScanIngestMetadata {
  const url = new URL(request.url);
  const q = url.searchParams;
  const h = request.headers;
  const ff = formFields ?? {};

  const parseBool = (raw: string): boolean | undefined => {
    const s = raw.trim().toLowerCase();
    if (s === 'true' || s === '1' || s === 'yes') return true;
    if (s === 'false' || s === '0' || s === 'no') return false;
    return undefined;
  };

  return {
    format: firstNonEmpty(q.get('format'), h.get('X-Siembox-Format'), ff.format),
    scanner: firstNonEmpty(q.get('scanner'), h.get('X-Siembox-Scanner'), ff.scanner),
    repo: firstNonEmpty(q.get('repo'), h.get('X-Siembox-Repo'), ff.repo),
    branch: firstNonEmpty(q.get('branch'), h.get('X-Siembox-Branch'), ff.branch),
    commit_sha: firstNonEmpty(
      q.get('commit'),
      q.get('commit_sha'),
      h.get('X-Siembox-Commit'),
      ff.commit,
      ff.commit_sha
    ),
    pipeline_id: firstNonEmpty(q.get('pipeline_id'), h.get('X-Siembox-Pipeline'), ff.pipeline_id),
    service: firstNonEmpty(q.get('service'), h.get('X-Siembox-Service'), ff.service),
    environment: firstNonEmpty(
      q.get('env'),
      q.get('environment'),
      h.get('X-Siembox-Env'),
      ff.env,
      ff.environment
    ),
    target: firstNonEmpty(q.get('target'), h.get('X-Siembox-Target'), ff.target),
    image_digest: firstNonEmpty(
      q.get('image_digest'),
      h.get('X-Siembox-Image-Digest'),
      ff.image_digest
    ),
    reconcile: parseBool(
      firstNonEmpty(q.get('reconcile'), h.get('X-Siembox-Reconcile'), ff.reconcile)
    ),
    gate_failed: parseBool(
      firstNonEmpty(q.get('gate_failed'), h.get('X-Siembox-Gate-Failed'), ff.gate_failed)
    ),
  };
}

export async function ingestScanReport(
  sql: SqlAdapter,
  blobs: BlobStorage,
  tenantId: string,
  meta: ScanIngestMetadata,
  rawText: string,
  tsNsOverride?: number
): Promise<ScanUploadResponse> {
  const tsNs = tsNsOverride && tsNsOverride > 0 ? tsNsOverride : nowNs();
  const redactedRawText = redactRawScanPayload(rawText);
  const rawByteLen = new TextEncoder().encode(redactedRawText).byteLength;
  assertTenantQuota(sql, tenantId, rawByteLen, blobs);

  const parsed = await parseScanReport(meta, rawText, tsNs);
  const run = parsed.run;
  run.id = randomId();
  run.tenant_id = tenantId;
  run.timestamp = tsNs;

  // Store compressed redacted report payload in R2 (if bound) or DO SQLite blob_store fallback.
  await blobs.putCompressedBlob(tenantId, 'scans', run.id, redactedRawText);

  // Deduplicate incoming batch by fingerprint.
  const byFP = new Map<string, ScanFinding>();
  const order: string[] = [];
  for (const f of parsed.findings) {
    const fp = f.fingerprint.trim();
    if (!fp) continue;
    const existing = byFP.get(fp);
    if (existing) {
      if (severityRank(f.severity) > severityRank(existing.severity)) {
        existing.severity = f.severity;
      }
      existing.occurrences += 1;
      continue;
    }
    byFP.set(fp, { ...f, tenant_id: tenantId, fingerprint: fp, occurrences: f.occurrences || 1 });
    order.push(fp);
  }

  let newCount = 0;
  let resolvedCount = 0;
  let critCount = 0;
  let highCount = 0;
  let medCount = 0;
  let lowCount = 0;
  let secretCount = 0;

  for (const fp of order) {
    const inc = byFP.get(fp)!;
    inc.last_scan_id = run.id;
    inc.last_seen_ts = tsNs;
    inc.repo = firstNonEmpty(inc.repo, run.repo);
    inc.branch = firstNonEmpty(inc.branch, run.branch);
    inc.commit_sha = firstNonEmpty(inc.commit_sha, run.commit_sha);
    inc.service = firstNonEmpty(inc.service, run.service);
    inc.environment = firstNonEmpty(inc.environment, run.environment);
    inc.target = firstNonEmpty(inc.target, run.target);
    inc.image_digest = firstNonEmpty(inc.image_digest, run.image_digest);
    inc.severity = normalizeSeverity(inc.severity);

    const rows = sql.exec<{
      id: string;
      status: string;
      occurrences: number;
      first_seen_ts: number;
      service: string;
      fixed_version: string;
      code_snippet: string;
      snippet_start_line: number;
      endpoint_url: string;
      resource_id: string;
      remediation: string;
    }>(
      `SELECT id, status, occurrences, first_seen_ts, service, fixed_version,
              code_snippet, snippet_start_line, endpoint_url, resource_id, remediation
       FROM scan_findings WHERE tenant_id = ? AND fingerprint = ?`,
      tenantId,
      fp
    );

    const attrsJson = inc.attrs ? JSON.stringify(inc.attrs) : '{}';
    const existing = rows[0];

    if (!existing) {
      inc.id = randomId();
      inc.first_seen_ts = tsNs;
      inc.status = inc.incoming_status || 'open';
      inc.resolved_at = inc.status === 'resolved' ? tsNs : 0;
      if (inc.status === 'open') newCount++;

      sql.exec(
        `INSERT INTO scan_findings (
          id, tenant_id, fingerprint, last_scan_id, scanner, category, rule_id,
          title, description, severity, status, cve, cwe, owasp, cvss_score,
          package, installed_version, fixed_version, purl, file_path, start_line, end_line,
          code_snippet, snippet_start_line, endpoint_url, resource_id, remediation,
          repo, branch, commit_sha, service, environment, target, image_digest,
          occurrences, first_seen_ts, last_seen_ts, resolved_at, attrs
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        inc.id,
        tenantId,
        inc.fingerprint,
        inc.last_scan_id,
        inc.scanner,
        inc.category,
        inc.rule_id,
        inc.title,
        inc.description ?? '',
        inc.severity,
        inc.status,
        inc.cve ?? '',
        inc.cwe ?? '',
        inc.owasp ?? '',
        inc.cvss_score ?? 0,
        inc.package ?? '',
        inc.installed_version ?? '',
        inc.fixed_version ?? '',
        inc.purl ?? '',
        inc.file_path ?? '',
        inc.start_line ?? 0,
        inc.end_line ?? 0,
        inc.code_snippet ?? '',
        inc.snippet_start_line ?? 0,
        inc.endpoint_url ?? '',
        inc.resource_id ?? '',
        inc.remediation ?? '',
        inc.repo ?? '',
        inc.branch ?? '',
        inc.commit_sha ?? '',
        inc.service ?? '',
        inc.environment ?? '',
        inc.target ?? '',
        inc.image_digest ?? '',
        inc.occurrences,
        inc.first_seen_ts,
        inc.last_seen_ts,
        inc.resolved_at ?? 0,
        attrsJson
      );
    } else {
      inc.id = existing.id;
      inc.first_seen_ts = asNum(existing.first_seen_ts);
      inc.occurrences = asNum(existing.occurrences) + inc.occurrences;
      if (!inc.service && existing.service) inc.service = existing.service;
      if (!inc.fixed_version && existing.fixed_version) inc.fixed_version = existing.fixed_version;
      if (!inc.code_snippet && existing.code_snippet) {
        inc.code_snippet = existing.code_snippet;
        inc.snippet_start_line = asNum(existing.snippet_start_line);
      }
      if (!inc.endpoint_url && existing.endpoint_url) inc.endpoint_url = existing.endpoint_url;
      if (!inc.resource_id && existing.resource_id) inc.resource_id = existing.resource_id;
      if (!inc.remediation && existing.remediation) inc.remediation = existing.remediation;

      const incStatus = (inc.incoming_status ?? '').trim().toLowerCase();
      if (incStatus === 'resolved') {
        inc.status = 'resolved';
        inc.resolved_at = tsNs;
        if (existing.status === 'open' || existing.status === 'triaging') {
          resolvedCount++;
        }
      } else if (incStatus === 'false_positive') {
        inc.status =
          existing.status === 'accepted_risk' ? existing.status : 'false_positive';
        inc.resolved_at = 0;
      } else if (existing.status === 'resolved') {
        inc.status = 'open';
        inc.resolved_at = 0;
        newCount++;
      } else if (existing.status === 'accepted_risk' || existing.status === 'false_positive') {
        inc.status = existing.status;
        inc.resolved_at = 0;
      } else if (existing.status === 'triaging') {
        inc.status = 'triaging';
        inc.resolved_at = 0;
      } else {
        inc.status = 'open';
        inc.resolved_at = 0;
      }

      sql.exec(
        `UPDATE scan_findings SET
          last_scan_id = ?, title = ?, description = ?, severity = ?, status = ?,
          cve = ?, cwe = ?, owasp = ?, cvss_score = ?,
          package = ?, installed_version = ?, fixed_version = ?, purl = ?,
          file_path = ?, start_line = ?, end_line = ?,
          code_snippet = ?, snippet_start_line = ?, endpoint_url = ?, resource_id = ?, remediation = ?,
          repo = ?, branch = ?, commit_sha = ?, service = ?, environment = ?,
          target = ?, image_digest = ?, occurrences = ?, last_seen_ts = ?, resolved_at = ?, attrs = ?
        WHERE tenant_id = ? AND id = ?`,
        inc.last_scan_id,
        inc.title,
        inc.description ?? '',
        inc.severity,
        inc.status,
        inc.cve ?? '',
        inc.cwe ?? '',
        inc.owasp ?? '',
        inc.cvss_score ?? 0,
        inc.package ?? '',
        inc.installed_version ?? '',
        inc.fixed_version ?? '',
        inc.purl ?? '',
        inc.file_path ?? '',
        inc.start_line ?? 0,
        inc.end_line ?? 0,
        inc.code_snippet ?? '',
        inc.snippet_start_line ?? 0,
        inc.endpoint_url ?? '',
        inc.resource_id ?? '',
        inc.remediation ?? '',
        inc.repo ?? '',
        inc.branch ?? '',
        inc.commit_sha ?? '',
        inc.service ?? '',
        inc.environment ?? '',
        inc.target ?? '',
        inc.image_digest ?? '',
        inc.occurrences,
        inc.last_seen_ts,
        inc.resolved_at ?? 0,
        attrsJson,
        tenantId,
        inc.id
      );
    }

    if (inc.status === 'open' || inc.status === 'triaging') {
      if (inc.severity === 'critical') critCount++;
      else if (inc.severity === 'high') highCount++;
      else if (inc.severity === 'medium') medCount++;
      else lowCount++;
      if (inc.category === 'secret') secretCount++;
    }
  }

  // Reconcile absent findings when reconcile=true
  if (parsed.reconcile && run.scanner && (run.repo || run.target)) {
    const existingOpen = run.repo
      ? sql.exec<{ id: string; fingerprint: string }>(
          `SELECT id, fingerprint FROM scan_findings
           WHERE tenant_id = ? AND repo = ? AND branch = ? AND scanner = ? AND target = ?
             AND status IN ('open', 'triaging')`,
          tenantId,
          run.repo,
          run.branch ?? '',
          run.scanner,
          run.target ?? ''
        )
      : sql.exec<{ id: string; fingerprint: string }>(
          `SELECT id, fingerprint FROM scan_findings
           WHERE tenant_id = ? AND repo = '' AND scanner = ? AND target = ? AND environment = ?
             AND status IN ('open', 'triaging')`,
          tenantId,
          run.scanner,
          run.target ?? '',
          run.environment ?? ''
        );

    for (const row of existingOpen) {
      if (!byFP.has(row.fingerprint)) {
        sql.exec(
          `UPDATE scan_findings SET status = 'resolved', resolved_at = ?, last_scan_id = ?
           WHERE tenant_id = ? AND id = ?`,
          tsNs,
          run.id,
          tenantId,
          row.id
        );
        resolvedCount++;
      }
    }
  }

  run.total_findings = order.length;
  run.new_findings = newCount;
  run.resolved_findings = resolvedCount;
  run.critical_count = critCount;
  run.high_count = highCount;
  run.medium_count = medCount;
  run.low_count = lowCount;
  run.secret_count = secretCount;
  run.gate_failed =
    parsed.gate_failed_override !== undefined
      ? parsed.gate_failed_override
      : critCount > 0 || secretCount > 0;

  sql.exec(
    `INSERT INTO scan_runs (
      id, tenant_id, timestamp, scanner, format, repo, branch, commit_sha,
      pipeline_id, service, environment, target, image_digest, artifact_type,
      total_findings, new_findings, resolved_findings,
      critical_count, high_count, medium_count, low_count, secret_count,
      gate_failed, attrs
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    run.id,
    tenantId,
    run.timestamp,
    run.scanner,
    run.format,
    run.repo ?? '',
    run.branch ?? '',
    run.commit_sha ?? '',
    run.pipeline_id ?? '',
    run.service ?? '',
    run.environment ?? '',
    run.target ?? '',
    run.image_digest ?? '',
    run.artifact_type ?? 'repo',
    run.total_findings,
    run.new_findings,
    run.resolved_findings,
    run.critical_count,
    run.high_count,
    run.medium_count,
    run.low_count,
    run.secret_count,
    run.gate_failed ? 1 : 0,
    run.attrs ? JSON.stringify(run.attrs) : '{}'
  );

  // Register repo -> service mapping hints without fabricating runtime_assets from static scans.
  if (run.repo && run.service) {
    sql.exec(
      `INSERT OR IGNORE INTO asset_mappings
        (id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at)
       VALUES (?, ?, 'repo', ?, 'service', ?, ?)`,
      randomId(),
      tenantId,
      run.repo,
      run.service,
      tsNs
    );
  }

  return {
    run,
    ingested_findings: order.length,
    new_findings: newCount,
    resolved_findings: resolvedCount,
    critical_count: critCount,
    high_count: highCount,
    medium_count: medCount,
    low_count: lowCount,
    secret_count: secretCount,
    gate_failed: run.gate_failed,
  };
}

export function rowToScanRun(r: Record<string, unknown>): ScanRun {
  return {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    timestamp: asNum(r.timestamp),
    scanner: asStr(r.scanner),
    format: asStr(r.format),
    repo: asStr(r.repo) || undefined,
    branch: asStr(r.branch) || undefined,
    commit_sha: asStr(r.commit_sha) || undefined,
    pipeline_id: asStr(r.pipeline_id) || undefined,
    service: asStr(r.service) || undefined,
    environment: asStr(r.environment) || undefined,
    target: asStr(r.target) || undefined,
    image_digest: asStr(r.image_digest) || undefined,
    artifact_type: asStr(r.artifact_type) || undefined,
    total_findings: asNum(r.total_findings),
    new_findings: asNum(r.new_findings),
    resolved_findings: asNum(r.resolved_findings),
    critical_count: asNum(r.critical_count),
    high_count: asNum(r.high_count),
    medium_count: asNum(r.medium_count),
    low_count: asNum(r.low_count),
    secret_count: asNum(r.secret_count),
    gate_failed: asNum(r.gate_failed) === 1,
    attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
  };
}

export function rowToScanFinding(r: Record<string, unknown>): ScanFinding {
  const f: ScanFinding = {
    id: asStr(r.id),
    tenant_id: asStr(r.tenant_id),
    fingerprint: asStr(r.fingerprint),
    last_scan_id: asStr(r.last_scan_id) || undefined,
    scanner: asStr(r.scanner),
    category: asStr(r.category),
    rule_id: asStr(r.rule_id),
    title: asStr(r.title),
    description: asStr(r.description) || undefined,
    severity: asStr(r.severity),
    status: asStr(r.status),
    cve: asStr(r.cve) || undefined,
    cwe: asStr(r.cwe) || undefined,
    owasp: asStr(r.owasp) || undefined,
    cvss_score: asNum(r.cvss_score) || undefined,
    package: asStr(r.package) || undefined,
    installed_version: asStr(r.installed_version) || undefined,
    fixed_version: asStr(r.fixed_version) || undefined,
    purl: asStr(r.purl) || undefined,
    file_path: asStr(r.file_path) || undefined,
    start_line: asNum(r.start_line) || undefined,
    end_line: asNum(r.end_line) || undefined,
    code_snippet: asStr(r.code_snippet) || undefined,
    snippet_start_line: asNum(r.snippet_start_line) || undefined,
    endpoint_url: asStr(r.endpoint_url) || undefined,
    resource_id: asStr(r.resource_id) || undefined,
    remediation: asStr(r.remediation) || undefined,
    repo: asStr(r.repo) || undefined,
    branch: asStr(r.branch) || undefined,
    commit_sha: asStr(r.commit_sha) || undefined,
    service: asStr(r.service) || undefined,
    environment: asStr(r.environment) || undefined,
    target: asStr(r.target) || undefined,
    image_digest: asStr(r.image_digest) || undefined,
    occurrences: asNum(r.occurrences, 1),
    first_seen_ts: asNum(r.first_seen_ts),
    last_seen_ts: asNum(r.last_seen_ts),
    resolved_at: asNum(r.resolved_at) || undefined,
    attrs: safeJsonParse<Record<string, string>>(r.attrs, {}),
  };
  return f;
}

export function matchAssetMapping(
  mappings: AssetMapping[],
  kind: string,
  value: string
): { target_asset_type: string; target_asset_id: string } | null {
  const valLow = value.trim().toLowerCase();
  if (!valLow) return null;
  for (const m of mappings) {
    if (m.match_kind.toLowerCase() !== kind.toLowerCase()) continue;
    const patLow = m.pattern.trim().toLowerCase();
    if (!patLow) continue;
    if (kind === 'cloud_arn_prefix') {
      if (valLow.startsWith(patLow)) {
        return { target_asset_type: m.target_asset_type, target_asset_id: m.target_asset_id };
      }
    } else if (valLow === patLow) {
      return { target_asset_type: m.target_asset_type, target_asset_id: m.target_asset_id };
    }
  }
  return null;
}

export function extractHostFromEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim().replace(/^[A-Z]+\s+/, '');
  if (!trimmed) return '';
  try {
    const withProto = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
    return new URL(withProto).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export interface RuntimeExposureIndex {
  activeServices: Set<string>;
  signalsByService: Map<string, number>;
  mappings: AssetMapping[];
  hostToService: Map<string, string>;
}

export function resolveFindingRuntimeTarget(
  finding: {
    service?: string;
    repo?: string;
    endpoint_url?: string;
    resource_id?: string;
  },
  index: RuntimeExposureIndex
): string {
  const explicit = (finding.service ?? '').trim().toLowerCase();
  if (explicit && index.activeServices.has(explicit)) return explicit;

  if (finding.endpoint_url) {
    const host = extractHostFromEndpoint(finding.endpoint_url);
    if (host) {
      const mDast = matchAssetMapping(index.mappings, 'dast_host', host);
      if (mDast && index.activeServices.has(mDast.target_asset_id.toLowerCase())) {
        return mDast.target_asset_id.toLowerCase();
      }
      const mWaf = matchAssetMapping(index.mappings, 'waf_host', host);
      if (mWaf && index.activeServices.has(mWaf.target_asset_id.toLowerCase())) {
        return mWaf.target_asset_id.toLowerCase();
      }
      const obsTarget = index.hostToService.get(host);
      if (obsTarget && index.activeServices.has(obsTarget)) return obsTarget;
    }
  }

  if (finding.resource_id) {
    const mArn = matchAssetMapping(index.mappings, 'cloud_arn_prefix', finding.resource_id);
    if (mArn && index.activeServices.has(mArn.target_asset_id.toLowerCase())) {
      return mArn.target_asset_id.toLowerCase();
    }
    const resLow = finding.resource_id.trim().toLowerCase();
    if (index.activeServices.has(resLow)) return resLow;
  }

  if (!explicit && finding.repo) {
    const mRepo = matchAssetMapping(index.mappings, 'repo', finding.repo);
    if (mRepo && index.activeServices.has(mRepo.target_asset_id.toLowerCase())) {
      return mRepo.target_asset_id.toLowerCase();
    }
  }

  return '';
}

export function buildRuntimeExposureIndex(
  sql: SqlAdapter,
  tenantId: string
): RuntimeExposureIndex {
  const activeServices = new Set<string>();
  const signalsByService = new Map<string, number>();
  const hostToService = new Map<string, string>();
  const recentCutoffNs = nowNs() - 7 * 86_400 * 1e9;

  for (const r of sql.exec<{ service: string }>(
    `SELECT DISTINCT service FROM logs
     WHERE tenant_id = ? AND timestamp >= ? AND service != '' AND service != 'ci-scanner' LIMIT 500`,
    tenantId,
    recentCutoffNs
  )) {
    activeServices.add(r.service.toLowerCase());
  }
  for (const r of sql.exec<{ service: string }>(
    `SELECT DISTINCT service FROM spans
     WHERE tenant_id = ? AND timestamp >= ? AND service != '' LIMIT 500`,
    tenantId,
    recentCutoffNs
  )) {
    activeServices.add(r.service.toLowerCase());
  }
  for (const r of sql.exec<{
    asset_type: string;
    asset_id: string;
    host: string;
    container_id: string;
    ecs_task_arn: string;
    internet_facing: number;
    observed_hosts: string;
    observed_egress: string;
    observed_tls_issuers: string;
    attrs: string;
  }>(
    `SELECT asset_type, asset_id, host, container_id, ecs_task_arn, internet_facing,
            observed_hosts, observed_egress, observed_tls_issuers, attrs
     FROM runtime_assets
     WHERE tenant_id = ? AND asset_type IN ('service', 'datastore') AND last_seen_ts >= ? LIMIT 500`,
    tenantId,
    recentCutoffNs
  )) {
    const k = r.asset_id.trim().toLowerCase();
    const attrs = safeJsonParse<Record<string, string>>(r.attrs, {});
    if (attrs.origin === 'scan') continue;
    const obsHosts = safeJsonParse<string[]>(r.observed_hosts, []);
    const obsEgress = safeJsonParse<unknown[]>(r.observed_egress, []);
    const obsTls = safeJsonParse<unknown[]>(r.observed_tls_issuers, []);
    const hasRuntimeEvidence =
      r.asset_type === 'datastore' ||
      Boolean(asStr(r.host).trim()) ||
      Boolean(asStr(r.container_id).trim()) ||
      Boolean(asStr(r.ecs_task_arn).trim()) ||
      asNum(r.internet_facing) === 1 ||
      obsHosts.length > 0 ||
      obsEgress.length > 0 ||
      obsTls.length > 0 ||
      attrs.origin === 'runtime';
    if (!hasRuntimeEvidence) continue;
    if (k) activeServices.add(k);
    if (r.asset_type === 'service') {
      for (const h of obsHosts) {
        const hl = h.trim().toLowerCase();
        if (hl) hostToService.set(hl, k);
      }
    }
  }
  const mappings: AssetMapping[] = sql
    .exec(
      `SELECT id, tenant_id, match_kind, pattern, target_asset_type, target_asset_id, created_at
       FROM asset_mappings WHERE tenant_id = ?`,
      tenantId
    )
    .map((r) => ({
      id: asStr(r.id),
      tenant_id: asStr(r.tenant_id),
      match_kind: asStr(r.match_kind),
      pattern: asStr(r.pattern),
      target_asset_type: asStr(r.target_asset_type),
      target_asset_id: asStr(r.target_asset_id),
      created_at: asNum(r.created_at),
    }));

  for (const r of sql.exec<{ entity_type: string; entity_id: string; attrs: string }>(
    `SELECT entity_type, entity_id, attrs FROM security_signals
     WHERE tenant_id = ? AND status != 'benign' AND timestamp >= ? LIMIT 500`,
    tenantId,
    recentCutoffNs
  )) {
    const attrs = safeJsonParse<Record<string, string>>(r.attrs, {});
    const svc = (attrs.service ?? '').trim().toLowerCase();
    if (svc && svc !== 'ci-scanner') {
      signalsByService.set(svc, (signalsByService.get(svc) ?? 0) + 1);
    }
    if (r.entity_type === 'service' && r.entity_id) {
      const k = r.entity_id.trim().toLowerCase();
      if (k !== 'ci-scanner') {
        signalsByService.set(k, (signalsByService.get(k) ?? 0) + 1);
      }
    }
  }
  return { activeServices, signalsByService, mappings, hostToService };
}

export function listScanRuns(
  sql: SqlAdapter,
  tenantId: string,
  opts: { repo?: string; scanner?: string; limit?: number }
): ScanRun[] {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  if (opts.repo && opts.repo !== 'all') {
    clauses.push('repo = ?');
    params.push(opts.repo);
  }
  if (opts.scanner && opts.scanner !== 'all') {
    clauses.push('scanner = ?');
    params.push(opts.scanner);
  }
  const limit = Math.min(Math.max(opts.limit ?? 50, 1), 1000);
  params.push(limit);
  return sql
    .exec(
      `SELECT * FROM scan_runs WHERE ${clauses.join(' AND ')} ORDER BY timestamp DESC LIMIT ?`,
      ...params
    )
    .map(rowToScanRun);
}

export function dedupeRepoFileScanFindings(sql: SqlAdapter): number {
  const groups = sql.exec<{
    tenant_id: string;
    repo: string;
    branch: string;
    scanner: string;
    category: string;
    rule_id: string;
    file_path: string;
    package: string;
    cve: string;
    start_line: number;
  }>(
    `SELECT tenant_id, repo, branch, scanner, category, rule_id, file_path, package, cve, start_line
     FROM scan_findings
     WHERE repo != '' AND file_path != '' AND status IN ('open', 'triaging')
     GROUP BY tenant_id, repo, branch, scanner, category, rule_id, file_path, package, cve, start_line
     HAVING COUNT(*) > 1`
  );
  if (groups.length === 0) return 0;

  let merged = 0;
  for (const g of groups) {
    const rows = sql.exec<{
      id: string;
      occurrences: number;
      first_seen_ts: number;
      last_seen_ts: number;
    }>(
      `SELECT id, occurrences, first_seen_ts, last_seen_ts
       FROM scan_findings
       WHERE tenant_id = ? AND repo = ? AND branch = ? AND scanner = ? AND category = ?
         AND rule_id = ? AND file_path = ? AND package = ? AND cve = ? AND start_line = ?
         AND status IN ('open', 'triaging')
       ORDER BY
         CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
         last_seen_ts DESC,
         id ASC`,
      g.tenant_id,
      g.repo,
      g.branch,
      g.scanner,
      g.category,
      g.rule_id,
      g.file_path,
      g.package,
      g.cve,
      asNum(g.start_line)
    );
    if (rows.length <= 1) continue;
    const keep = rows[0];
    let sumOcc = asNum(keep.occurrences, 1);
    let minFirst = asNum(keep.first_seen_ts);
    let maxLast = asNum(keep.last_seen_ts);
    for (let i = 1; i < rows.length; i++) {
      const r = rows[i];
      sumOcc += asNum(r.occurrences, 1);
      const first = asNum(r.first_seen_ts);
      const last = asNum(r.last_seen_ts);
      if (first > 0 && (minFirst === 0 || first < minFirst)) minFirst = first;
      if (last > maxLast) maxLast = last;
      sql.exec(`DELETE FROM scan_findings WHERE id = ?`, r.id);
      merged++;
    }
    sql.exec(
      `UPDATE scan_findings SET occurrences = ?, first_seen_ts = ?, last_seen_ts = ? WHERE id = ?`,
      sumOcc,
      minFirst,
      maxLast,
      keep.id
    );
  }
  return merged;
}

export function resolveDefaultBranches(
  sql: SqlAdapter,
  tenantId: string
): { defaultBranches: Record<string, string>; branches: string[] } {
  const byRepo = new Map<string, Map<string, number>>();
  const branchSet = new Set<string>();

  const collect = (rows: Array<{ repo: string; branch: string; ts: number }>) => {
    for (const r of rows) {
      const repo = asStr(r.repo).trim();
      const branch = asStr(r.branch).trim();
      const ts = asNum(r.ts);
      if (branch) branchSet.add(branch);
      if (!repo) continue;
      let bm = byRepo.get(repo);
      if (!bm) {
        bm = new Map<string, number>();
        byRepo.set(repo, bm);
      }
      const prev = bm.get(branch);
      if (prev === undefined || ts > prev) bm.set(branch, ts);
    }
  };

  collect(
    sql.exec<{ repo: string; branch: string; ts: number }>(
      `SELECT repo, branch, COALESCE(MAX(last_seen_ts), 0) AS ts FROM scan_findings WHERE tenant_id = ? GROUP BY repo, branch`,
      tenantId
    )
  );
  collect(
    sql.exec<{ repo: string; branch: string; ts: number }>(
      `SELECT repo, branch, COALESCE(MAX(timestamp), 0) AS ts FROM scan_runs WHERE tenant_id = ? GROUP BY repo, branch`,
      tenantId
    )
  );

  const defaultBranches: Record<string, string> = {};
  for (const [repo, bm] of byRepo.entries()) {
    if (bm.has('main')) {
      defaultBranches[repo] = 'main';
      continue;
    }
    if (bm.has('master')) {
      defaultBranches[repo] = 'master';
      continue;
    }
    let best = '';
    let bestTS = -1;
    for (const [br, ts] of bm.entries()) {
      if (!br) continue;
      if (!best || ts > bestTS || (ts === bestTS && br < best)) {
        best = br;
        bestTS = ts;
      }
    }
    defaultBranches[repo] = best;
  }

  const branches = Array.from(branchSet).sort((a, b) => {
    if (a === 'main') return -1;
    if (b === 'main') return 1;
    if (a === 'master') return -1;
    if (b === 'master') return 1;
    return a.localeCompare(b);
  });
  return { defaultBranches, branches };
}

function buildFindingFilterClauses(
  sql: SqlAdapter,
  tenantId: string,
  opts: {
    status?: string;
    severity?: string;
    scanner?: string;
    category?: string;
    repo?: string;
    branch?: string;
    service?: string;
    search?: string;
  }
): {
  clauses: string[];
  params: unknown[];
  postFilterDefaultBranches: Record<string, string> | null;
} {
  const clauses = ['tenant_id = ?'];
  const params: unknown[] = [tenantId];
  let postFilterDefaultBranches: Record<string, string> | null = null;

  if (opts.status && opts.status !== 'all') {
    if (opts.status === 'active') {
      clauses.push(`status IN ('open', 'triaging')`);
    } else {
      clauses.push('status = ?');
      params.push(opts.status);
    }
  }
  if (opts.severity && opts.severity !== 'all') {
    clauses.push('severity = ?');
    params.push(opts.severity.toLowerCase());
  }
  if (opts.scanner && opts.scanner !== 'all') {
    clauses.push('scanner = ?');
    params.push(opts.scanner.toLowerCase());
  }
  if (opts.category && opts.category !== 'all') {
    clauses.push('category = ?');
    params.push(opts.category.toLowerCase());
  }
  if (opts.repo && opts.repo !== 'all') {
    clauses.push('repo = ?');
    params.push(opts.repo);
  }
  const br = (opts.branch ?? '').trim();
  if (br.toLowerCase() === 'default') {
    const { defaultBranches } = resolveDefaultBranches(sql, tenantId);
    const entries = Object.entries(defaultBranches);
    if (entries.length > 0 && entries.length <= 25) {
      const orParts = [`repo = ''`];
      for (const [r, b] of entries) {
        orParts.push('(repo = ? AND branch = ?)');
        params.push(r, b);
      }
      clauses.push(`(${orParts.join(' OR ')})`);
    } else if (entries.length > 25) {
      postFilterDefaultBranches = defaultBranches;
    }
  } else if (br && br.toLowerCase() !== 'all') {
    clauses.push('branch = ?');
    params.push(br);
  }
  if (opts.service && opts.service !== 'all') {
    clauses.push('LOWER(service) = LOWER(?)');
    params.push(opts.service);
  }
  if (opts.search?.trim()) {
    const q = `%${opts.search.trim().toLowerCase()}%`;
    clauses.push(
      `(LOWER(title) LIKE ? OR LOWER(rule_id) LIKE ? OR LOWER(file_path) LIKE ? OR LOWER(cve) LIKE ? OR LOWER(package) LIKE ?)`
    );
    params.push(q, q, q, q, q);
  }
  return { clauses, params, postFilterDefaultBranches };
}

export function countScanFindings(
  sql: SqlAdapter,
  tenantId: string,
  opts: {
    status?: string;
    severity?: string;
    scanner?: string;
    category?: string;
    repo?: string;
    branch?: string;
    service?: string;
    search?: string;
  }
): number {
  const { clauses, params, postFilterDefaultBranches } = buildFindingFilterClauses(
    sql,
    tenantId,
    opts
  );
  if (!postFilterDefaultBranches) {
    const row = sql.exec<{ c: number }>(
      `SELECT COUNT(*) AS c FROM scan_findings WHERE ${clauses.join(' AND ')}`,
      ...params
    )[0];
    return asNum(row?.c);
  }
  const rows = sql.exec<{ repo: string; branch: string }>(
    `SELECT repo, branch FROM scan_findings WHERE ${clauses.join(' AND ')}`,
    ...params
  );
  let cnt = 0;
  for (const r of rows) {
    if (!r.repo || postFilterDefaultBranches[r.repo] === r.branch) cnt++;
  }
  return cnt;
}

export function listScanFindings(
  sql: SqlAdapter,
  tenantId: string,
  opts: {
    status?: string;
    severity?: string;
    scanner?: string;
    category?: string;
    repo?: string;
    branch?: string;
    service?: string;
    search?: string;
    offset?: number;
    limit?: number;
  }
): ScanFinding[] {
  const { clauses, params, postFilterDefaultBranches } = buildFindingFilterClauses(
    sql,
    tenantId,
    opts
  );
  const limit = Math.min(Math.max(opts.limit ?? 200, 1), 3000);
  const offset = Math.max(opts.offset ?? 0, 0);

  let findings: ScanFinding[];
  if (!postFilterDefaultBranches) {
    findings = sql
      .exec(
        `SELECT * FROM scan_findings WHERE ${clauses.join(' AND ')}
         ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
                  last_seen_ts DESC
         LIMIT ? OFFSET ?`,
        ...params,
        limit,
        offset
      )
      .map(rowToScanFinding);
  } else {
    const all = sql
      .exec(
        `SELECT * FROM scan_findings WHERE ${clauses.join(' AND ')}
         ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
                  last_seen_ts DESC
         LIMIT 5000`,
        ...params
      )
      .map(rowToScanFinding)
      .filter((f) => !f.repo || postFilterDefaultBranches[f.repo] === f.branch);
    findings = all.slice(offset, offset + limit);
  }

  const exposureIndex = buildRuntimeExposureIndex(sql, tenantId);
  for (const f of findings) {
    const resolved = resolveFindingRuntimeTarget(f, exposureIndex);
    if (resolved) {
      f.runtime_exposed = true;
      f.runtime_signal_count = exposureIndex.signalsByService.get(resolved) ?? 0;
    }
  }
  return findings;
}

export function getScanSummary(
  sql: SqlAdapter,
  tenantId: string,
  branchScope = 'default'
): ScanSummaryResponse {
  const cleanScope = (branchScope ?? '').trim();
  const scope =
    !cleanScope || cleanScope.toLowerCase() === 'default'
      ? 'default'
      : cleanScope.toLowerCase() === 'all'
        ? 'all'
        : cleanScope;

  const { defaultBranches, branches } = resolveDefaultBranches(sql, tenantId);
  const all = sql.exec(
    `SELECT status, severity, category, scanner, fixed_version, repo, branch, service, endpoint_url, resource_id
     FROM scan_findings WHERE tenant_id = ?`,
    tenantId
  );
  const exposureIndex = buildRuntimeExposureIndex(sql, tenantId);

  let openFindings = 0;
  let critOpen = 0;
  let highOpen = 0;
  let medOpen = 0;
  let lowOpen = 0;
  let secretsOpen = 0;
  let fixableOpen = 0;
  let resolvedTotal = 0;
  let runtimeExposedCount = 0;
  const repos = new Set<string>();
  const byScanner: Record<string, number> = {};
  const byCategory: Record<string, number> = {};

  for (const r of all) {
    const repo = asStr(r.repo).trim();
    const branch = asStr(r.branch).trim();
    if (repo) repos.add(repo);

    if (scope === 'default') {
      if (repo && defaultBranches[repo] !== branch) continue;
    } else if (scope !== 'all') {
      if (branch !== scope) continue;
    }

    const status = asStr(r.status);
    if (status === 'resolved') {
      resolvedTotal++;
      continue;
    }
    if (status !== 'open' && status !== 'triaging') continue;

    openFindings++;
    const sev = asStr(r.severity).toLowerCase();
    if (sev === 'critical') critOpen++;
    else if (sev === 'high') highOpen++;
    else if (sev === 'medium') medOpen++;
    else lowOpen++;

    const cat = asStr(r.category).toLowerCase();
    if (cat === 'secret') secretsOpen++;
    if (asStr(r.fixed_version).trim()) fixableOpen++;
    const scanner = asStr(r.scanner).toLowerCase();
    if (scanner) byScanner[scanner] = (byScanner[scanner] ?? 0) + 1;
    if (cat) byCategory[cat] = (byCategory[cat] ?? 0) + 1;

    const resolvedTarget = resolveFindingRuntimeTarget(
      {
        service: asStr(r.service),
        repo,
        endpoint_url: asStr(r.endpoint_url),
        resource_id: asStr(r.resource_id),
      },
      exposureIndex
    );
    if (resolvedTarget) runtimeExposedCount++;
  }

  for (const r of Object.keys(defaultBranches)) {
    repos.add(r);
  }

  return {
    tenant_id: tenantId,
    branch_scope: scope,
    branches,
    default_branches: defaultBranches,
    open_findings: openFindings,
    critical_open: critOpen,
    high_open: highOpen,
    medium_open: medOpen,
    low_open: lowOpen,
    secrets_open: secretsOpen,
    fixable_open: fixableOpen,
    resolved_total: resolvedTotal,
    repos_monitored: repos.size,
    runtime_exposed_count: runtimeExposedCount,
    by_scanner: byScanner,
    by_category: byCategory,
    recent_runs: listScanRuns(sql, tenantId, { limit: 15 }),
  };
}

export function updateScanFindingStatus(
  sql: SqlAdapter,
  tenantId: string,
  findingId: string,
  statusRaw: string
): boolean {
  const status = statusRaw.trim().toLowerCase();
  if (!['open', 'triaging', 'resolved', 'accepted_risk', 'false_positive'].includes(status)) {
    throw new Error(
      `invalid finding status "${statusRaw}" (expected open, triaging, resolved, accepted_risk, or false_positive)`
    );
  }
  const existing = sql.exec<{ id: string }>(
    `SELECT id FROM scan_findings WHERE tenant_id = ? AND id = ?`,
    tenantId,
    findingId
  );
  if (existing.length === 0) return false;
  const resolvedAt = status === 'resolved' ? nowNs() : 0;
  sql.exec(
    `UPDATE scan_findings SET status = ?, resolved_at = ? WHERE tenant_id = ? AND id = ?`,
    status,
    resolvedAt,
    tenantId,
    findingId
  );
  return true;
}
