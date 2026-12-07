import type { AuditLogEntry } from './types';

export const GENESIS_AUDIT_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

export const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_HASH = 'SHA-256';
const PBKDF2_KEY_BITS = 256;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

export function randomHex(byteLen: number): string {
  return toHex(randomBytes(byteLen));
}

export function randomId(): string {
  return crypto.randomUUID();
}

export function randomToken(prefix: string, byteLen = 24): string {
  return `${prefix}${randomHex(byteLen)}`;
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  return constantTimeEqualBytes(encoder.encode(a), encoder.encode(b));
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return toHex(await sha256Bytes(input));
}

// --- Password Hashing: Web Crypto PBKDF2-SHA256 (100,000 iterations) ---

export async function hashPasswordPBKDF2(password: string): Promise<string> {
  if (password.length < 8) {
    throw new Error('password must be at least 8 characters');
  }
  const salt = randomBytes(16);
  const derived = await derivePBKDF2(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${toBase64(salt)}$${toBase64(derived)}`;
}

export async function verifyPasswordPBKDF2(password: string, stored: string): Promise<boolean> {
  if (!password || !stored) return false;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') {
    return false;
  }
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > PBKDF2_ITERATIONS) {
    return false;
  }
  try {
    const salt = fromBase64(parts[2]);
    const expected = fromBase64(parts[3]);
    const actual = await derivePBKDF2(password, salt, iterations);
    return constantTimeEqualBytes(actual, expected);
  } catch {
    return false;
  }
}

const DUMMY_PBKDF2_SALT = new Uint8Array(16).fill(0x5a);

/** Run full-cost PBKDF2 derivation on missing/disabled users to prevent timing enumeration. */
export async function dummyVerifyPBKDF2(password: string): Promise<void> {
  await derivePBKDF2(password || 'dummy-password', DUMMY_PBKDF2_SALT, PBKDF2_ITERATIONS);
}

/** Compute HMAC-SHA256 webhook signature in "sha256=<hex>" format. */
export async function computeWebhookSignature(secret: string, body: string): Promise<string> {
  const keyBytes = encoder.encode(secret);
  const keyCopy = new Uint8Array(keyBytes.byteLength);
  keyCopy.set(keyBytes);
  const key = await crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(body));
  return `sha256=${toHex(new Uint8Array(sig))}`;
}

async function derivePBKDF2(
  password: string,
  salt: Uint8Array,
  iterations: number
): Promise<Uint8Array> {
  const pwBytes = encoder.encode(password);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    pwBytes,
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const saltCopy = new Uint8Array(salt.byteLength);
  saltCopy.set(salt);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltCopy.buffer,
      iterations,
      hash: PBKDF2_HASH,
    },
    keyMaterial,
    PBKDF2_KEY_BITS
  );
  return new Uint8Array(bits);
}

// --- AES-256-GCM Secret Vault (enc:v1:<ivB64>:<ctB64>) ---

export class SecretVault {
  private keyPromise: Promise<CryptoKey>;

  constructor(keyMaterial: string, opts?: { isFallback?: boolean }) {
    const trimmed = keyMaterial.trim();
    const usingFallback = Boolean(opts?.isFallback) || !trimmed;
    if (usingFallback) {
      console.warn(
        JSON.stringify({
          level: 'warn',
          component: 'SecretVault',
          msg: 'SIEMBOX_ENCRYPTION_KEY is not configured; using fallback encryption key',
        })
      );
    }
    const material = trimmed || 'siembox-dev-fallback-vault-key';
    this.keyPromise = sha256Bytes(material).then((raw) => {
      const copy = new Uint8Array(raw.byteLength);
      copy.set(raw);
      return crypto.subtle.importKey(
        'raw',
        copy.buffer,
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );
    });
  }

  async encrypt(plaintext: string): Promise<string> {
    if (!plaintext) return '';
    const key = await this.keyPromise;
    const iv = randomBytes(12);
    const data = encoder.encode(plaintext);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
      key,
      data
    );
    return `enc:v1:${toBase64(iv)}:${toBase64(new Uint8Array(ct))}`;
  }

  async decrypt(ciphertext: string): Promise<string> {
    if (!ciphertext) return '';
    if (!ciphertext.startsWith('enc:v1:')) {
      return ciphertext;
    }
    const rest = ciphertext.slice('enc:v1:'.length);
    const colon = rest.indexOf(':');
    if (colon <= 0) {
      throw new Error('vault: malformed encrypted payload');
    }
    const iv = fromBase64(rest.slice(0, colon));
    const ct = fromBase64(rest.slice(colon + 1));
    const key = await this.keyPromise;
    const ivCopy = new Uint8Array(iv.byteLength);
    ivCopy.set(iv);
    const ctCopy = new Uint8Array(ct.byteLength);
    ctCopy.set(ct);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivCopy.buffer },
      key,
      ctCopy.buffer
    );
    return decoder.decode(pt);
  }

  async encryptJSON(obj: Record<string, string>): Promise<string> {
    const entries = Object.entries(obj).filter(([, v]) => v !== '');
    if (entries.length === 0) return '';
    return this.encrypt(JSON.stringify(Object.fromEntries(entries)));
  }

  async decryptJSON(ciphertext: string): Promise<Record<string, string>> {
    if (!ciphertext) return {};
    let raw: string;
    try {
      raw = await this.decrypt(ciphertext);
    } catch (e) {
      throw new Error(`vault: decryption failed: ${(e as Error).message}`);
    }
    if (!raw) return {};
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch (e) {
      throw new Error(`vault: decrypted payload is not valid JSON: ${(e as Error).message}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('vault: decrypted payload must be a JSON object');
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string') out[k] = v;
    }
    return out;
  }
}

// --- Audit Secret Scrubbing & SHA-256 Hash Chaining ---

const RE_QUERY_TOKEN =
  /([?&](?:token|api_key|apikey|access_token|secret|password|key)=)([^&\s"'`]+)/gi;
const RE_SIEMBOX_TOKEN = /\bsbx_[a-z0-9]{2,12}_[A-Za-z0-9_-]{6,}\b/gi;
const RE_CLOUD_TOKEN =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g;
const RE_BEARER_TOKEN = /\b(Bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)/gi;
const RE_SLACK_HOOK =
  /(https?:\/\/hooks\.slack\.com\/services\/[^/\s"']+\/[^/\s"']+\/)([^/\s"'?]+)/g;
const RE_DISCORD_HOOK =
  /(https?:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/[^/\s"']+\/)([^/\s"'?]+)/g;

const SENSITIVE_AUDIT_KEYS = new Set([
  'password',
  'password_hash',
  'secret',
  'secret_key',
  'secret_access_key',
  'secret_enc',
  'access_key',
  'access_key_id',
  'session_token',
  'token',
  'api_key',
  'plain_key',
  'key_hash',
  'authorization',
  'confirm_token',
  'r2_secret_key',
  'r2_access_key',
  's3_secret_key',
  's3_access_key',
  's3_session_token',
  'encryption_key',
  'webhook_secret',
]);

function isSensitiveAuditKey(key: string): boolean {
  const low = key.trim().toLowerCase();
  if (SENSITIVE_AUDIT_KEYS.has(low)) return true;
  return (
    low.includes('password') ||
    low.includes('secret') ||
    low.includes('access_key') ||
    low.endsWith('_token') ||
    low.endsWith('_api_key')
  );
}

export function scrubAuditString(raw: string): string {
  if (!raw) return '';
  return raw
    .replace(RE_QUERY_TOKEN, '$1[REDACTED]')
    .replace(RE_SIEMBOX_TOKEN, '[REDACTED]')
    .replace(RE_CLOUD_TOKEN, '[REDACTED]')
    .replace(RE_BEARER_TOKEN, '$1[REDACTED]')
    .replace(RE_SLACK_HOOK, '$1[REDACTED]')
    .replace(RE_DISCORD_HOOK, '$1[REDACTED]');
}

function scrubJSONValue(v: unknown): unknown {
  if (typeof v === 'string') return scrubAuditString(v);
  if (Array.isArray(v)) return v.map(scrubJSONValue);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, item] of Object.entries(v as Record<string, unknown>)) {
      if (isSensitiveAuditKey(k)) {
        if (typeof item === 'string' && item === '') {
          out[k] = '';
        } else if (item !== null && item !== undefined) {
          out[k] = '[REDACTED]';
        } else {
          out[k] = null;
        }
        continue;
      }
      out[k] = scrubJSONValue(item);
    }
    return out;
  }
  return v;
}

export function scrubAuditJSON(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    return JSON.stringify(scrubJSONValue(parsed));
  } catch {
    return scrubAuditString(trimmed);
  }
}

export async function computeAuditHash(e: {
  prev_hash: string;
  seq: number;
  timestamp: number;
  actor_type: string;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  status: string;
  before_json?: string;
  after_json?: string;
}): Promise<string> {
  const payload = [
    e.prev_hash,
    String(e.seq),
    String(e.timestamp),
    e.actor_type,
    e.actor_id,
    e.action,
    e.resource_type,
    e.resource_id,
    e.status,
    e.before_json ?? '',
    e.after_json ?? '',
  ].join('\0');
  return sha256Hex(payload);
}

export async function verifyAuditEntries(
  entriesAsc: AuditLogEntry[]
): Promise<{ valid: boolean; checked_entries: number; broken_at_seq: number; reason?: string }> {
  let expectedSeq = 1;
  let expectedPrev = GENESIS_AUDIT_HASH;
  let checked = 0;

  for (const rec of entriesAsc) {
    checked++;
    if (rec.seq !== expectedSeq) {
      return {
        valid: false,
        checked_entries: checked,
        broken_at_seq: expectedSeq,
        reason: `sequence gap or reorder: expected seq ${expectedSeq}, got ${rec.seq}`,
      };
    }
    if (rec.prev_hash !== expectedPrev) {
      return {
        valid: false,
        checked_entries: checked,
        broken_at_seq: rec.seq,
        reason: 'prev_hash link mismatch',
      };
    }
    const wantHash = await computeAuditHash(rec);
    if (rec.entry_hash !== wantHash) {
      return {
        valid: false,
        checked_entries: checked,
        broken_at_seq: rec.seq,
        reason: 'entry_hash tamper detected',
      };
    }
    expectedSeq++;
    expectedPrev = rec.entry_hash;
  }

  return {
    valid: true,
    checked_entries: checked,
    broken_at_seq: 0,
  };
}
