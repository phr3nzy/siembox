import { describe, expect, it } from 'vitest';
import {
  computeAuditHash,
  GENESIS_AUDIT_HASH,
  hashPasswordPBKDF2,
  PBKDF2_ITERATIONS,
  scrubAuditJSON,
  scrubAuditString,
  SecretVault,
  verifyAuditEntries,
  verifyPasswordPBKDF2,
} from '../src/crypto';
import { BlobStorage, compressGzip, decompressGzip } from '../src/storage';
import { initWorkspaceSchema } from '../src/workspace-core';
import { createMockR2Bucket, createNodeSqlAdapter } from './helpers';

describe('crypto & audit chain', () => {
  it('hashes and verifies passwords with 100k PBKDF2-SHA256', async () => {
    const hash = await hashPasswordPBKDF2('SuperSecretPass!99');
    expect(hash.startsWith(`pbkdf2_sha256$${PBKDF2_ITERATIONS}$`)).toBe(true);
    expect(await verifyPasswordPBKDF2('SuperSecretPass!99', hash)).toBe(true);
    expect(await verifyPasswordPBKDF2('WrongPassword!99', hash)).toBe(false);
    await expect(hashPasswordPBKDF2('short')).rejects.toThrow(/at least 8/);
  });

  it('encrypts and decrypts secrets using AES-256-GCM enc:v1 format', async () => {
    const vault = new SecretVault('master-secret-key');
    const ct = await vault.encrypt('ghp_1234567890abcdefghij1234567890');
    expect(ct.startsWith('enc:v1:')).toBe(true);
    expect(await vault.decrypt(ct)).toBe('ghp_1234567890abcdefghij1234567890');

    // Different key cannot decrypt
    const other = new SecretVault('different-key');
    await expect(other.decrypt(ct)).rejects.toThrow();
  });

  it('scrubs tokens and sensitive JSON fields before audit hashing', () => {
    const raw =
      'GET /api/v1/tail?token=sbx_adm_secretvalue12345678 ghp_1234567890123456789012 glpat-abcdef1234567890 AKIAIOSFODNN7EXAMPLE';
    const scrubbed = scrubAuditString(raw);
    expect(scrubbed).not.toContain('sbx_adm_secretvalue12345678');
    expect(scrubbed).not.toContain('ghp_1234567890123456789012');
    expect(scrubbed).not.toContain('glpat-abcdef1234567890');
    expect(scrubbed).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(scrubbed).toContain('[REDACTED]');

    const scrubbedJson = scrubAuditJSON(
      JSON.stringify({
        name: 'gh',
        api_key: 'sbx_ing_secret99999999',
        nested: { s3_secret_key: 'top-secret', note: 'https://x.test?token=mysecret' },
      })
    );
    expect(scrubbedJson).not.toContain('sbx_ing_secret99999999');
    expect(scrubbedJson).not.toContain('top-secret');
    expect(scrubbedJson).not.toContain('mysecret');
  });

  it('detects tampering in SHA-256 hash-chained audit entries', async () => {
    const e1Base = {
      id: '1',
      tenant_id: 'default',
      seq: 1,
      timestamp: 1700000000000000,
      actor_type: 'user',
      actor_id: 'u1',
      actor_name: 'owner@test',
      role: 'owner',
      action: 'auth.login',
      resource_type: 'session',
      resource_id: 'u1',
      status: 'ok',
      before_json: '',
      after_json: '{}',
      prev_hash: GENESIS_AUDIT_HASH,
    };
    const e1 = { ...e1Base, entry_hash: await computeAuditHash(e1Base) };
    const e2Base = { ...e1Base, id: '2', seq: 2, action: 'user.create', prev_hash: e1.entry_hash };
    const e2 = { ...e2Base, entry_hash: await computeAuditHash(e2Base) };

    const ok = await verifyAuditEntries([e1, e2]);
    expect(ok).toEqual({ valid: true, checked_entries: 2, broken_at_seq: 0 });

    const tampered = { ...e2, action: 'tampered.action' };
    const bad = await verifyAuditEntries([e1, tampered]);
    expect(bad.valid).toBe(false);
    expect(bad.broken_at_seq).toBe(2);
    expect(bad.reason).toContain('tamper');
  });
});

describe('pluggable BlobStorage (DO SQLite fallback & R2 binding)', () => {
  it('stores and retrieves gzipped blobs in DO SQLite when R2 is unbound', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const storage = new BlobStorage(sql, undefined);
    expect(storage.activeBackend).toBe('local');
    expect(storage.isR2Bound).toBe(false);

    const payload = JSON.stringify({ findings: Array.from({ length: 50 }, (_, i) => ({ id: i })) });
    const putRes = await storage.putCompressedBlob('default', 'scans', 'run-1', payload);
    expect(putRes.backend).toBe('local');
    expect(putRes.stored_bytes).toBeLessThan(putRes.raw_bytes);

    const roundtrip = await storage.getBlobText('default', 'scans', 'run-1');
    expect(roundtrip).toBe(payload);
    expect(storage.stats('default').blob_count).toBe(1);
  });

  it('uses R2 bucket seamlessly when bound without storing duplicate data bytes in SQLite', async () => {
    const { sql } = createNodeSqlAdapter();
    initWorkspaceSchema(sql);
    const { bucket, store } = createMockR2Bucket();
    const storage = new BlobStorage(sql, bucket);
    expect(storage.activeBackend).toBe('r2');
    expect(storage.isR2Bound).toBe(true);

    const payload = JSON.stringify({ hello: 'cloudflare-r2', repeat: 'x'.repeat(500) });
    const putRes = await storage.putCompressedBlob('default', 'scans', 'run-r2', payload);
    expect(putRes.backend).toBe('r2');
    expect(store.has('default/scans/run-r2.json.gz')).toBe(true);

    const fetched = await storage.getBlobText('default', 'scans', 'run-r2');
    expect(fetched).toBe(payload);
  });

  it('enforces bounded gzip decompression limit against decompression bombs', async () => {
    const big = new Uint8Array(64 * 1024);
    const gz = await compressGzip(big);
    await expect(decompressGzip(gz, 1024)).rejects.toThrow(/exceeds/);
  });
});
