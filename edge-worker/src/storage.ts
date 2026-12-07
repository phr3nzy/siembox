import { asNum, asStr, nowNs, type SqlAdapter } from './types';

export const MAX_INGEST_BYTES = 16 * 1024 * 1024; // 16 MiB cap (prevents gzip bomb OOM)
export const MAX_SQLITE_BLOB_BYTES = 8 * 1024 * 1024; // 8 MiB DO SQLite BLOB ceiling
const R2_DELETE_BATCH_SIZE = 1000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function isGzipMagic(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

export async function readStreamBounded(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('payload exceeds limit');
        throw new Error(`payload exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB limit`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

export async function compressGzip(input: Uint8Array | string): Promise<Uint8Array> {
  const raw = typeof input === 'string' ? encoder.encode(input) : input;
  const cs = new CompressionStream('gzip');
  const writer = cs.writable.getWriter();
  const writeDone = (async () => {
    await writer.write(raw as unknown as BufferSource);
    await writer.close();
  })();
  const [compressed] = await Promise.all([
    readStreamBounded(cs.readable, MAX_INGEST_BYTES),
    writeDone,
  ]);
  return compressed;
}

export async function decompressGzip(
  input: Uint8Array,
  maxBytes = MAX_INGEST_BYTES
): Promise<Uint8Array> {
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  const writeDone = (async () => {
    try {
      await writer.write(input as unknown as BufferSource);
      await writer.close();
    } catch {
      // Reader handles stream errors cleanly
    }
  })();
  const [decompressed] = await Promise.all([
    readStreamBounded(ds.readable, maxBytes),
    writeDone,
  ]);
  return decompressed;
}

export async function readRequestBodyBytes(
  request: Request,
  maxBytes = MAX_INGEST_BYTES
): Promise<Uint8Array> {
  if (!request.body) return new Uint8Array(0);
  const wire = await readStreamBounded(request.body, maxBytes);
  if (wire.byteLength === 0) return wire;

  const ce = (request.headers.get('Content-Encoding') ?? '').toLowerCase().trim();
  if (ce === 'gzip' || ce === 'x-gzip' || (ce === '' && isGzipMagic(wire))) {
    return decompressGzip(wire, maxBytes);
  }
  if (ce !== '' && ce !== 'identity') {
    throw new Error(`unsupported Content-Encoding: ${ce}`);
  }
  return wire;
}

export interface BlobStats {
  backend: 'r2' | 'local';
  r2_bound: boolean;
  blob_count: number;
  raw_bytes: number;
  stored_bytes: number;
}

export class BlobStorage {
  private readonly sql: SqlAdapter;
  private readonly r2?: R2Bucket;

  constructor(sql: SqlAdapter, r2?: R2Bucket) {
    this.sql = sql;
    this.r2 = r2;
  }

  get activeBackend(): 'r2' | 'local' {
    return this.r2 ? 'r2' : 'local';
  }

  get isR2Bound(): boolean {
    return Boolean(this.r2);
  }

  objectKey(tenantId: string, kind: string, id: string): string {
    const cleanTenant = tenantId.replace(/[^a-zA-Z0-9._-]/g, '_');
    const cleanKind = kind.replace(/[^a-zA-Z0-9._-]/g, '_');
    const cleanId = id.replace(/[^a-zA-Z0-9._-]/g, '_');
    return `${cleanTenant}/${cleanKind}/${cleanId}.json.gz`;
  }

  async putCompressedBlob(
    tenantId: string,
    kind: string,
    id: string,
    payload: string | Uint8Array
  ): Promise<{ key: string; backend: 'r2' | 'local'; raw_bytes: number; stored_bytes: number }> {
    const raw = typeof payload === 'string' ? encoder.encode(payload) : payload;
    const compressed = await compressGzip(raw);
    const key = this.objectKey(tenantId, kind, id);
    const createdAt = nowNs();

    if (this.r2) {
      await this.r2.put(key, compressed, {
        httpMetadata: {
          contentType: 'application/json',
          contentEncoding: 'gzip',
        },
        customMetadata: {
          tenant_id: tenantId,
          kind,
          raw_bytes: String(raw.byteLength),
        },
      });
      // Record lightweight metadata index in DO SQLite (empty data blob) for fast quota & cleanup accounting.
      this.sql.exec(
        `INSERT OR REPLACE INTO blob_store
          (key, tenant_id, kind, backend, content_encoding, raw_bytes, stored_bytes, data, created_at)
         VALUES (?, ?, ?, 'r2', 'gzip', ?, ?, NULL, ?)`,
        key,
        tenantId,
        kind,
        raw.byteLength,
        compressed.byteLength,
        createdAt
      );
      return {
        key,
        backend: 'r2',
        raw_bytes: raw.byteLength,
        stored_bytes: compressed.byteLength,
      };
    }

    if (compressed.byteLength > MAX_SQLITE_BLOB_BYTES) {
      throw new Error(
        `storage: compressed blob (${compressed.byteLength} bytes) exceeds DO SQLite 8 MiB BLOB limit`
      );
    }

    this.sql.exec(
      `INSERT OR REPLACE INTO blob_store
        (key, tenant_id, kind, backend, content_encoding, raw_bytes, stored_bytes, data, created_at)
       VALUES (?, ?, ?, 'local', 'gzip', ?, ?, ?, ?)`,
      key,
      tenantId,
      kind,
      raw.byteLength,
      compressed.byteLength,
      compressed,
      createdAt
    );
    return {
      key,
      backend: 'local',
      raw_bytes: raw.byteLength,
      stored_bytes: compressed.byteLength,
    };
  }

  async getBlobText(tenantId: string, kind: string, id: string): Promise<string | null> {
    const key = this.objectKey(tenantId, kind, id);
    if (this.r2) {
      const obj = await this.r2.get(key);
      if (obj) {
        const buf = new Uint8Array(await obj.arrayBuffer());
        const plain = isGzipMagic(buf) ? await decompressGzip(buf) : buf;
        return decoder.decode(plain);
      }
    }
    const rows = this.sql.exec<{ data: Uint8Array | ArrayBuffer | null }>(
      `SELECT data FROM blob_store WHERE key = ? AND tenant_id = ?`,
      key,
      tenantId
    );
    const data = rows[0]?.data;
    if (!data) return null;
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const plain = isGzipMagic(bytes) ? await decompressGzip(bytes) : bytes;
    return decoder.decode(plain);
  }

  private async deleteR2KeysChunked(keys: string[]): Promise<void> {
    if (!this.r2 || keys.length === 0) return;
    for (let i = 0; i < keys.length; i += R2_DELETE_BATCH_SIZE) {
      await this.r2.delete(keys.slice(i, i + R2_DELETE_BATCH_SIZE));
    }
  }

  async deleteExpiredBlobs(
    tenantId: string,
    kind: string | undefined,
    cutoffNs: number
  ): Promise<{ deleted_count: number; freed_bytes: number }> {
    const rows = kind
      ? this.sql.exec<{ key: string; backend: string; stored_bytes: number }>(
          `SELECT key, backend, stored_bytes FROM blob_store
           WHERE tenant_id = ? AND kind = ? AND created_at < ?`,
          tenantId,
          kind,
          cutoffNs
        )
      : this.sql.exec<{ key: string; backend: string; stored_bytes: number }>(
          `SELECT key, backend, stored_bytes FROM blob_store
           WHERE tenant_id = ? AND created_at < ?`,
          tenantId,
          cutoffNs
        );
    if (rows.length === 0) return { deleted_count: 0, freed_bytes: 0 };

    let freed = 0;
    const r2Keys: string[] = [];
    for (const r of rows) {
      freed += asNum(r.stored_bytes);
      if (r.backend === 'r2') r2Keys.push(r.key);
    }
    if (this.r2 && r2Keys.length > 0) {
      await this.deleteR2KeysChunked(r2Keys);
    }
    if (kind) {
      this.sql.exec(
        `DELETE FROM blob_store WHERE tenant_id = ? AND kind = ? AND created_at < ?`,
        tenantId,
        kind,
        cutoffNs
      );
    } else {
      this.sql.exec(
        `DELETE FROM blob_store WHERE tenant_id = ? AND created_at < ?`,
        tenantId,
        cutoffNs
      );
    }
    return { deleted_count: rows.length, freed_bytes: freed };
  }

  async deleteTenantBlobs(tenantId: string): Promise<void> {
    const rows = this.sql.exec<{ key: string; backend: string }>(
      `SELECT key, backend FROM blob_store WHERE tenant_id = ?`,
      tenantId
    );
    if (rows.length === 0) return;
    if (this.r2) {
      const r2Keys = rows.filter((r) => r.backend === 'r2').map((r) => r.key);
      if (r2Keys.length > 0) {
        await this.deleteR2KeysChunked(r2Keys);
      }
    }
    this.sql.exec(`DELETE FROM blob_store WHERE tenant_id = ?`, tenantId);
  }

  stats(tenantId: string): BlobStats {
    const rows = this.sql.exec<{ cnt: number; raw_sum: number; stored_sum: number }>(
      `SELECT COUNT(*) AS cnt, COALESCE(SUM(raw_bytes), 0) AS raw_sum, COALESCE(SUM(stored_bytes), 0) AS stored_sum
       FROM blob_store WHERE tenant_id = ?`,
      tenantId
    );
    const row = rows[0];
    return {
      backend: this.activeBackend,
      r2_bound: this.isR2Bound,
      blob_count: asNum(row?.cnt),
      raw_bytes: asNum(row?.raw_sum),
      stored_bytes: asNum(row?.stored_sum),
    };
  }

  statsByKind(tenantId: string): { all: BlobStats; telemetry: BlobStats; scans: BlobStats } {
    const rows = this.sql.exec<{ kind: string; cnt: number; raw_sum: number; stored_sum: number }>(
      `SELECT kind, COUNT(*) AS cnt, COALESCE(SUM(raw_bytes), 0) AS raw_sum, COALESCE(SUM(stored_bytes), 0) AS stored_sum
       FROM blob_store WHERE tenant_id = ? GROUP BY kind`,
      tenantId
    );
    const mk = (): BlobStats => ({
      backend: this.activeBackend,
      r2_bound: this.isR2Bound,
      blob_count: 0,
      raw_bytes: 0,
      stored_bytes: 0,
    });
    const all = mk();
    const telemetry = mk();
    const scans = mk();
    for (const r of rows) {
      const cnt = asNum(r.cnt);
      const raw = asNum(r.raw_sum);
      const stored = asNum(r.stored_sum);
      all.blob_count += cnt;
      all.raw_bytes += raw;
      all.stored_bytes += stored;
      const dst = asStr(r.kind).toLowerCase() === 'scans' ? scans : telemetry;
      dst.blob_count += cnt;
      dst.raw_bytes += raw;
      dst.stored_bytes += stored;
    }
    return { all, telemetry, scans };
  }
}
