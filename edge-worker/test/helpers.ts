import { DatabaseSync } from 'node:sqlite';
import type { Env, SqlAdapter } from '../src/types';
import { initWorkspaceSchema, WorkspaceCore } from '../src/workspace-core';

export function createNodeSqlAdapter(): { sql: SqlAdapter; db: DatabaseSync } {
  const db = new DatabaseSync(':memory:');
  const sql: SqlAdapter = {
    exec<T extends Record<string, unknown> = Record<string, unknown>>(
      query: string,
      ...params: unknown[]
    ): T[] {
      const stmt = db.prepare(query);
      const bound = params.map((p) => {
        if (p === undefined) return null;
        if (p instanceof Uint8Array) return p;
        return p as string | number | null | bigint;
      });
      const trimmed = query.trim().toUpperCase();
      if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA') || trimmed.includes('RETURNING')) {
        stmt.setReadBigInts(true);
        const rows = stmt.all(...bound) as Array<Record<string, unknown>>;
        return rows.map((row) => {
          const out: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(row)) {
            out[k] = typeof v === 'bigint' ? Number(v) : v;
          }
          return out as T;
        });
      }
      stmt.run(...bound);
      return [];
    },
    databaseSize(): number {
      const r = db.prepare('PRAGMA page_count').get() as { page_count?: number };
      const s = db.prepare('PRAGMA page_size').get() as { page_size?: number };
      return (r?.page_count ?? 1) * (s?.page_size ?? 4096);
    },
  };
  return { sql, db };
}

export function createMockR2Bucket(): {
  bucket: R2Bucket;
  store: Map<string, Uint8Array>;
} {
  const store = new Map<string, Uint8Array>();
  const bucket = {
    async put(key: string, value: ReadableStream | ArrayBuffer | ArrayBufferView | string | null) {
      let bytes: Uint8Array;
      if (typeof value === 'string') {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof Uint8Array) {
        bytes = new Uint8Array(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value);
      } else if (value && ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      } else {
        bytes = new Uint8Array(0);
      }
      store.set(key, bytes);
      return { key, size: bytes.byteLength } as unknown as R2Object;
    },
    async get(key: string) {
      const data = store.get(key);
      if (!data) return null;
      return {
        key,
        size: data.byteLength,
        async arrayBuffer() {
          return data.slice().buffer;
        },
      } as unknown as R2ObjectBody;
    },
    async delete(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
  } as unknown as R2Bucket;
  return { bucket, store };
}

export function createTestWorkspace(opts?: {
  env?: Partial<Env>;
  fetchImpl?: typeof fetch;
}): { core: WorkspaceCore; sql: SqlAdapter; db: DatabaseSync } {
  const { sql, db } = createNodeSqlAdapter();
  initWorkspaceSchema(sql);
  const core = new WorkspaceCore({
    sql,
    env: {
      SIEMBOX_OWNER_EMAIL: 'owner@siembox.test',
      SIEMBOX_OWNER_PASSWORD: 'OwnerPassword123!',
      SIEMBOX_INGEST_KEY: 'sbx_ing_testseedkey0123456789abcdef',
      SIEMBOX_ENCRYPTION_KEY: 'test-encryption-key-material-32bytes',
      SIEMBOX_DEMO_MODE: 'false',
      ...opts?.env,
    },
    doId: 'test-do-id-001',
    fetchImpl: opts?.fetchImpl,
  });
  return { core, sql, db };
}

export async function reqJSON<T = Record<string, unknown>>(
  core: WorkspaceCore,
  method: string,
  path: string,
  opts?: { token?: string; body?: unknown; headers?: Record<string, string> }
): Promise<{ status: number; data: T; headers: Headers }> {
  const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
  if (opts?.token) headers.Authorization = `Bearer ${opts.token}`;
  let body: BodyInit | undefined;
  if (opts?.body !== undefined) {
    if (opts.body instanceof Uint8Array) {
      body = opts.body as unknown as BodyInit;
    } else if (typeof opts.body === 'string') {
      body = opts.body;
    } else {
      headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
      body = JSON.stringify(opts.body);
    }
  }
  const resp = await core.handleRequest(
    new Request(`https://app.siembox.com${path}`, { method, headers, body })
  );
  const text = await resp.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  return { status: resp.status, data: data as T, headers: resp.headers };
}

export async function loginAsOwner(core: WorkspaceCore): Promise<string> {
  const res = await reqJSON<{ token: string }>(core, 'POST', '/api/v1/auth/login', {
    body: { email: 'owner@siembox.test', password: 'OwnerPassword123!' },
  });
  if (res.status !== 200 || !res.data.token) {
    throw new Error(`owner login failed: ${res.status} ${JSON.stringify(res.data)}`);
  }
  return res.data.token;
}
