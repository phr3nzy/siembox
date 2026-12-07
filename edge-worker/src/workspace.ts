import { DurableObject } from 'cloudflare:workers';
import { jsonError, type Env, type SqlAdapter } from './types';
import {
  initWorkspaceSchema,
  WorkspaceCore,
  type TailAttachment,
  type TailWebSocketHost,
} from './workspace-core';

function wrapDurableObjectSql(storage: DurableObjectStorage): SqlAdapter {
  const sql = storage.sql;
  return {
    exec<T extends Record<string, unknown> = Record<string, unknown>>(
      query: string,
      ...params: unknown[]
    ): T[] {
      return sql.exec(query, ...params).toArray() as unknown as T[];
    },
    databaseSize(): number {
      return sql.databaseSize;
    },
  };
}

export class SiemboxWorkspace extends DurableObject<Env> {
  private readonly core: WorkspaceCore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sqlAdapter = wrapDurableObjectSql(this.ctx.storage);

    // Initialize SQLite DDL schema synchronously inside blockConcurrencyWhile ONLY.
    // Never perform network fetch() or external I/O inside blockConcurrencyWhile.
    this.ctx.blockConcurrencyWhile(async () => {
      initWorkspaceSchema(sqlAdapter);
    });

    const wsHost: TailWebSocketHost = {
      acceptWebSocket: (ws: WebSocket, attachment: TailAttachment) => {
        this.ctx.acceptWebSocket(ws);
        ws.serializeAttachment(attachment);
      },
      getWebSockets: () => this.ctx.getWebSockets(),
    };

    this.core = new WorkspaceCore({
      sql: sqlAdapter,
      env: this.env,
      doId: this.ctx.id.toString(),
      wsHost,
      waitUntil: (p: Promise<unknown>) => this.ctx.waitUntil(p),
    });
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.core.handleRequest(request);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const stack = err instanceof Error ? err.stack : undefined;
      let path = '';
      try {
        path = new URL(request.url).pathname;
      } catch {
        path = request.url;
      }
      console.error(
        JSON.stringify({
          level: 'error',
          component: 'SiemboxWorkspace',
          method: request.method,
          path,
          error: msg,
          stack,
        })
      );
      return jsonError(500, 'internal workspace error');
    }
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === 'string' && message.trim().toLowerCase() === 'ping') {
      try {
        ws.send('pong');
      } catch {
        // Ignore send errors on closing sockets.
      }
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Ignore already-closed sockets.
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, 'websocket error');
    } catch {
      // Ignore already-closed sockets.
    }
  }
}
