import { jsonError, jsonResponse, type Env } from './types';
import { SiemboxWorkspace } from './workspace';

export { SiemboxWorkspace };

const ALLOWED_METHODS = 'GET, POST, PATCH, PUT, DELETE, OPTIONS';
const ALLOWED_HEADERS = [
  'Accept',
  'Authorization',
  'Content-Type',
  'Content-Encoding',
  'X-Siembox-Demo',
  'X-Siembox-Format',
  'X-Siembox-Scanner',
  'X-Siembox-Repo',
  'X-Siembox-Branch',
  'X-Siembox-Commit',
  'X-Siembox-Pipeline',
  'X-Siembox-Service',
  'X-Siembox-Env',
  'X-Siembox-Target',
  'X-Siembox-Image-Digest',
  'X-Siembox-Reconcile',
  'X-Siembox-Gate-Failed',
  'Mcp-Session-Id',
  'MCP-Protocol-Version',
].join(', ');

function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '::1';
}

function stripTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) {
    end--;
  }
  return end === s.length ? s : s.slice(0, end);
}

function resolveCorsOrigin(request: Request, env: Env): string | null {
  const origin = (request.headers.get('Origin') ?? '').trim();
  if (!origin) return null;
  const raw = (env.SIEMBOX_ALLOWED_ORIGINS ?? '').trim();
  const allowed = raw
    ? raw.split(',').map((s) => stripTrailingSlashes(s.trim()).toLowerCase())
    : [
        'https://app.siembox.com',
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'http://localhost:18787',
        'http://127.0.0.1:18787',
      ];
  const norm = stripTrailingSlashes(origin).toLowerCase();
  if (allowed.includes('*') || allowed.includes(norm)) return origin;
  try {
    const reqUrl = new URL(request.url);
    const u = new URL(origin);
    // Allow arbitrary loopback dev ports ONLY when the Worker itself is served on loopback.
    if (isLoopbackHost(reqUrl.hostname) && isLoopbackHost(u.hostname)) return origin;
  } catch {
    return null;
  }
  return null;
}

function applyCors(response: Response, origin: string | null): Response {
  // Never reconstruct 101 WebSocket Upgrade responses — return verbatim.
  if (response.status === 101) return response;
  const headers = new Headers(response.headers);
  if (origin) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Vary', 'Origin');
  }
  headers.set('Access-Control-Allow-Methods', ALLOWED_METHODS);
  headers.set('Access-Control-Allow-Headers', ALLOWED_HEADERS);
  headers.set('Access-Control-Expose-Headers', 'Mcp-Session-Id, MCP-Protocol-Version');
  headers.set('Access-Control-Max-Age', '300');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function getWorkspaceStub(env: Env): DurableObjectStub {
  const ns = env.WORKSPACE as DurableObjectNamespace & {
    getByName?: (name: string) => DurableObjectStub;
  };
  if (typeof ns.getByName === 'function') {
    return ns.getByName('default');
  }
  return ns.get(ns.idFromName('default'));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // Route /mcp handles its own strict DNS-rebinding Origin guard and MCP CORS headers.
    if (path === '/mcp') {
      const stub = getWorkspaceStub(env);
      return stub.fetch(request);
    }

    const corsOrigin = resolveCorsOrigin(request, env);

    if (request.method === 'OPTIONS' && (path.startsWith('/api/') || path.startsWith('/v1/'))) {
      return applyCors(new Response(null, { status: 204 }), corsOrigin);
    }

    if (path === '/healthz' && request.method === 'GET') {
      return applyCors(
        jsonResponse({
          status: 'ok',
          runtime: 'cloudflare-workers',
          storage_backend: env.R2_BUCKET ? 'r2' : 'local',
        }),
        corsOrigin
      );
    }

    if (
      path === '/readyz' ||
      path.startsWith('/api/') ||
      path.startsWith('/v1/')
    ) {
      const stub = getWorkspaceStub(env);
      const res = await stub.fetch(request);
      return applyCors(res, corsOrigin);
    }

    // Full v3.1.0 React Console SPA served via Cloudflare Workers Static Assets
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return jsonError(404, 'static assets binding unavailable');
  },
} satisfies ExportedHandler<Env>;
