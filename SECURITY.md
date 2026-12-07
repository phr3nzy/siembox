# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private
[security advisory form](https://github.com/phr3nzy/siembox/security/advisories/new)
for this repository. Expect an acknowledgement within 72 hours.

## Scope

In scope:
- Authentication, session cookies, 5-role RBAC, scoped API keys, and multi-tenant isolation (Go core + `edge-worker` Durable Object SQLite)
- Ingest parsers and endpoints: OTLP HTTP/gRPC, Splunk HEC (`/services/collector/*`), Syslog/CEF, NDJSON, and all 26 security scan parsers (`internal/scans`, `edge-worker/src/scans.ts`)
- The `SiQL` query engine (`internal/siql`, `edge-worker/src/siql.ts`)
- The Sigma/correlation engine, webhook delivery (SSRF protections), and AES-256-GCM secret vault
- The `/mcp` JSON-RPC 2.0 server (`internal/mcp`, `edge-worker/src/mcp.ts`) and audit hash chain
- The HTTP API, Cloudflare Edge Worker (`edge-worker/`), and unified React console (`web/`, `packages/ui/`)

## Supported versions

Only the latest `v3.x` release receives security fixes.
