/**
 * Cloudflare Workers Static Assets configuration for `siembox.com` ($0 Free Tier).
 * Serves pre-built static HTML/CSS/JS/SVG from `./dist` directly from Cloudflare's edge
 * with zero Worker invocations required for static asset requests.
 */
export interface CloudflareStaticAssetsConfig {
  name: string;
  compatibility_date: string;
  routes: Array<{
    pattern: string;
    custom_domain: boolean;
  }>;
  assets: {
    directory: string;
    html_handling: 'auto-trailing-slash' | 'force-trailing-slash' | 'drop-trailing-slash' | 'none';
    not_found_handling: 'single-page-application' | '404-page' | 'none';
  };
  observability: {
    enabled: boolean;
  };
  vars: {
    CONSOLE_URL: string;
    DOCS_URL: string;
    INGEST_URL: string;
    GITHUB_REPO_URL: string;
  };
}

export const cloudflareConfig: CloudflareStaticAssetsConfig = {
  name: 'siembox-site',
  compatibility_date: '2026-11-01',
  routes: [
    { pattern: 'siembox.com', custom_domain: true },
    { pattern: 'www.siembox.com', custom_domain: true },
  ],
  assets: {
    directory: './dist',
    html_handling: 'auto-trailing-slash',
    not_found_handling: 'single-page-application',
  },
  observability: {
    enabled: true,
  },
  vars: {
    CONSOLE_URL: 'https://app.siembox.com',
    DOCS_URL: 'https://docs.siembox.com',
    INGEST_URL: 'https://ingest.siembox.com',
    GITHUB_REPO_URL: 'https://github.com/phr3nzy/siembox',
  },
};

export default cloudflareConfig;
