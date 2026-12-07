import type { CommandGraphNode, MappingKind, StoryStatus } from '../../types';
import { escapeSiqlString } from '../../utils/format';

export type DossierTabId = 'all' | 'findings' | 'runtime' | 'activity';

export type PendingBaselineConfirm =
  | {
      kind: 'trust_all_anomalies';
      assetLabel: string;
      items: Array<{ scopeKey: string; baselineKind: string; value: string; display: string }>;
    }
  | {
      kind: 'delete_mapping';
      id: string;
      pattern: string;
    };

export const SCAN_CATEGORIES: Array<{ key: string; label: string }> = [
  { key: 'sast', label: 'SAST' },
  { key: 'dast', label: 'DAST' },
  { key: 'sca', label: 'SCA' },
  { key: 'secret', label: 'Secret' },
  { key: 'iac', label: 'IaC' },
  { key: 'misconfig', label: 'Misconfig' },
  { key: 'container', label: 'Container' },
];

export const STORY_STATUS_OPTIONS: Array<{ id: StoryStatus; label: string }> = [
  { id: 'open', label: 'Open' },
  { id: 'investigating', label: 'Investigating' },
  { id: 'contained', label: 'Contained' },
  { id: 'false_positive', label: 'False positive' },
];

export const MAPPING_KIND_OPTIONS: Array<{ value: MappingKind; label: string }> = [
  { value: 'repo', label: 'Repository (repo)' },
  { value: 'waf_host', label: 'WAF Host (waf_host)' },
  { value: 'waf_webacl', label: 'WAF WebACL (waf_webacl)' },
  { value: 'dast_host', label: 'DAST Host (dast_host)' },
  { value: 'cloud_arn_prefix', label: 'Cloud ARN Prefix (cloud_arn_prefix)' },
  { value: 'db_host', label: 'DB Host (db_host)' },
];

export function splitAssetKey(raw: string): { assetType: string; assetId: string } {
  const idx = raw.indexOf(':');
  if (idx > 0) {
    return { assetType: raw.slice(0, idx), assetId: raw.slice(idx + 1) };
  }
  return { assetType: 'service', assetId: raw };
}

export function detectSnippetLang(filePath?: string): string {
  const fp = (filePath ?? '').toLowerCase();
  if (
    fp.endsWith('.ts') ||
    fp.endsWith('.tsx') ||
    fp.endsWith('.js') ||
    fp.endsWith('.jsx') ||
    fp.endsWith('.mjs')
  ) {
    return 'typescript';
  }
  if (fp.endsWith('.go')) return 'go';
  if (fp.endsWith('.py')) return 'python';
  if (fp.endsWith('.tf') || fp.endsWith('.hcl')) return 'hcl';
  if (fp.endsWith('.yml') || fp.endsWith('.yaml')) return 'yaml';
  if (fp.endsWith('.json')) return 'json';
  if (fp.endsWith('.sh') || fp.endsWith('.bash')) return 'bash';
  if (fp.endsWith('.toml')) return 'toml';
  return 'plain';
}

export function sevBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'sbx-badge-critical';
  if (s === 'high') return 'sbx-badge-high';
  if (s === 'medium') return 'sbx-badge-medium';
  return 'sbx-badge-low';
}

export function driftBadgeProps(status?: string): { cls: string; label: string } | null {
  switch ((status ?? '').toLowerCase()) {
    case 'drifted':
      return { cls: 'sbx-badge-critical', label: 'DRIFT' };
    case 'unscanned':
      return { cls: 'sbx-badge-high', label: 'UNSCANNED' };
    default:
      return null;
  }
}

export function shortDigest(digest?: string): string {
  if (!digest) return '';
  if (digest.length <= 20) return digest;
  return `${digest.slice(0, 19)}…`;
}

export function buildGraphNodeSiql(node: CommandGraphNode): string {
  if (node.asset_type === 'service') {
    return `logs | where service == "${escapeSiqlString(node.asset_id)}" | sort by timestamp desc | limit 200`;
  }
  if (node.asset_type === 'actor') {
    if (node.asset_id.startsWith('ip:')) {
      return `logs | where attrs.src_ip == "${escapeSiqlString(node.asset_id.slice(3))}" | sort by timestamp desc | limit 200`;
    }
    if (node.asset_id.startsWith('user:')) {
      return `logs | where attrs.user.name == "${escapeSiqlString(node.asset_id.slice(5))}" | sort by timestamp desc | limit 200`;
    }
  }
  return `logs | search "${escapeSiqlString(node.asset_id)}" | sort by timestamp desc | limit 200`;
}
