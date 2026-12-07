import type {
  APIKeyRecord,
  AgentPermissions,
  AlertWebhook,
  Integration,
  KeyScope,
  Principal,
  RoleType,
  SettingsSectionId,
  UserRecord,
  WebhookProvider,
} from '../../types';
import { severityRank } from '../../utils/format';

export type PendingSettingsAction =
  | { kind: 'cleanup' }
  | { kind: 'create_api_key'; name: string; scope: KeyScope }
  | {
      kind: 'create_agent_key';
      name: string;
      perm: AgentPermissions;
      rpm: number;
      expiryDays?: number;
    }
  | { kind: 'revoke_key'; record: APIKeyRecord }
  | { kind: 'delete_user'; user: UserRecord }
  | { kind: 'update_user_role'; user: UserRecord; role: RoleType }
  | { kind: 'toggle_user_disabled'; user: UserRecord; disabled: boolean }
  | { kind: 'delete_webhook'; hook: AlertWebhook }
  | { kind: 'create_repo_integration' }
  | { kind: 'create_cloud_integration' }
  | { kind: 'delete_integration'; integration: Integration };

export const SETTINGS_SECTIONS: Array<{ id: SettingsSectionId; label: string }> = [
  { id: 'alerts', label: 'Alerts & Webhooks' },
  { id: 'repos', label: 'Connected Repos' },
  { id: 'cloud', label: 'Cloud & Edge' },
  { id: 'storage', label: 'Storage & Retention' },
  { id: 'users', label: 'Users & Permissions' },
  { id: 'agents', label: 'AI Agents & Audit Trail' },
  { id: 'keys', label: 'API Keys' },
];

export const ROLE_OPTIONS: Array<{ value: RoleType; label: string; hint: string }> = [
  { value: 'owner', label: 'owner', hint: 'full org + storage' },
  { value: 'admin', label: 'admin', hint: 'ops, rules, non-owners' },
  { value: 'operator', label: 'operator', hint: 'integrations & cleanup' },
  { value: 'analyst', label: 'analyst', hint: 'triage, cases & audit' },
  { value: 'viewer', label: 'viewer', hint: 'read-only telemetry' },
];

export const NON_PRIVILEGED_ROLE_OPTIONS = ROLE_OPTIONS.filter(
  (r) => r.value !== 'owner' && r.value !== 'admin'
);

export const ROLE_PERMISSIONS_MATRIX: Record<
  string,
  { summary: string; capabilities: string[] }
> = {
  owner: {
    summary: 'Unrestricted workspace authority including storage engine & privileged admin accounts.',
    capabilities: ['Storage S3/R2 & quota', 'Owner/admin RBAC', 'API/Agent keys', 'Cleanup & SIEM rules'],
  },
  admin: {
    summary: 'Full operational administration excluding storage engine swaps and owner accounts.',
    capabilities: ['Non-owner RBAC', 'Webhooks & SIEM rules', 'Ingest/query keys', 'Integrations'],
  },
  operator: {
    summary: 'Infrastructure & lifecycle operator for cloud/repo sync and retention cleanup.',
    capabilities: ['Cloud & Repo discovery', 'Dry-run & cleanup', 'Resource linking', 'Read telemetry'],
  },
  analyst: {
    summary: 'Security operations analyst with triage, case management, and audit verification.',
    capabilities: ['Triage stories & findings', 'Verify SHA-256 audit', 'SiQL & traces', 'Cases'],
  },
  viewer: {
    summary: 'Read-only access to dashboards, posture, traces, metrics, and explorer.',
    capabilities: ['View posture & overview', 'Read SiQL & traces', 'Read scans & SIEM'],
  },
};

export const AGENT_PERM_OPTIONS: Array<{ value: AgentPermissions; label: string; hint: string }> = [
  { value: 'read', label: 'read', hint: 'SiQL, posture, traces' },
  { value: 'triage', label: 'triage', hint: 'stories, findings, baselines' },
  { value: 'ops_admin', label: 'ops_admin', hint: 'mappings, retention, cleanup' },
];

export const WEBHOOK_PROVIDER_INFO: Record<WebhookProvider, { format: string; header: string }> = {
  slack: { format: 'Slack Block Kit JSON', header: 'Content-Type: application/json' },
  discord: { format: 'Discord Rich Embed', header: 'Content-Type: application/json' },
  pagerduty: { format: 'PagerDuty Events API v2', header: 'routing_key in payload' },
  generic: { format: 'Signed JSON Webhook', header: 'X-Siembox-Signature: sha256=...' },
};

export const WEBHOOK_EVENTS = [
  { id: 'attack_story', label: 'Attack Stories' },
  { id: 'behavioral_anomaly', label: 'Behavioral Anomalies' },
  { id: 'ci_gate_failed', label: 'CI Gate Failures' },
  { id: 'signal', label: 'SIEM Signals' },
] as const;

export const GIB = 1024 * 1024 * 1024;
export const MIB = 1024 * 1024;

export function severityBadgeClass(severity: string | undefined): string {
  return `sbx-badge sbx-badge-${severityRank(severity)}`;
}

export function getIntegrationErrorBadge(
  integration: Integration,
  discoveredCount: number
): string | null {
  if (integration.last_error) return 'error';
  if (integration.status === 'error' && discoveredCount > 0) return null;
  if (integration.status && integration.status !== 'connected') return integration.status;
  return null;
}

export function isOwnerPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner') return true;
  if (!p.user_id && p.scope === 'admin' && p.bootstrap_owner) return true;
  return false;
}

export function isAdminPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin') return true;
  return !p.user_id && p.scope === 'admin';
}

export function isOperatorPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (!p || isDemo) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin' || role === 'operator') return true;
  return !p.user_id && p.scope === 'admin';
}

export function canQueryAuditPrincipal(p: Principal | null, isDemo: boolean): boolean {
  if (isDemo) return true;
  if (!p) return false;
  const role = (p.role ?? '').toLowerCase();
  if (role === 'owner' || role === 'admin' || role === 'analyst') return true;
  return !p.user_id && p.scope === 'admin';
}

export function isPrivilegedRole(role: string): boolean {
  const r = role.toLowerCase();
  return r === 'owner' || r === 'admin';
}
