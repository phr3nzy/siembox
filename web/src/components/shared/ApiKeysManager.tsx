import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  ExpandableSegment,
  IconCheck,
  IconCopy,
  IconLock,
  IconTrash,
  SectionSpinner,
  Select,
  TableSkeleton,
  toast,
} from '@siembox/ui/react';
import type { SiemboxApiClient } from '../../api/client';
import type { APIKeyRecord, KeyScope } from '../../types';
import { guardAgentChange, recordAgentTelemetry } from '../../agent/consoleAgent';
import { formatNsTimestamp } from '../../utils/format';
import { useCopyFeedback } from './useCopyFeedback';

type PendingAction =
  | { kind: 'mint'; name: string; scope: KeyScope }
  | { kind: 'revoke'; record: APIKeyRecord };

const SCOPE_SUMMARIES: Record<KeyScope, string> = {
  ingest: 'Write-only telemetry & scan ingestion token for collectors and CI runners.',
  query: 'Read-only SiQL search, posture inspection, and trace/metric query access.',
  admin: 'Full workspace administration including SIEM rules, integrations, and API keys.',
  agent: 'Scoped MCP server token for automated AI triage and read/ops workflows.',
  readonly_demo: 'Read-only exploratory demo session token with zero mutation rights.',
};

export interface ApiKeysManagerProps {
  api: SiemboxApiClient;
  isDemo: boolean;
  canAdmin?: boolean;
  canManageOwners?: boolean;
  keys?: APIKeyRecord[] | null;
  onKeysChange?: (next: APIKeyRecord[]) => void;
  onOpenAuthModal?: () => void;
  onMintedKey?: (plainKey: string) => void;
  includeAgentKeys?: boolean;
  defaultKeyName?: string;
}

/**
 * Canonical scoped API keys CRUD manager shared by OnboardingView and SettingsModal.
 */
export function ApiKeysManager({
  api,
  isDemo,
  canAdmin = true,
  canManageOwners = true,
  keys: controlledKeys,
  onKeysChange,
  onOpenAuthModal,
  onMintedKey,
  includeAgentKeys = false,
  defaultKeyName = 'prod-otel-collector',
}: ApiKeysManagerProps): React.JSX.Element {
  const inputId = useId();
  const readOnly = isDemo || !canAdmin;
  const [internalKeys, setInternalKeys] = useState<APIKeyRecord[] | null>(
    controlledKeys ?? (readOnly ? [] : null),
  );
  const [loading, setLoading] = useState(controlledKeys === undefined && !readOnly);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [keyName, setKeyName] = useState('');
  const [keyScope, setKeyScope] = useState<KeyScope>('ingest');
  const [mintedPlainKey, setMintedPlainKey] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);
  const mintSourceRef = useRef<string | undefined>(undefined);
  const { isCopied, copy } = useCopyFeedback();

  const isControlled = controlledKeys !== undefined;
  const activeKeys = isControlled ? controlledKeys : internalKeys;

  const commitKeys = useCallback(
    (updater: (prev: APIKeyRecord[]) => APIKeyRecord[]) => {
      if (isControlled) {
        onKeysChange?.(updater(controlledKeys ?? []));
      } else {
        setInternalKeys((prev) => {
          const next = updater(prev ?? []);
          onKeysChange?.(next);
          return next;
        });
      }
    },
    [controlledKeys, isControlled, onKeysChange],
  );

  const loadKeys = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadError(null);
      try {
        const res = await api.listKeys({ signal });
        if (signal?.aborted) return;
        const list = res.keys ?? [];
        setInternalKeys(list);
        onKeysChange?.(list);
      } catch (err) {
        if (signal?.aborted) return;
        setLoadError(err instanceof Error ? err.message : 'Unable to load API keys.');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [api, onKeysChange],
  );

  useEffect(() => {
    if (isControlled) return undefined;
    if (readOnly) {
      setInternalKeys([]);
      setLoadError(null);
      setLoading(false);
      return undefined;
    }
    const ctrl = new AbortController();
    void loadKeys(ctrl.signal);
    return () => ctrl.abort();
  }, [isControlled, readOnly, loadKeys]);

  const visibleKeys = useMemo(
    () =>
      (activeKeys ?? []).filter(
        (k) => !k.revoked_at && (includeAgentKeys || k.scope !== 'agent'),
      ),
    [activeKeys, includeAgentKeys],
  );

  const scopeOptions = useMemo(() => {
    const base: Array<{ value: KeyScope; label: string; hint: string }> = [
      { value: 'ingest', label: 'ingest', hint: 'write-only OTLP/logs' },
      { value: 'query', label: 'query', hint: 'read & SiQL' },
    ];
    if (canManageOwners) {
      base.push({ value: 'admin', label: 'admin', hint: 'rules & keys' });
    }
    return base;
  }, [canManageOwners]);

  const executeMint = async (name: string, scope: KeyScope) => {
    setMutationError(null);
    setBusy(true);
    try {
      const res = await api.createKey(name, scope);
      setMintedPlainKey(res.plain_key);
      onMintedKey?.(res.plain_key);
      commitKeys((prev) => [res.record, ...prev]);
      setKeyName('');
      toast.success(`Generated ${scope} API key`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'api_keys.minted',
        detail: { scope, name },
      });
    } catch (err) {
      setMutationError(err instanceof Error ? err.message : 'Unable to create API key.');
    } finally {
      setBusy(false);
    }
  };

  const executeRevoke = async (record: APIKeyRecord) => {
    setMutationError(null);
    setBusy(true);
    try {
      await api.revokeKey(record.id);
      commitKeys((prev) => prev.filter((k) => k.id !== record.id));
      toast.info(`Revoked ${record.name}`);
      recordAgentTelemetry({
        kind: 'action',
        name: 'api_keys.revoked',
        detail: { id: record.id, name: record.name, scope: record.scope },
      });
    } catch (err) {
      setMutationError(err instanceof Error ? err.message : 'Unable to revoke API key.');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    setMutationError(null);
    const resolvedName = keyName.trim() || defaultKeyName;
    const source = mintSourceRef.current;
    mintSourceRef.current = undefined;
    if (
      !guardAgentChange(
        { source, reason: 'mint_api_key' },
        {
          requireConfirm: true,
          confirmed: false,
          isDemo,
          label: `Mint ${keyScope} API key ${resolvedName}`,
        },
      )
    ) {
      setPendingAction({ kind: 'mint', name: resolvedName, scope: keyScope });
      return;
    }
    void executeMint(resolvedName, keyScope);
  };

  return (
    <div style={{ display: 'grid', gap: 12, minWidth: 0 }}>
      {readOnly && (
        <div
          className="sbx-readonly-notice"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
          }}
        >
          <span>
            <strong>{isDemo ? 'Read-only demo.' : 'Admin access required.'}</strong> Sign in as
            admin to mint or revoke API keys.
          </span>
          {isDemo && onOpenAuthModal && (
            <button type="button" className="sbx-btn sbx-btn-xs" onClick={onOpenAuthModal}>
              Sign in as admin
            </button>
          )}
        </div>
      )}

      {mutationError && (
        <div className="sbx-toast" role="alert">
          {mutationError}
        </div>
      )}

      <form
        onSubmit={handleCreateSubmit}
        style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}
      >
        <div className="sbx-field" style={{ flex: '1 1 200px', maxWidth: 280 }}>
          <label htmlFor={inputId} className="sbx-field-label">
            Key name
          </label>
          <input
            id={inputId}
            aria-label="Key Name"
            className="sbx-input mono"
            placeholder={defaultKeyName}
            disabled={readOnly || busy}
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
          />
        </div>

        <div className="sbx-field">
          <span className="sbx-field-label">Scope</span>
          <Select<KeyScope>
            ariaLabel="Key Scope"
            mono
            disabled={readOnly || busy}
            value={keyScope}
            options={scopeOptions}
            onChange={(val) => setKeyScope(val)}
            minMenuWidth={220}
          />
        </div>

        <Button
          type="submit"
          className="sbx-btn sbx-btn-primary"
          disabled={readOnly || busy}
          data-agent-confirm="Generate scoped API key"
          onClick={(_e, details) => {
            mintSourceRef.current = details.source;
          }}
        >
          <IconLock size={12} /> Generate Scoped API Key
        </Button>

        {loading && <SectionSpinner label="Loading" />}
      </form>

      {mintedPlainKey && (
        <div
          data-agent-secret=""
          className="sbx-dossier-meta-card mono"
          style={{
            borderColor: 'rgba(16, 185, 129, 0.45)',
            background: 'var(--sev-ok-dim)',
            fontSize: 12,
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 10,
            }}
          >
            <span className="sbx-wrap-anywhere">
              <strong>Copy secret key now (shown once):</strong> {mintedPlainKey}
            </span>
            <button
              type="button"
              className="sbx-btn sbx-btn-xs"
              aria-label={isCopied('minted-key') ? 'Copied Key (secret)' : 'Copy Key (secret)'}
              onClick={() => void copy(mintedPlainKey, 'minted-key')}
            >
              {isCopied('minted-key') ? <IconCheck size={12} /> : <IconCopy size={12} />}
              {isCopied('minted-key') ? 'Copied' : 'Copy Key'}
            </button>
          </div>
        </div>
      )}

      <div className="sbx-table-wrap">
        <table className="sbx-table sbx-table-compact sbx-m3b-keys-table" style={{ minWidth: 590 }}>
          <colgroup>
            <col />
            <col style={{ width: 124 }} />
            <col style={{ width: 88 }} />
            <col style={{ width: 196 }} />
            <col style={{ width: 112 }} />
          </colgroup>
          <thead>
            <tr>
              <th>Name</th>
              <th>Prefix</th>
              <th>Scope</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {activeKeys === null && loading ? (
              <TableSkeleton columns={5} rows={2} />
            ) : loadError && visibleKeys.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', color: 'var(--sev-critical-text)', padding: 16 }}>
                  <span>{loadError}</span>{' '}
                  <button
                    type="button"
                    className="sbx-btn sbx-btn-xs"
                    style={{ marginLeft: 8 }}
                    onClick={() => void loadKeys()}
                  >
                    Retry
                  </button>
                </td>
              </tr>
            ) : visibleKeys.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                  {readOnly
                    ? 'No demo API keys listed. Sign in as admin to mint scoped keys.'
                    : 'No scoped API keys yet. Enter a key name above to mint one.'}
                </td>
              </tr>
            ) : (
              visibleKeys.map((k) => {
                const revokeLocked = k.scope === 'admin' && !canManageOwners;
                return (
                  <tr key={k.id}>
                    <td className="mono" style={{ fontWeight: 500 }}>
                      <ExpandableSegment>{k.name}</ExpandableSegment>
                    </td>
                    <td className="mono">{k.prefix}…</td>
                    <td>
                      <span className="sbx-badge sbx-badge-low mono">{k.scope}</span>
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {formatNsTimestamp(k.created_at)}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <Button
                        type="button"
                        className="sbx-btn sbx-btn-danger sbx-btn-xs"
                        disabled={readOnly || busy || revokeLocked}
                        aria-label={`Revoke API key ${k.name}`}
                        data-agent-confirm={`Revoke API key ${k.name}`}
                        onClick={() => setPendingAction({ kind: 'revoke', record: k })}
                      >
                        <IconTrash size={11} /> Revoke
                      </Button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <AlertDialog
        open={Boolean(pendingAction)}
        container={typeof document !== 'undefined' ? document.body : undefined}
        onOpenChange={(nextOpen) => {
          if (!nextOpen && !busy) {
            setPendingAction(null);
          }
        }}
      >
        <AlertDialogBackdrop />
        <AlertDialogContent container={typeof document !== 'undefined' ? document.body : undefined}>
          <AlertDialogTitle>
            {pendingAction?.kind === 'mint' ? 'Generate Scoped API Key' : 'Revoke API Key'}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {pendingAction?.kind === 'mint'
              ? `Create a new "${pendingAction.scope}" API key named "${pendingAction.name}". ${SCOPE_SUMMARIES[pendingAction.scope]}`
              : pendingAction
              ? `Revoking "${pendingAction.record.name}" (${pendingAction.record.prefix}…) immediately invalidates collectors or integrations using this credential.`
              : ''}
          </AlertDialogDescription>
          <div className="sbx-m3b-alert-actions">
            <AlertDialogClose value="cancel" className="sbx-btn" disabled={busy}>
              Cancel
            </AlertDialogClose>
            <AlertDialogClose
              value="confirm"
              className={
                pendingAction?.kind === 'revoke'
                  ? 'sbx-btn sbx-btn-danger'
                  : 'sbx-btn sbx-btn-primary'
              }
              disabled={busy}
              data-agent-confirm={
                pendingAction?.kind === 'mint'
                  ? `Generate ${pendingAction.scope} API key ${pendingAction.name}`
                  : pendingAction
                  ? `Revoke API key ${pendingAction.record.name}`
                  : 'Confirm API key change'
              }
              action={async (_event, details) => {
                if (!pendingAction) return;
                const allowed = guardAgentChange(
                  { source: details.source, reason: 'confirm' },
                  {
                    requireConfirm: true,
                    confirmed: true,
                    isDemo,
                    label:
                      pendingAction.kind === 'mint'
                        ? `Mint API key ${pendingAction.name}`
                        : `Revoke API key ${pendingAction.record.name}`,
                  },
                );
                if (!allowed) {
                  setPendingAction(null);
                  return;
                }
                if (pendingAction.kind === 'mint') {
                  await executeMint(pendingAction.name, pendingAction.scope);
                } else {
                  await executeRevoke(pendingAction.record);
                }
                setPendingAction(null);
              }}
            >
              {pendingAction?.kind === 'mint' ? 'Confirm & Generate' : 'Confirm Revoke'}
            </AlertDialogClose>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
