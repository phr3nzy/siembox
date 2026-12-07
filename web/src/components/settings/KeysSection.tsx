import React from 'react';
import { IconLock, SectionSpinner, Tooltip } from '@siembox/ui/react';
import type { SiemboxApiClient } from '../../api/client';
import type { APIKeyRecord } from '../../types';
import { ApiKeysManager } from '../shared';

export interface KeysSectionProps {
  api: SiemboxApiClient;
  isDemo: boolean;
  canAdmin: boolean;
  canManageOwners: boolean;
  keys: APIKeyRecord[] | null;
  keysLoading: boolean;
  onKeysChange: (next: APIKeyRecord[]) => void;
}

export function KeysSection({
  api,
  isDemo,
  canAdmin,
  canManageOwners,
  keys,
  keysLoading,
  onKeysChange,
}: KeysSectionProps): React.JSX.Element {
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="sbx-panel-title">API Keys</span>
          <Tooltip content="Minted secrets are hashed at rest and shown only once">
            <button
              type="button"
              className="sbx-m3b-info-btn"
              aria-label="One-time secret — API key secret policy"
            >
              <IconLock size={10} /> One-time secret
            </button>
          </Tooltip>
        </div>
        {keysLoading && <SectionSpinner label="Loading" />}
      </div>

      {isDemo || !canAdmin ? (
        <div className="sbx-readonly-notice" data-testid="settings-keys-readonly">
          <strong>{isDemo ? 'Read-only demo.' : 'Admin access required.'}</strong> Creating or
          revoking ingest, query, and admin API keys requires an authenticated admin or owner
          session.
        </div>
      ) : (
        <ApiKeysManager
          api={api}
          isDemo={isDemo}
          canAdmin={canAdmin}
          canManageOwners={canManageOwners}
          keys={keys}
          onKeysChange={onKeysChange}
          defaultKeyName="prod-otel-collector"
        />
      )}
    </>
  );
}
