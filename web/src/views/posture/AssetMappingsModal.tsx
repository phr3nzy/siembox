import React from 'react';
import {
  ExpandableSegment,
  IconClose,
  IconTrash,
  Modal,
  Select,
  TableSkeleton,
} from '@siembox/ui/react';
import { EmptyState } from '../../components/shared';
import type { AssetMapping, MappingKind } from '../../types';
import { MAPPING_KIND_OPTIONS } from './postureUtils';

export interface AssetMappingsModalProps {
  open: boolean;
  onClose: () => void;
  isDemo: boolean;
  mutating: boolean;
  mappings: AssetMapping[] | null;
  mappingsLoading: boolean;
  newMatchKind: MappingKind;
  onChangeMatchKind: (kind: MappingKind) => void;
  newPattern: string;
  onChangePattern: (pattern: string) => void;
  newTargetType: 'service' | 'datastore';
  onChangeTargetType: (type: 'service' | 'datastore') => void;
  newTargetId: string;
  onChangeTargetId: (id: string) => void;
  onCreateMapping: (e: React.FormEvent) => void;
  onDeleteMapping: (id: string) => void;
}

export function AssetMappingsModal({
  open,
  onClose,
  isDemo,
  mutating,
  mappings,
  mappingsLoading,
  newMatchKind,
  onChangeMatchKind,
  newPattern,
  onChangePattern,
  newTargetType,
  onChangeTargetType,
  newTargetId,
  onChangeTargetId,
  onCreateMapping,
  onDeleteMapping,
}: AssetMappingsModalProps) {
  return (
    <Modal open={open} onClose={onClose} ariaLabel="Asset Mappings" width="min(680px, 95vw)">
      <div className="sbx-panel-header">
        <span className="sbx-panel-title">Asset Mappings</span>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          aria-label="Close Asset Mappings"
          onClick={onClose}
        >
          <IconClose size={12} />
        </button>
      </div>
      <div className="sbx-panel-body" style={{ display: 'grid', gap: 12 }}>
        {isDemo && (
          <div className="sbx-readonly-notice">
            Read-only demo mode: sign in with an operator or admin account to edit mappings.
          </div>
        )}

        <div className="sbx-table-wrap sbx-table-scroll-sm">
          <table className="sbx-table sbx-table-compact sbx-command-table">
            <colgroup>
              <col style={{ width: 124 }} />
              <col />
              <col style={{ width: 168 }} />
              <col style={{ width: 72 }} />
            </colgroup>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Pattern</th>
                <th>Target</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {mappingsLoading ? (
                <TableSkeleton columns={4} rows={3} />
              ) : (mappings ?? []).length === 0 ? (
                <tr>
                  <td colSpan={4}>
                    <EmptyState title="No explicit asset mappings configured." />
                  </td>
                </tr>
              ) : (
                (mappings ?? []).map((m) => (
                  <tr key={m.id}>
                    <td className="mono sbx-cell-truncate" style={{ fontSize: 11 }}>
                      {m.match_kind}
                    </td>
                    <td className="mono sbx-cell-truncate" style={{ fontSize: 12 }} title={m.pattern}>
                      {m.pattern}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      <ExpandableSegment align="right">
                        {m.target_asset_type}:{m.target_asset_id}
                      </ExpandableSegment>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className="sbx-btn sbx-btn-xs"
                        disabled={isDemo || mutating}
                        aria-label={`Delete mapping ${m.pattern}`}
                        onClick={() => onDeleteMapping(m.id)}
                      >
                        <IconTrash size={11} /> Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <form
          onSubmit={onCreateMapping}
          className="sbx-settings-grid-2"
          style={{
            borderTop: '1px solid var(--border-hairline)',
            paddingTop: 12,
          }}
        >
          <div className="sbx-field">
            <label htmlFor="posture-map-kind" className="sbx-field-label">
              Match Kind
            </label>
            <Select
              ariaLabel="Match Kind"
              value={newMatchKind}
              disabled={isDemo}
              options={MAPPING_KIND_OPTIONS}
              onChange={(v) => onChangeMatchKind(v as MappingKind)}
            />
          </div>
          <div className="sbx-field">
            <label htmlFor="posture-map-pattern" className="sbx-field-label">
              Match Pattern
            </label>
            <input
              id="posture-map-pattern"
              aria-label="Match Pattern"
              className="sbx-input mono"
              required
              disabled={isDemo}
              placeholder="acme/commerce-mono or arn:aws:rds:..."
              value={newPattern}
              onChange={(e) => onChangePattern(e.target.value)}
            />
          </div>
          <div className="sbx-field">
            <label htmlFor="posture-map-target-type" className="sbx-field-label">
              Target Asset Type
            </label>
            <Select
              ariaLabel="Target Asset Type"
              value={newTargetType}
              disabled={isDemo}
              options={[
                { value: 'service', label: 'service' },
                { value: 'datastore', label: 'datastore' },
              ]}
              onChange={(v) => onChangeTargetType(v as 'service' | 'datastore')}
            />
          </div>
          <div className="sbx-field">
            <label htmlFor="posture-map-target-id" className="sbx-field-label">
              Target Asset ID
            </label>
            <input
              id="posture-map-target-id"
              aria-label="Target Asset ID"
              className="sbx-input mono"
              required
              disabled={isDemo}
              placeholder="checkout-api or orders-db"
              value={newTargetId}
              onChange={(e) => onChangeTargetId(e.target.value)}
            />
          </div>
          <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="sbx-btn" onClick={onClose}>
              Close
            </button>
            <button
              type="submit"
              className="sbx-btn sbx-btn-primary"
              disabled={isDemo || mutating}
            >
              Add Mapping
            </button>
          </div>
        </form>
      </div>
    </Modal>
  );
}
