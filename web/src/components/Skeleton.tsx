import React from 'react';

interface SkeletonBarProps {
  width?: number | string;
  height?: number | string;
  radius?: number;
  style?: React.CSSProperties;
}

export function SkeletonBar({
  width = '100%',
  height = 12,
  radius = 4,
  style,
}: SkeletonBarProps) {
  return (
    <span
      aria-hidden="true"
      className="sbx-skeleton"
      style={{
        width,
        height,
        borderRadius: radius,
        ...style,
      }}
    />
  );
}

export function SectionSpinner({ label = 'Syncing' }: { label?: string }) {
  return (
    <span className="sbx-inline-loader" role="status" aria-live="polite">
      <span className="sbx-spinner sbx-spinner-xs" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

const COL_WIDTHS = ['58%', '44%', '76%', '52%', '64%', '40%', '70%', '48%'];

export function TableSkeleton({
  columns,
  rows = 5,
}: {
  columns: number;
  rows?: number;
}) {
  return (
    <>
      {Array.from({ length: rows }, (_, rIdx) => (
        <tr key={`skel-row-${rIdx}`} aria-hidden="true" className="sbx-skeleton-row">
          {Array.from({ length: columns }, (_, cIdx) => (
            <td key={`skel-cell-${rIdx}-${cIdx}`}>
              <SkeletonBar
                width={COL_WIDTHS[(rIdx + cIdx) % COL_WIDTHS.length]}
                height={12}
              />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

export function ListSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div aria-busy="true" aria-label="Loading items">
      {Array.from({ length: rows }, (_, idx) => (
        <div
          key={`list-skel-${idx}`}
          aria-hidden="true"
          style={{
            padding: '10px 12px',
            borderBottom: idx === rows - 1 ? 'none' : '1px solid var(--border-hairline)',
            display: 'grid',
            gap: 7,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}>
            <SkeletonBar width={idx % 2 === 0 ? '48%' : '58%'} height={12} />
            <SkeletonBar width={48} height={12} />
          </div>
          <SkeletonBar width={idx % 2 === 0 ? '72%' : '62%'} height={11} />
          <div style={{ display: 'flex', gap: 6 }}>
            <SkeletonBar width={54} height={16} radius={4} />
            <SkeletonBar width={66} height={16} radius={4} />
          </div>
        </div>
      ))}
    </div>
  );
}

export function ChartSkeleton({
  height = 250,
  variant = 'line',
}: {
  height?: number;
  variant?: 'line' | 'bars' | 'topology';
}) {
  if (variant === 'bars') {
    return (
      <div
        aria-busy="true"
        aria-label="Loading chart"
        style={{
          height,
          display: 'flex',
          alignItems: 'flex-end',
          gap: 6,
          padding: '8px 4px 16px',
        }}
      >
        {Array.from({ length: 24 }, (_, idx) => {
          const pct = 22 + ((idx * 37) % 62);
          return (
            <span
              key={idx}
              aria-hidden="true"
              className="sbx-skeleton"
              style={{
                flex: 1,
                height: `${pct}%`,
                borderRadius: 2,
              }}
            />
          );
        })}
      </div>
    );
  }

  if (variant === 'topology') {
    return (
      <div
        aria-busy="true"
        aria-label="Loading service topology"
        style={{
          height,
          minHeight: 280,
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(150px, 100%), 1fr))',
          justifyContent: 'space-around',
          alignItems: 'center',
          gap: 20,
          padding: 20,
          overflow: 'hidden',
        }}
      >
        <SkeletonBar width="100%" height={84} radius={7} />
        <div style={{ display: 'grid', gap: 20 }}>
          <SkeletonBar width="100%" height={84} radius={7} />
          <SkeletonBar width="100%" height={84} radius={7} />
        </div>
        <SkeletonBar width="100%" height={84} radius={7} />
      </div>
    );
  }

  return (
    <div
      aria-busy="true"
      aria-label="Loading time-series chart"
      style={{
        height,
        display: 'grid',
        alignContent: 'space-between',
        padding: '18px 24px 26px 54px',
        position: 'relative',
      }}
    >
      {[0, 1, 2, 3, 4].map((row) => (
        <div
          key={row}
          aria-hidden="true"
          style={{
            borderBottom: '1px dashed var(--border-hairline)',
            width: '100%',
            height: 1,
          }}
        />
      ))}
      <div
        aria-hidden="true"
        className="sbx-skeleton"
        style={{
          position: 'absolute',
          left: 54,
          right: 24,
          top: '36%',
          height: '32%',
          borderRadius: 6,
          opacity: 0.35,
        }}
      />
    </div>
  );
}

export function WorkspaceSkeleton() {
  return (
    <div
      aria-busy="true"
      aria-label="Loading workspace"
      style={{ display: 'flex', flexDirection: 'column', gap: 16 }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <SkeletonBar width={110} height={20} radius={5} />
        <SkeletonBar width={78} height={28} radius={6} />
      </div>

      <div className="sbx-posture-strip">
        <div className="sbx-posture-primary" style={{ minHeight: 136 }}>
          <SkeletonBar width={84} height={11} />
          <SkeletonBar width={68} height={30} radius={5} />
          <div style={{ display: 'flex', gap: 6 }}>
            <SkeletonBar width={38} height={18} radius={4} />
            <SkeletonBar width={38} height={18} radius={4} />
            <SkeletonBar width={38} height={18} radius={4} />
            <SkeletonBar width={38} height={18} radius={4} />
          </div>
          <SkeletonBar width="72%" height={11} />
        </div>
        {[0, 1, 2].map((cell) => (
          <div key={cell} className="sbx-posture-cell" style={{ minHeight: 136 }}>
            <SkeletonBar width={76} height={11} />
            <SkeletonBar width={96} height={22} radius={5} />
            <SkeletonBar width="78%" height={11} />
            <SkeletonBar width="65%" height={11} />
          </div>
        ))}
      </div>

      <div className="sbx-two-col">
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <SkeletonBar width={132} height={14} />
            <SkeletonBar width={96} height={14} />
          </div>
          <div className="sbx-table-wrap" style={{ minHeight: 220 }}>
            <table className="sbx-table sbx-table-compact">
              <tbody>
                <TableSkeleton columns={6} rows={4} />
              </tbody>
            </table>
          </div>
        </div>
        <div className="sbx-panel">
          <div className="sbx-panel-header">
            <SkeletonBar width={120} height={14} />
            <SkeletonBar width={56} height={24} radius={5} />
          </div>
          <div style={{ minHeight: 220, display: 'flex', flexDirection: 'column' }}>
            <div
              style={{
                padding: '9px 12px',
                borderBottom: '1px solid var(--border-hairline)',
                display: 'flex',
                justifyContent: 'space-between',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', gap: 6 }}>
                <SkeletonBar width={48} height={18} radius={4} />
                <SkeletonBar width={36} height={18} radius={4} />
                <SkeletonBar width={36} height={18} radius={4} />
                <SkeletonBar width={36} height={18} radius={4} />
              </div>
              <SkeletonBar width={110} height={16} radius={4} />
            </div>
            <div className="sbx-table-wrap">
              <table className="sbx-table sbx-table-compact">
                <tbody>
                  <TableSkeleton columns={4} rows={4} />
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      <div className="sbx-panel">
        <div className="sbx-panel-header">
          <SkeletonBar width={148} height={14} />
          <SkeletonBar width={96} height={24} radius={5} />
        </div>
        <div
          className="sbx-panel-body"
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(172px, 100%), 1fr))',
            gap: 8,
          }}
        >
          {Array.from({ length: 14 }, (_, idx) => (
            <SkeletonBar key={idx} width="100%" height={67} radius={5} />
          ))}
        </div>
      </div>

      <div className="sbx-two-col sbx-two-col-dense">
        {[0, 1].map((col) => (
          <div key={col} className="sbx-panel">
            <div className="sbx-panel-header">
              <SkeletonBar width={110} height={14} />
              <SkeletonBar width={76} height={24} radius={5} />
            </div>
            <div className="sbx-table-wrap" style={{ minHeight: 248 }}>
              <table className="sbx-table">
                <tbody>
                  <TableSkeleton columns={6} rows={6} />
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CommandSitrepSkeleton() {
  return (
    <div
      className="sbx-posture-strip"
      aria-busy="true"
      aria-label="Loading command sitrep"
    >
      <div className="sbx-posture-primary" style={{ minHeight: 122 }}>
        <SkeletonBar width={112} height={11} />
        <SkeletonBar width={56} height={30} radius={5} />
        <div style={{ display: 'flex', gap: 6 }}>
          <SkeletonBar width={58} height={18} radius={4} />
          <SkeletonBar width={52} height={18} radius={4} />
        </div>
      </div>
      {[0, 1, 2].map((idx) => (
        <div key={idx} className="sbx-posture-cell" style={{ minHeight: 122 }}>
          <SkeletonBar width={96} height={11} />
          <SkeletonBar width={82} height={22} radius={5} />
          <SkeletonBar width="80%" height={11} />
          <SkeletonBar width="64%" height={11} />
        </div>
      ))}
    </div>
  );
}

export function DossierSkeleton() {
  return (
    <div
      className="sbx-panel-body"
      aria-busy="true"
      aria-label="Loading asset dossier"
      style={{ display: 'grid', gap: 12 }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
        <SkeletonBar width="58%" height={18} />
        <SkeletonBar width={68} height={20} radius={4} />
      </div>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        <SkeletonBar width={104} height={20} radius={4} />
        <SkeletonBar width={94} height={20} radius={4} />
        <SkeletonBar width={116} height={20} radius={4} />
      </div>
      <SkeletonBar width="100%" height={92} radius={6} />
      <SkeletonBar width="100%" height={68} radius={6} />
    </div>
  );
}
