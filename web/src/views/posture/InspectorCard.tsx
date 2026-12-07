import React, { useState } from 'react';
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible';

export interface InspectorCardProps {
  id: string;
  label: string;
  badge?: React.ReactNode;
  summary: React.ReactNode;
  expandedContent: React.ReactNode;
  actionLabel?: string;
  onAction?: () => void;
}

export function InspectorCard({
  id,
  label,
  badge,
  summary,
  expandedContent,
  actionLabel,
  onAction,
}: InspectorCardProps) {
  const [expanded, setExpanded] = useState(false);

  return (
    <Collapsible
      open={expanded}
      onOpenChange={(next) => setExpanded(next)}
      data-testid={`inspector-card-${id}`}
      className="sbx-inspector-card"
      data-expanded={expanded ? 'true' : 'false'}
    >
      <div className="sbx-inspector-card-head">
        <span className="sbx-inspector-card-label">{label}</span>
        {badge}
      </div>

      <div className={`sbx-inspector-card-body ${expanded ? 'is-expanded' : 'sbx-clamp-2'}`}>
        {expanded ? <CollapsiblePanel>{expandedContent}</CollapsiblePanel> : summary}
      </div>

      <div className="sbx-inspector-card-foot">
        <CollapsibleTrigger
          type="button"
          className="sbx-inspector-expand-btn"
          aria-label={`${expanded ? 'Collapse' : 'Expand'} ${label}`}
        >
          {expanded ? 'Collapse' : 'Expand'}
        </CollapsibleTrigger>
        {actionLabel && onAction && (
          <button
            type="button"
            className="sbx-link-btn"
            style={{ fontSize: 11 }}
            onClick={onAction}
          >
            {actionLabel}
          </button>
        )}
      </div>
    </Collapsible>
  );
}
