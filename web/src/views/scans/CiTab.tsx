import React from 'react';
import { CiSnippets, type CiSnippetTab } from '../../components/shared';

export interface CiTabProps {
  ciTab: CiSnippetTab;
  tabInstant: boolean;
  onCiTabChange: (next: CiSnippetTab) => void;
}

export function CiTab({ ciTab, tabInstant, onCiTabChange }: CiTabProps): React.JSX.Element {
  return (
    <div
      key="ci"
      className="sbx-tab-stage"
      data-instant={tabInstant ? 'true' : 'false'}
      style={{ minWidth: 0 }}
    >
      <CiSnippets value={ciTab} onValueChange={onCiTabChange} />
    </div>
  );
}
