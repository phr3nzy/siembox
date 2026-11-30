import type { SiemboxApiClient } from '../api/client';
import type { CommandFocus, CommandRange, ScansTabId, SiemTabId } from '../types';

export interface CommandRouteSync {
  asset?: string | null;
  storyId?: string | null;
  focus?: CommandFocus | null;
  range?: CommandRange;
  replace?: boolean;
}

export interface CommandViewProps {
  api: SiemboxApiClient;
  isDemo?: boolean;
  initialAsset?: string;
  initialStoryId?: string;
  initialFocus?: CommandFocus;
  initialRange?: CommandRange;
  onSyncRoute?: (next: CommandRouteSync) => void;
  onJumpToTrace: (traceId: string, spanId?: string) => void;
  onJumpToTracesByService: (service?: string, mode?: 'waterfall' | 'topology') => void;
  onPivotExplorer: (query: string) => void;
  onJumpToSiem: (opts: {
    tab: SiemTabId;
    severity?: string;
    status?: string;
    technique?: string;
    filter?: string;
    caseId?: string;
    ruleId?: string;
  }) => void;
  onJumpToScans: (opts?: {
    tab?: ScansTabId;
    severity?: string;
    category?: string;
    scanner?: string;
    runtime?: boolean;
  }) => void;
}

export function CommandView(_props: CommandViewProps) {
  return (
    <div className="sbx-panel" data-testid="command-center-root">
      <div className="sbx-panel-header">
        <span className="sbx-panel-title">Command Center</span>
      </div>
    </div>
  );
}
