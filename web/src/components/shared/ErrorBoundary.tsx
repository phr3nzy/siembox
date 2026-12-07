import React from 'react';
import { copyToClipboard } from '@siembox/ui/dom';
import { IconCheck, IconCopy, IconRefresh, toast } from '@siembox/ui/react';

export interface ErrorBoundaryProps {
  children: React.ReactNode;
  fallbackTitle?: string;
  onReset?: () => void;
  resetKey?: string | number;
}

interface ErrorBoundaryState {
  error: Error | null;
  copied: boolean;
}

/**
 * Plain React ErrorBoundary providing Retry and Copy error actions.
 */
export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  private copyTimer: number | null = null;

  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { error: null, copied: false };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error, copied: false };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null, copied: false });
    }
  }

  componentWillUnmount(): void {
    if (this.copyTimer !== null) {
      window.clearTimeout(this.copyTimer);
      this.copyTimer = null;
    }
  }

  private handleRetry = (): void => {
    this.setState({ error: null, copied: false });
    this.props.onReset?.();
  };

  private handleCopyError = async (): Promise<void> => {
    const { error } = this.state;
    if (!error) return;
    const payload = [error.name ? `${error.name}: ${error.message}` : error.message, error.stack]
      .filter(Boolean)
      .join('\n');
    const ok = await copyToClipboard(payload);
    if (!ok) {
      toast.error('Unable to copy error details.');
      return;
    }
    this.setState({ copied: true });
    toast.success('Copied error details');
    if (this.copyTimer !== null) {
      window.clearTimeout(this.copyTimer);
    }
    this.copyTimer = window.setTimeout(() => {
      this.copyTimer = null;
      this.setState({ copied: false });
    }, 1800);
  };

  render(): React.ReactNode {
    const { error, copied } = this.state;
    if (!error) {
      return this.props.children;
    }

    return (
      <div className="sbx-panel sbx-empty-state" role="alert">
        <p className="sbx-empty-state-title">
          {this.props.fallbackTitle ?? 'This view encountered an unexpected error.'}
        </p>
        <p className="sbx-empty-state-detail mono">{error.message || 'Unknown error'}</p>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="sbx-btn sbx-btn-primary sbx-btn-xs"
            onClick={this.handleRetry}
          >
            <IconRefresh size={12} /> Retry
          </button>
          <button
            type="button"
            className="sbx-btn sbx-btn-xs"
            onClick={() => void this.handleCopyError()}
          >
            {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
            {copied ? 'Copied' : 'Copy error'}
          </button>
        </div>
      </div>
    );
  }
}
