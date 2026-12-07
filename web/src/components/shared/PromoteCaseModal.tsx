import React, { useEffect, useState } from 'react';
import { IconClose, Modal } from '@siembox/ui/react';

export interface PromoteCasePayload {
  title: string;
  assignee: string;
  description: string;
}

export interface PromoteCaseModalProps {
  open: boolean;
  onClose: () => void;
  ariaLabel: string;
  heading: string;
  initialTitle: string;
  initialAssignee?: string;
  initialDescription: string;
  notesLabel?: string;
  notesRows?: number;
  submitLabel?: string;
  submitting?: boolean;
  onSubmit: (payload: PromoteCasePayload) => void | Promise<void>;
}

/**
 * Shared Promote-to-Case modal for SiemView and ScansView.
 */
export function PromoteCaseModal({
  open,
  onClose,
  ariaLabel,
  heading,
  initialTitle,
  initialAssignee = 'soc@siembox.com',
  initialDescription,
  notesLabel = 'Investigation notes',
  notesRows = 4,
  submitLabel = 'Create case',
  submitting = false,
  onSubmit,
}: PromoteCaseModalProps): React.JSX.Element {
  const [title, setTitle] = useState(initialTitle);
  const [assignee, setAssignee] = useState(initialAssignee);
  const [description, setDescription] = useState(initialDescription);

  useEffect(() => {
    if (open) {
      setTitle(initialTitle);
      setAssignee(initialAssignee);
      setDescription(initialDescription);
    }
  }, [open, initialTitle, initialAssignee, initialDescription]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void onSubmit({ title, assignee, description });
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      ariaLabel={ariaLabel}
      width="min(520px, 94vw)"
      container={typeof document !== 'undefined' ? document.body : undefined}
    >
      <div className="sbx-panel-header">
        <span className="sbx-panel-title">{heading}</span>
        <button
          type="button"
          className="sbx-btn sbx-btn-xs"
          aria-label="Close dialog"
          onClick={onClose}
        >
          <IconClose size={12} />
        </button>
      </div>
      <form
        onSubmit={handleSubmit}
        className="sbx-panel-body"
        style={{ display: 'grid', gap: 10 }}
      >
        <label className="sbx-field">
          <span className="sbx-field-label">Case title</span>
          <input
            required
            className="sbx-input"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
        </label>
        <label className="sbx-field">
          <span className="sbx-field-label">Assignee</span>
          <input
            className="sbx-input mono"
            value={assignee}
            onChange={(e) => setAssignee(e.target.value)}
          />
        </label>
        <label className="sbx-field">
          <span className="sbx-field-label">{notesLabel}</span>
          <textarea
            rows={notesRows}
            className="sbx-textarea mono"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
          <button type="button" className="sbx-btn" onClick={onClose} disabled={submitting}>
            Cancel
          </button>
          <button type="submit" className="sbx-btn sbx-btn-primary" disabled={submitting}>
            {submitting ? 'Creating…' : submitLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
}
