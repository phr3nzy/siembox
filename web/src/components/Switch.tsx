import { useId } from 'react';

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  disabled?: boolean;
}

export function Switch({ checked, onChange, label, disabled = false }: SwitchProps) {
  const switchId = useId();
  const labelId = useId();

  return (
    <div className="sbx-switch-row">
      <button
        id={switchId}
        type="button"
        role="checkbox"
        aria-checked={checked}
        aria-labelledby={labelId}
        disabled={disabled}
        className="sbx-switch"
        data-checked={checked ? 'true' : 'false'}
        onClick={() => onChange(!checked)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            onChange(!checked);
          }
        }}
      >
        <span className="sbx-switch-thumb" aria-hidden="true" />
      </button>
      <label id={labelId} htmlFor={switchId} className="sbx-switch-label">
        {label}
      </label>
    </div>
  );
}
