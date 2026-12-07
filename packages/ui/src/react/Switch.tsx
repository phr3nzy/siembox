import { useId } from 'react';
import { Switch as UiSwitch, SwitchThumb } from '@ui-sdk/react/switch';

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
      <UiSwitch
        id={switchId}
        checked={checked}
        disabled={disabled}
        aria-labelledby={labelId}
        className="sbx-switch"
        onCheckedChange={(nextChecked, details) => {
          if (disabled) {
            details.cancel();
            return;
          }
          onChange(nextChecked);
        }}
      >
        <SwitchThumb className="sbx-switch-thumb" />
      </UiSwitch>
      <label id={labelId} htmlFor={switchId} className="sbx-switch-label">
        {label}
      </label>
    </div>
  );
}
