import { useMemo } from 'react';
import {
  Select as UiSelect,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectItemText,
  SelectTrigger,
  SelectValue,
} from '@ui-sdk/react/select';
import { IconCheck, IconChevronDown } from './Icons';

export interface SelectChangeDetails {
  source?: string;
  reason?: string;
  cancel?: () => void;
}

export interface SelectOption<T extends string | number = string> {
  value: T;
  label: string;
  hint?: string;
}

interface SelectProps<T extends string | number = string> {
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (value: T, details?: SelectChangeDetails) => void;
  ariaLabel: string;
  align?: 'left' | 'right';
  mono?: boolean;
  disabled?: boolean;
  className?: string;
  minMenuWidth?: number;
  'data-agent-confirm'?: string;
}

export function Select<T extends string | number = string>({
  value,
  options,
  onChange,
  ariaLabel,
  align = 'left',
  mono = false,
  disabled = false,
  className = '',
  minMenuWidth = 176,
  'data-agent-confirm': agentConfirm,
}: SelectProps<T>) {
  const stringValue = String(value);
  const selectedOption = useMemo(
    () => options.find((o) => String(o.value) === stringValue) ?? options[0],
    [options, stringValue],
  );
  const selectItems = useMemo(
    () => options.map((o) => ({ value: String(o.value), label: o.label })),
    [options],
  );
  const mappedValue = selectedOption ? String(selectedOption.value) : null;
  const resolvedContainer = typeof document !== 'undefined' ? document.body : undefined;
  const isDisabled = disabled || options.length === 0;
  const computedAriaLabel = selectedOption?.label
    ? `${selectedOption.label} — ${ariaLabel}`
    : ariaLabel;

  return (
    <div className={`sbx-select-root ${className}`.trim()}>
      <UiSelect<string>
        value={mappedValue}
        items={selectItems}
        virtualFocus={true}
        disabled={isDisabled}
        container={resolvedContainer}
        onValueChange={(nextKey, details) => {
          if (nextKey === null) {
            details.cancel();
            return;
          }
          const matched = options.find((o) => String(o.value) === nextKey);
          if (!matched) {
            details.cancel();
            return;
          }
          onChange(matched.value, details);
        }}
      >
        <SelectTrigger
          type="button"
          aria-label={computedAriaLabel}
          data-agent-confirm={agentConfirm}
          disabled={isDisabled}
          className={`sbx-select-trigger ${mono ? 'mono' : ''}`.trim()}
        >
          <SelectValue
            className="sbx-select-value"
            placeholder={selectedOption?.label ?? ''}
          >
            {selectedOption?.label ?? ''}
          </SelectValue>
          <span className="sbx-select-chevron" aria-hidden="true">
            <IconChevronDown size={12} />
          </span>
        </SelectTrigger>

        <SelectContent
          sideOffset={4}
          collisionPadding={12}
          align={align === 'right' ? 'end' : 'start'}
          alignItemWithTrigger={false}
          container={resolvedContainer}
          className={`sbx-select-menu ${mono ? 'mono' : ''}`.trim()}
          style={{ minWidth: `min(${minMenuWidth}px, calc(100vw - 24px))` }}
        >
          {options.map((opt) => (
            <SelectItem
              key={String(opt.value)}
              value={String(opt.value)}
              label={opt.label}
              className="sbx-select-option"
            >
              <SelectItemText className="sbx-select-option-label">
                {opt.label}
              </SelectItemText>
              <span className="sbx-select-option-meta">
                {opt.hint && <span className="sbx-select-option-hint">{opt.hint}</span>}
                <SelectItemIndicator keepMounted className="sbx-select-check">
                  {String(opt.value) === mappedValue ? <IconCheck size={12} /> : null}
                </SelectItemIndicator>
              </span>
            </SelectItem>
          ))}
        </SelectContent>
      </UiSelect>
    </div>
  );
}
