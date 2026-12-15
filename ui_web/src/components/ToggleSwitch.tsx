import React from 'react';

interface Props {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel?: string;
  accent?: 'emerald' | 'cyan';
  disabled?: boolean;
}

export const ToggleSwitch: React.FC<Props> = ({
  checked,
  onChange,
  ariaLabel,
  accent = 'emerald',
  disabled = false,
}) => {
  const checkedBg = accent === 'cyan' ? 'peer-checked:bg-cyan-500' : 'peer-checked:bg-emerald-500';
  return (
    <label className={`relative inline-flex items-center shrink-0 ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}`}>
      <input
        type="checkbox"
        aria-label={ariaLabel}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="sr-only peer"
      />
      <div
        className={`w-9 h-5 bg-slate-700/90 rounded-full peer-focus-visible:ring-2 peer-focus-visible:ring-cyan-400 ${checkedBg} transition-colors after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:shadow-sm after:transition-transform peer-checked:after:translate-x-4`}
      />
    </label>
  );
};
