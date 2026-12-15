import React from 'react';
import type { AdapterInfo, AdapterSelector } from '../lib/types';

interface Props {
  value: AdapterSelector;
  adapters: AdapterInfo[];
  onChange: (next: AdapterSelector) => void;
  allowPrimaryOption?: boolean;
  allowDirectOption?: boolean;
  compact?: boolean;
  disabled?: boolean;
}

export const AdapterSelectorControl: React.FC<Props> = ({
  value,
  adapters,
  onChange,
  allowPrimaryOption = true,
  allowDirectOption = false,
  compact = false,
  disabled = false,
}) => {
  const vpnAdapters = adapters.filter(
    (a) =>
      a.category === 'VPN_COMMERCIAL' ||
      a.category === 'VPN_TUNNEL' ||
      a.category === 'VPN_RAS'
  );
  const hotspotAdapters = adapters.filter((a) => a.category === 'HOTSPOT_TETHER');
  const wanAdapters = adapters.filter((a) => a.category === 'PHYSICAL_WAN');
  const primaryPicker = !allowPrimaryOption && !allowDirectOption;

  const findCurrentValue = (): string => {
    if (value.mode === 'PRIMARY_VPN' && (allowPrimaryOption || primaryPicker)) return '__PRIMARY__';
    if (value.mode === 'DIRECT_WAN' && allowDirectOption) return '__DIRECT__';

    const candidate = adapters.find(
      (a) =>
        (value.preferred_guid && a.guid && a.guid === value.preferred_guid) ||
        (value.vendor_tag &&
          a.vendor_tag === value.vendor_tag &&
          (!value.description_pattern ||
            (a.description + ' ' + a.display_name)
              .toLowerCase()
              .includes(value.description_pattern.toLowerCase())))
    );
    if (candidate) return candidate.id;
    return '__NONE__';
  };

  const handleSelect = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value;
    if (val === '__NONE__') return;
    if (val === '__PRIMARY__') {
      onChange({
        mode: 'PRIMARY_VPN',
        vendor_tag: '',
        description_pattern: '',
        alias_pattern: '',
        preferred_guid: '',
      });
      return;
    }
    if (val === '__DIRECT__') {
      onChange({
        mode: 'DIRECT_WAN',
        vendor_tag: '',
        description_pattern: '',
        alias_pattern: '',
        preferred_guid: '',
      });
      return;
    }
    const chosen = adapters.find((a) => a.id === val);
    if (chosen) {
      onChange({
        mode: 'SPECIFIC_ADAPTER',
        vendor_tag: chosen.vendor_tag,
        description_pattern: chosen.description || chosen.display_name,
        alias_pattern: chosen.friendly_name,
        preferred_guid: chosen.guid,
      });
    }
  };

  return (
    <select aria-label={primaryPicker ? 'Primary VPN' : 'Choose network or VPN'}
      value={findCurrentValue()}
      onChange={handleSelect}
      disabled={disabled}
      className={`bg-slate-900/90 border border-slate-700/80 rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors min-w-[165px] max-w-full truncate ${
        compact ? 'px-2.5 py-1.5 text-xs' : 'px-3 py-2 text-sm'
      } disabled:opacity-50`}
    >
      {allowPrimaryOption && <option value="__PRIMARY__">Primary VPN</option>}
      {allowDirectOption && <option value="__DIRECT__">Direct Physical WAN</option>}
      {primaryPicker && <option value="__PRIMARY__">Auto · Primary VPN</option>}
      {findCurrentValue() === '__NONE__' && (
        <option value="__NONE__" disabled>{value.alias_pattern || value.vendor_tag || 'Selected network'} · Offline</option>
      )}
      {vpnAdapters.length > 0 && (
        <optgroup label="VPN Adapters">
          {vpnAdapters.map((a) => (
            <option key={a.id} value={a.id}>
              {a.is_up ? '● ' : '○ '}
              {a.display_name}
              {a.is_up && a.ipv4_addresses[0] ? ' · Connected' : ' · Offline'}
            </option>
          ))}
        </optgroup>
      )}
      {hotspotAdapters.length > 0 && (
        <optgroup label="Hotspot & Tether">
          {hotspotAdapters.map((a) => (
            <option key={a.id} value={a.id}>
              {a.is_up ? '● ' : '○ '}
              {a.display_name}
            </option>
          ))}
        </optgroup>
      )}
      {wanAdapters.length > 0 && (
        <optgroup label="Physical Interfaces">
          {wanAdapters.map((a) => (
            <option key={a.id} value={a.id}>
              {a.is_up ? '● ' : '○ '}
              {a.display_name}
              {a.is_up && a.ipv4_addresses[0] ? ' · Connected' : ''}
            </option>
          ))}
        </optgroup>
      )}
    </select>
  );
};
