import React, { useState } from 'react';
import { Download, HardDrive, Server, Shield, Upload } from 'lucide-react';
import { bridge } from '../lib/bridge';
import type { EngineStatus, GlobalSettings, ZenithConfig } from '../lib/types';
import { ToggleSwitch } from './ToggleSwitch';
import { InfoTip } from './Tooltip';

interface Props {
  status: EngineStatus;
  settings: GlobalSettings;
  onUpdateSettings: (next: GlobalSettings) => Promise<void>;
  onImportConfig: (cfg: ZenithConfig) => Promise<void>;
  onRefreshStatus: () => Promise<void>;
}

export const SettingsView: React.FC<Props> = ({
  status,
  settings,
  onUpdateSettings,
  onImportConfig,
  onRefreshStatus,
}) => {
  const [msg, setMsg] = useState<string>('');
  const [busy, setBusy] = useState(false);

  const handleExport = async () => {
    try {
      const { json } = await bridge.exportConfig();
      const res = await bridge.saveJsonFile(json);
      if (res?.path) setMsg(`Exported profile to ${res.path}`);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    }
  };

  const handleImport = async () => {
    try {
      const res = await bridge.openJsonFile();
      if (!res?.content) return;
      const parsed = JSON.parse(res.content) as ZenithConfig;
      await onImportConfig(parsed);
      setMsg(`Imported profile from ${res.path}`);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    }
  };

  const toggleService = async () => {
    setBusy(true);
    setMsg('');
    try {
      if (status.is_service_installed) {
        await bridge.uninstallService();
        setMsg('ZenithFirewallService uninstalled.');
      } else {
        await bridge.installService();
        setMsg('ZenithFirewallService installed and running.');
      }
      await onRefreshStatus();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const ToggleRow: React.FC<{
    title: string;
    tip: string;
    checked: boolean;
    onChange: (v: boolean) => void;
  }> = ({ title, tip, checked, onChange }) => (
    <div className="flex items-center justify-between gap-4 py-3 border-b border-slate-800/70 last:border-b-0">
      <div className="flex items-center gap-2 min-w-0">
        <span className="text-xs font-semibold text-white">{title}</span>
        <InfoTip text={tip} />
      </div>
      <ToggleSwitch checked={checked} onChange={onChange} accent="cyan" ariaLabel={title} />
    </div>
  );

  return (
    <div className="space-y-5 max-w-4xl">
      <div className="flex items-center gap-2">
        <h2 className="text-base font-bold text-white">Settings & Portability</h2>
        <InfoTip
          side="bottom"
          text="Configure global leak guards, portable rule import/export across computers, or optional LocalSystem service mode."
        />
      </div>

      {msg && (
        <div className="p-3 rounded-xl bg-cyan-950/35 border border-cyan-500/40 text-xs text-cyan-200">{msg}</div>
      )}

      {/* Firewall Policy & Leak Guards */}
      <div className="rounded-2xl p-5 bg-slate-900/75 border border-slate-800/80 space-y-1">
        <div className="text-xs font-bold text-cyan-300 uppercase tracking-wider flex items-center gap-2 mb-2">
          <Shield className="w-4 h-4" /> Firewall & Leak Guards
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 py-3 border-b border-slate-800/70">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-white">Default Mode for Unlisted Apps</span>
            <InfoTip text="Choose whether apps without explicit rules connect normally, trigger an interactive Ask prompt, or are blocked until whitelisted." />
          </div>
          <select
            value={settings.unknown_app_mode}
            onChange={(e) =>
              onUpdateSettings({
                ...settings,
                unknown_app_mode: e.target.value as GlobalSettings['unknown_app_mode'],
              })
            }
            className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white shrink-0 whitespace-nowrap"
          >
            <option value="ALLOW_DEFAULT">Permissive (Rule-Based)</option>
            <option value="PROMPT">Ask on First Connect</option>
            <option value="BLOCK_DEFAULT">Strict Whitelist (Block Unknown)</option>
          </select>
        </div>

        <ToggleRow
          title="Block IPv6 Leaks on VPN Rules"
          tip="Drops outbound IPv6 packets for VPN-locked apps whenever the chosen VPN adapter only provides IPv4."
          checked={settings.block_ipv6_globally_on_vpn}
          onChange={(v) => onUpdateSettings({ ...settings, block_ipv6_globally_on_vpn: v })}
        />

        <ToggleRow
          title="Prevent DoH / DoT DNS Bypass"
          tip="Blocks DNS-over-TLS (port 853) and direct public DoH endpoints on non-VPN adapters so protected apps & domains cannot bypass tunnel DNS."
          checked={settings.block_doh_bypass}
          onChange={(v) => onUpdateSettings({ ...settings, block_doh_bypass: v })}
        />

        <ToggleRow
          title="Enforce TLS/SNI for Website Rules (Block QUIC Fallback)"
          tip="Drops QUIC UDP/443 when domain rules are active so browsers use TLS/TCP where SNI accurately identifies every website."
          checked={settings.block_quic_for_website_rules}
          onChange={(v) => onUpdateSettings({ ...settings, block_quic_for_website_rules: v })}
        />

        <ToggleRow
          title="Allow Local Network (LAN)"
          tip="Permits private RFC1918 subnets (192.168.x.x, 10.x.x.x, 172.16.x.x) for printers and LAN devices."
          checked={settings.allow_lan_globally}
          onChange={(v) => onUpdateSettings({ ...settings, allow_lan_globally: v })}
        />

        <div className="flex flex-wrap items-center justify-between gap-4 pt-3">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-white">Fallback Tunnel DNS</span>
            <InfoTip text="DNS resolver queried inside the VPN tunnel if that VPN adapter did not advertise its own DNS server." />
          </div>
          <input
            value={settings.vpn_dns_fallback}
            onChange={(e) => onUpdateSettings({ ...settings, vpn_dns_fallback: e.target.value })}
            className="w-36 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-300 tabular-mono"
          />
        </div>
      </div>

      {/* Portability & Background Service */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-2xl p-5 bg-slate-900/75 border border-slate-800/80 flex flex-col justify-between gap-4">
          <div className="flex items-center justify-between">
            <div className="text-xs font-bold text-cyan-300 uppercase tracking-wider flex items-center gap-2">
              <HardDrive className="w-4 h-4" /> Portable Profile
            </div>
            <InfoTip text="Rules use %LOCALAPPDATA% / %PROGRAMFILES% variables and vendor matchers so config.json carries across any Windows 10/11 PC." />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={handleExport}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-white flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              Export .json
            </button>
            <button
              onClick={handleImport}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-white flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5 text-emerald-400" />
              Import .json
            </button>
          </div>
        </div>

        <div className="rounded-2xl p-5 bg-slate-900/75 border border-slate-800/80 flex flex-col justify-between gap-4">
          <div className="flex items-center justify-between">
            <div className="text-xs font-bold text-cyan-300 uppercase tracking-wider flex items-center gap-2">
              <Server className="w-4 h-4" /> Background Service
            </div>
            <InfoTip text="Keeps your rules on all the time: after a restart, and when this window is closed. Locked apps are blocked from the moment Windows starts, until their VPN is up. Your current rules move to the service. Uninstall the service before you delete or move this folder." />
          </div>
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-300">
              <strong className={status.is_service_running ? 'text-emerald-400' : 'text-slate-400'}>
                {status.is_service_installed
                  ? status.is_service_running
                    ? 'Service Running'
                    : 'Installed (Stopped)'
                  : 'Portable Only'}
              </strong>
            </span>
            <button
              onClick={toggleService}
              disabled={busy}
              className={`px-3.5 py-2 rounded-xl text-xs font-bold border transition-colors ${
                status.is_service_installed
                  ? 'bg-rose-500/15 hover:bg-rose-500/25 border-rose-500/40 text-rose-200'
                  : 'bg-cyan-500/15 hover:bg-cyan-500/25 border-cyan-500/40 text-cyan-200'
              }`}
            >
              {busy ? 'Working...' : status.is_service_installed ? 'Uninstall Service' : 'Install Service'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
