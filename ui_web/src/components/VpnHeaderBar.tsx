import React from 'react';
import { ArrowDown, ArrowUp, Lock, Minimize2, Power, RefreshCw, Shield } from 'lucide-react';
import { bridge, formatBps } from '../lib/bridge';
import type { AdapterInfo, AdapterSelector, EngineStatus, GlobalSettings } from '../lib/types';
import { AdapterSelectorControl } from './AdapterSelectorControl';
import { InfoTip, Tooltip } from './Tooltip';

interface Props {
  status: EngineStatus;
  settings: GlobalSettings;
  adapters: AdapterInfo[];
  onUpdateSettings: (next: GlobalSettings) => void;
  onRefreshAdapters: () => void;
}

export const VpnHeaderBar: React.FC<Props> = ({
  status,
  settings,
  adapters,
  onUpdateSettings,
  onRefreshAdapters,
}) => {
  const toggleProtection = () => {
    onUpdateSettings({ ...settings, protection_enabled: !settings.protection_enabled });
  };

  const toggleGlobalKillSwitch = () => {
    onUpdateSettings({ ...settings, global_kill_switch: !settings.global_kill_switch });
  };

  const handlePrimaryVpnChange = (sel: AdapterSelector) => {
    onUpdateSettings({ ...settings, primary_vpn: sel });
  };

  return (
    <header className="min-h-15 shrink-0 bg-[#0b101d]/95 backdrop-blur border-b border-slate-800/80 px-5 py-2 flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-2.5 min-w-0">
        <Tooltip content="Pause or resume every rule. Pausing may let locked apps use your regular internet connection." side="bottom">
          <button
            onClick={toggleProtection}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-xl text-xs font-semibold border whitespace-nowrap transition-all ${
              settings.protection_enabled
                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                : 'bg-rose-500/15 border-rose-500/40 text-rose-300 hover:bg-rose-500/25'
            }`}
          >
            <Power className="w-3.5 h-3.5 shrink-0" />
            <span>{!status.engine_connected ? 'Disconnected' : status.last_error ? 'Check protection' : settings.protection_enabled ? 'Protection on' : 'Paused'}</span>
          </button>
        </Tooltip>

        <div className="flex items-center gap-2 bg-slate-900/90 border border-slate-800 rounded-xl px-2.5 py-1 max-w-full min-w-0">
          <Shield className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="text-[11px] text-slate-400 font-medium whitespace-nowrap">
            Primary VPN
          </span>
          <InfoTip side="bottom" text="Connect in your VPN app first. Choose its name here to update every rule set to Primary VPN. Auto may choose a different tunnel." />
          <AdapterSelectorControl
            value={settings.primary_vpn}
            adapters={adapters}
            onChange={handlePrimaryVpnChange}
            allowPrimaryOption={false}
            allowDirectOption={false}
            compact
          />
          <Tooltip content="VPN missing? Connect it in its own app, then click here to refresh this list." side="bottom">
            <button
              onClick={onRefreshAdapters}
              aria-label="Rescan VPN interfaces"
              className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800 transition-colors shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </Tooltip>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            onClick={toggleGlobalKillSwitch}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border whitespace-nowrap transition-all ${
              settings.global_kill_switch
                ? 'bg-amber-500/20 border-amber-500/50 text-amber-200'
                : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span>Global Lock: {settings.global_kill_switch ? 'ON' : 'OFF'}</span>
          </button>
          <InfoTip
            side="bottom"
            text="Leave this off to lock only selected apps and sites. Turning it on can cut internet access for the whole PC if the primary VPN disconnects."
          />
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        <Tooltip content="Current download and upload speeds for traffic routed by Zenith." side="bottom">
          <div className="flex items-center gap-3 px-3 py-1.5 rounded-xl bg-slate-900/80 border border-slate-800 text-xs tabular-mono">
            <span className="flex items-center gap-1 text-emerald-400">
              <ArrowDown className="w-3.5 h-3.5" />
              {formatBps(status.rx_bps)}
            </span>
            <span className="text-slate-700">|</span>
            <span className="flex items-center gap-1 text-cyan-400">
              <ArrowUp className="w-3.5 h-3.5" />
              {formatBps(status.tx_bps)}
            </span>
          </div>
        </Tooltip>

        {bridge.isWebView() && (
          <Tooltip content="Hide this window and keep Zenith running. Use the icon near the Windows clock to return." side="bottom">
            <button
              onClick={() => bridge.hideToTray()}
              aria-label="Minimize to tray"
              className="p-2 rounded-xl bg-slate-900/80 border border-slate-800 text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            >
              <Minimize2 className="w-4 h-4" />
            </button>
          </Tooltip>
        )}
      </div>
    </header>
  );
};
