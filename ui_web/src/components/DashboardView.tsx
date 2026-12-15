import React from 'react';
import {
  Activity,
  CheckCircle2,
  Globe,
  Lock,
  Network,
  Radio,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
  Wifi,
} from 'lucide-react';
import { formatBps, formatBytes } from '../lib/bridge';
import type { AdapterInfo, EngineStatus, ZenithConfig } from '../lib/types';
import { InfoTip, Tooltip } from './Tooltip';
import { VendorIcon } from './VendorIcon';

interface Props {
  status: EngineStatus;
  config: ZenithConfig;
  adapters: AdapterInfo[];
  rxHistory: number[];
  txHistory: number[];
  onSetPrimaryVpn: (adapter: AdapterInfo) => void;
  onNavigate: (tab: 'apps' | 'websites' | 'diagnostics') => void;
}

function buildSparkGeometry(values: number[], width: number, height: number, maxVal: number) {
  if (values.length < 2) return { line: '', area: '' };
  const step = width / Math.max(1, values.length - 1);
  const pts = values.map((v, i) => {
    const x = i * step;
    const y = height - (Math.min(v, maxVal) / maxVal) * (height - 10) - 5;
    return [x, y] as const;
  });
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
  const area = `${line} L ${width.toFixed(1)} ${height} L 0 ${height} Z`;
  return { line, area };
}

function categoryBadge(cat: AdapterInfo['category']): { label: string; cls: string } {
  switch (cat) {
    case 'VPN_COMMERCIAL':
      return { label: 'VPN', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30' };
    case 'VPN_TUNNEL':
      return { label: 'Tunnel', cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30' };
    case 'VPN_RAS':
      return { label: 'RAS VPN', cls: 'bg-violet-500/15 text-violet-300 border-violet-500/30' };
    case 'HOTSPOT_TETHER':
      return { label: 'Hotspot', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' };
    case 'PHYSICAL_WAN':
      return { label: 'Physical', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' };
    default:
      return { label: 'Virtual', cls: 'bg-slate-700/40 text-slate-400 border-slate-700' };
  }
}

export const DashboardView: React.FC<Props> = ({
  status,
  config,
  adapters,
  rxHistory,
  txHistory,
  onSetPrimaryVpn,
  onNavigate,
}) => {
  const vpnOnlyApps = config.app_rules.filter((r) => r.enabled && r.action === 'VPN_ONLY').length;
  const vpnOnlyWebsites = config.website_rules.filter((r) => r.enabled && r.action === 'VPN_ONLY').length;

  const visibleAdapters = adapters.filter((a) => a.category !== 'VIRTUAL_OTHER');
  const maxRate = Math.max(1024 * 64, ...rxHistory, ...txHistory);
  const rxGeo = buildSparkGeometry(rxHistory, 460, 96, maxRate);
  const txGeo = buildSparkGeometry(txHistory, 460, 96, maxRate);

  const isSelectedPrimary = (a: AdapterInfo) => {
    const p = config.settings.primary_vpn;
    if (p.preferred_guid && a.guid && p.preferred_guid === a.guid) return true;
    if (p.vendor_tag && p.vendor_tag === a.vendor_tag) {
      if (!p.description_pattern) return true;
      return (a.description + ' ' + a.display_name)
        .toLowerCase()
        .includes(p.description_pattern.toLowerCase());
    }
    return false;
  };

  return (
    <div className="space-y-5">
      {!config.app_rules.length && !config.website_rules.length && (
        <section className="rounded-2xl border border-cyan-500/30 bg-cyan-500/5 p-5">
          <h2 className="text-xl font-semibold text-white">Pick your VPN, then lock your apps</h2>
          <p className="mt-2 text-sm text-slate-300">Connect your VPN and choose it above. Select one or more apps to lock. Other apps keep their usual connection unless Global Lock is on.</p>
          <button className="mt-4 rounded-lg bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950" onClick={() => onNavigate('apps')}>Lock an app</button>
        </section>
      )}
      {/* Hero Protection + Live Telemetry Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div
          className={`lg:col-span-2 rounded-2xl p-5 border flex flex-col justify-between ${
            !config.settings.protection_enabled
              ? 'bg-rose-950/20 border-rose-500/40'
              : status.active_primary_vpn_up
              ? 'bg-gradient-to-br from-slate-900/95 via-slate-900/90 to-emerald-950/30 border-emerald-500/35'
              : 'bg-gradient-to-br from-slate-900/95 via-slate-900/90 to-amber-950/30 border-amber-500/40'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div
                className={`w-12 h-12 rounded-2xl flex items-center justify-center border shrink-0 ${
                  !config.settings.protection_enabled
                    ? 'bg-rose-500/15 border-rose-500/40 text-rose-400'
                    : status.active_primary_vpn_up
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-400'
                    : 'bg-amber-500/15 border-amber-500/40 text-amber-400'
                }`}
              >
                {status.active_primary_vpn_up ? (
                  <ShieldCheck className="w-7 h-7" />
                ) : (
                  <ShieldAlert className="w-7 h-7" />
                )}
              </div>

              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-bold text-white">
                    {!status.engine_connected ? 'Waiting for the engine' : !config.settings.protection_enabled
                      ? 'Firewall Paused'
                      : status.active_primary_vpn_up
                      ? status.active_primary_vpn_name
                      : 'Primary VPN offline'}
                  </h2>
                  <span
                    className={`px-2 py-0.5 text-[10px] font-bold rounded-full border ${
                      !config.settings.protection_enabled
                        ? 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                        : status.active_primary_vpn_up
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                        : 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                    }`}
                  >
                    {!config.settings.protection_enabled
                      ? 'PAUSED'
                      : !status.engine_connected ? 'NOT VERIFIED'
                      : status.active_primary_vpn_up
                      ? 'TUNNEL ACTIVE'
                      : 'VPN OFFLINE'}
                  </span>
                  <InfoTip
                    side="bottom"
                    text={
                      status.active_primary_vpn_up
                        ? 'The selected VPN is connected. Check your rules and run a leak audit.'
                        : 'Check your VPN connection before using locked apps.'
                    }
                  />
                </div>

                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <button
                    onClick={() => onNavigate('apps')}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-xs font-semibold transition-colors"
                  >
                    + Apps ({config.app_rules.length})
                  </button>
                  <button
                    onClick={() => onNavigate('websites')}
                    className="px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold transition-colors"
                  >
                    + Websites ({config.website_rules.length})
                  </button>
                  <button
                    onClick={() => onNavigate('diagnostics')}
                    className="px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5 transition-colors"
                  >
                    <Stethoscope className="w-3.5 h-3.5 text-cyan-400" />
                    Leak Audit
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Stat Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-5 pt-4 border-t border-slate-800/70">
            <Tooltip content="Applications locked exclusively to a VPN tunnel">
              <div className="w-full bg-slate-950/55 rounded-xl px-3 py-2.5 border border-slate-800/60">
                <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <Lock className="w-3 h-3 text-emerald-400" />
                  Apps Locked
                </div>
                <div className="text-lg font-bold text-white tabular-mono mt-0.5">{vpnOnlyApps}</div>
              </div>
            </Tooltip>

            <Tooltip content="Websites and address ranges assigned to a VPN">
              <div className="w-full bg-slate-950/55 rounded-xl px-3 py-2.5 border border-slate-800/60">
                <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <Globe className="w-3 h-3 text-cyan-400" />
                  Sites Locked
                </div>
                <div className="text-lg font-bold text-white tabular-mono mt-0.5">{vpnOnlyWebsites}</div>
              </div>
            </Tooltip>

            <Tooltip content="Packets & leak attempts dropped by Kill Switch or Firewall">
              <div className="w-full bg-slate-950/55 rounded-xl px-3 py-2.5 border border-slate-800/60">
                <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <Shield className="w-3 h-3 text-amber-400" />
                  Blocked Leaks
                </div>
                <div className="text-lg font-bold text-amber-300 tabular-mono mt-0.5">
                  {status.total_blocked_packets.toLocaleString()}
                </div>
              </div>
            </Tooltip>

            <Tooltip content="Live TCP & UDP connections actively steered by Zenith">
              <div className="w-full bg-slate-950/55 rounded-xl px-3 py-2.5 border border-slate-800/60">
                <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <Activity className="w-3 h-3 text-indigo-400" />
                  Active Flows
                </div>
                <div className="text-lg font-bold text-white tabular-mono mt-0.5">
                  {status.active_proxied_tcp + status.active_proxied_udp}
                </div>
              </div>
            </Tooltip>
          </div>
        </div>

        {/* Live Throughput Card */}
        <div className="rounded-2xl p-5 bg-slate-900/75 border border-slate-800/80 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5">
              <span className="text-xs font-bold text-slate-200">Tunnel Throughput</span>
              <InfoTip text="Real-time RX/TX bandwidth across WinDivert-steered connections" />
            </div>
            <Radio className="w-4 h-4 text-cyan-400" />
          </div>

          <div className="my-3 bg-slate-950/75 rounded-xl p-2 border border-slate-800/70">
            <svg viewBox="0 0 460 96" className="w-full h-24 overflow-visible">
              <defs>
                <linearGradient id="rxFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10b981" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#10b981" stopOpacity="0" />
                </linearGradient>
                <linearGradient id="txFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.22" />
                  <stop offset="100%" stopColor="#06b6d4" stopOpacity="0" />
                </linearGradient>
              </defs>
              <line x1="0" y1="24" x2="460" y2="24" stroke="#1e293b" strokeDasharray="3 3" />
              <line x1="0" y1="48" x2="460" y2="48" stroke="#1e293b" strokeDasharray="3 3" />
              <line x1="0" y1="72" x2="460" y2="72" stroke="#1e293b" strokeDasharray="3 3" />
              {rxGeo.area && <path d={rxGeo.area} fill="url(#rxFill)" />}
              {txGeo.area && <path d={txGeo.area} fill="url(#txFill)" />}
              {rxGeo.line && <path d={rxGeo.line} fill="none" stroke="#10b981" strokeWidth="2.2" />}
              {txGeo.line && <path d={txGeo.line} fill="none" stroke="#06b6d4" strokeWidth="1.8" />}
            </svg>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs tabular-mono">
            <div className="bg-slate-950/55 rounded-lg px-3 py-2 border border-slate-800/70">
              <div className="text-slate-400 text-[10px]">RX SPEED</div>
              <div className="text-emerald-400 font-bold text-sm">{formatBps(status.rx_bps)}</div>
              <div className="text-slate-500 text-[10px]">{formatBytes(status.total_bytes_rx)}</div>
            </div>
            <div className="bg-slate-950/55 rounded-lg px-3 py-2 border border-slate-800/70">
              <div className="text-slate-400 text-[10px]">TX SPEED</div>
              <div className="text-cyan-400 font-bold text-sm">{formatBps(status.tx_bps)}</div>
              <div className="text-slate-500 text-[10px]">{formatBytes(status.total_bytes_tx)}</div>
            </div>
          </div>
        </div>
      </div>

      {/* System VPNs & Network Interfaces Grid */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white">System VPNs & Interfaces</h3>
            <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300 tabular-mono">
              {visibleAdapters.length}
            </span>
            <InfoTip text="Automatically detects ExpressVPN, Windscribe, Hide.me, Hotspot Shield, Tailscale, WireGuard, OpenVPN, Mobile Hotspots, and physical NICs." />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {visibleAdapters.map((a) => {
            const badge = categoryBadge(a.category);
            const selected = isSelectedPrimary(a);
            const isVpnLike =
              a.category === 'VPN_COMMERCIAL' ||
              a.category === 'VPN_TUNNEL' ||
              a.category === 'VPN_RAS' ||
              a.category === 'HOTSPOT_TETHER';

            return (
              <div
                key={a.id}
                className={`rounded-xl p-4 border transition-all ${
                  selected
                    ? 'bg-cyan-950/20 border-cyan-500/50 shadow-md shadow-cyan-950/30'
                    : 'bg-slate-900/70 border-slate-800/80 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <VendorIcon vendorTag={a.vendor_tag} category={a.category} isUp={a.is_up} />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-white truncate">{a.display_name}</div>
                      <Tooltip content={a.description || a.friendly_name}>
                        <div className="text-[11px] text-slate-400 truncate max-w-[190px]">
                          {a.description || a.friendly_name}
                        </div>
                      </Tooltip>
                    </div>
                  </div>
                  <span className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border shrink-0 ${badge.cls}`}>
                    {badge.label}
                  </span>
                </div>

                <div className="mt-3 pt-2.5 border-t border-slate-800/60 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] tabular-mono">
                  <div className="text-slate-500">IPv4</div>
                  <div className="text-right text-cyan-300 truncate">{a.ipv4_addresses[0] || '—'}</div>
                  <div className="text-slate-500">DNS</div>
                  <div className="text-right text-slate-300 truncate">{a.dns_v4[0] || '—'}</div>
                  {a.if_index > 0 && (
                    <>
                      <div className="text-slate-500">Traffic</div>
                      <div className="text-right text-slate-400">
                        {formatBytes(a.rx_bytes)} / {formatBytes(a.tx_bytes)}
                      </div>
                    </>
                  )}
                </div>

                <div className="mt-3 pt-2.5 border-t border-slate-800/70 flex items-center justify-between gap-2">
                  <span className="text-[10px] font-semibold flex items-center gap-1">
                    {a.is_default_route ? (
                      <span className="text-emerald-400 flex items-center gap-1">
                        <Wifi className="w-3 h-3" /> Default Route
                      </span>
                    ) : (
                      <span className="text-slate-500">
                        {a.is_up ? `Ready · if#${a.if_index}` : a.is_installed_only ? 'Installed' : 'Offline'}
                      </span>
                    )}
                  </span>

                  {isVpnLike && (
                    <button
                      onClick={() => onSetPrimaryVpn(a)}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold transition-colors flex items-center gap-1 ${
                        selected
                          ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                          : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                      }`}
                    >
                      {selected ? (
                        <>
                          <CheckCircle2 className="w-3 h-3" /> Primary
                        </>
                      ) : (
                        'Set Primary'
                      )}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {status.last_error && (
        <div className="rounded-xl p-3 bg-amber-950/30 border border-amber-500/40 text-xs text-amber-200">
          <strong>Engine:</strong> {status.last_error}
        </div>
      )}
    </div>
  );
};
