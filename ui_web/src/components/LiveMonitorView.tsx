import React, { useMemo, useState } from 'react';
import { Activity, Lock, Pause, Play, Search, ShieldBan, Trash2, Wifi } from 'lucide-react';
import type { AppRule, FlowEvent, RuleAction } from '../lib/types';
import { AppIcon } from './AppIcon';
import { InfoTip, Tooltip } from './Tooltip';

interface Props {
  flows: FlowEvent[];
  onClearFlows: () => void;
  onQuickAppRule: (rule: AppRule) => Promise<void>;
}

function actionBadge(action: string): string {
  if (action === 'VPN_ROUTED' || action === 'DNS_VPN') {
    return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
  }
  if (action === 'DIRECT_BYPASS') {
    return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35';
  }
  if (action === 'BLOCKED_KILLSWITCH' || action === 'DNS_BLOCKED') {
    return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  }
  if (action === 'BLOCKED_FIREWALL') {
    return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  }
  return 'bg-slate-800 text-slate-300 border-slate-700';
}

export const LiveMonitorView: React.FC<Props> = ({ flows, onClearFlows, onQuickAppRule }) => {
  const [search, setSearch] = useState('');
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<'ALL' | 'VPN' | 'BLOCKED' | 'DNS'>('ALL');
  const [snapshotFlows, setSnapshotFlows] = useState<FlowEvent[]>([]);

  const displayed = paused ? snapshotFlows : flows;

  const togglePause = () => {
    if (!paused) setSnapshotFlows(flows);
    setPaused(!paused);
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...displayed]
      .reverse()
      .filter((f) => {
        if (filter === 'VPN' && f.action_taken !== 'VPN_ROUTED' && f.action_taken !== 'DNS_VPN') {
          return false;
        }
        if (filter === 'BLOCKED' && !f.action_taken.includes('BLOCKED')) {
          return false;
        }
        if (filter === 'DNS' && f.protocol !== 'DNS') {
          return false;
        }
        if (!q) return true;
        return (
          f.app_name.toLowerCase().includes(q) ||
          f.exe_path.toLowerCase().includes(q) ||
          f.domain_sni.toLowerCase().includes(q) ||
          f.remote_addr.toLowerCase().includes(q)
        );
      })
      .slice(0, 200);
  }, [displayed, search, filter]);

  const quickCreateRule = (f: FlowEvent, action: RuleAction) => {
    if (!f.exe_path) return;
    onQuickAppRule({
      id: '',
      enabled: true,
      display_name: f.app_name || f.exe_path.split('\\').pop() || 'App',
      match_type: 'PORTABLE_PATH',
      pattern: f.exe_path,
      raw_path_hint: f.exe_path,
      action,
      target_adapter: {
        mode: action === 'DIRECT_ONLY' ? 'DIRECT_WAN' : 'PRIMARY_VPN',
        vendor_tag: '',
        description_pattern: '',
        alias_pattern: '',
        preferred_guid: '',
      },
      allow_lan: true,
      block_ipv6_leak: true,
      force_vpn_dns: true,
      kill_existing_on_drop: true,
      include_children: true,
      notes: 'Created from Live Monitor',
      hit_count: 0,
      blocked_count: 0,
    });
  };

  return (
    <div className="space-y-4 h-full flex flex-col">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-bold text-white">Live Connection Monitor</h2>
          <InfoTip
            side="bottom"
            text="Search for an app to see recent connections. Pause freezes the list while protection continues. Row actions change the app’s rules."
          />
        </div>

        <div className="flex items-center gap-2">
          <Tooltip content={paused ? 'Resume live stream' : 'Freeze current log'}>
            <button
              onClick={togglePause}
              className={`px-3 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1.5 ${
                paused
                  ? 'bg-amber-500/20 border-amber-500/40 text-amber-200'
                  : 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
              }`}
            >
              {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              {paused ? 'Resume' : 'Pause'}
            </button>
          </Tooltip>
          <Tooltip content="Clear the entries shown in this window. Your rules stay in place.">
            <button
              onClick={onClearFlows}
              className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-slate-900 border border-slate-700 text-slate-300 hover:text-white flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear
            </button>
          </Tooltip>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by app, domain, or IP..."
            className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="flex gap-1 bg-slate-900 border border-slate-800 rounded-xl p-1">
          {(['ALL', 'VPN', 'BLOCKED', 'DNS'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setFilter(tab)}
              className={`px-2.5 py-1 rounded-lg text-xs font-semibold ${
                filter === tab ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="flex-1 rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 flex flex-col items-center justify-center p-10 text-center gap-2">
          <Activity className="w-8 h-8 text-slate-600" />
          <div className="text-xs font-semibold text-slate-400">No Matching Flows Yet</div>
        </div>
      ) : (
        <div className="flex-1 overflow-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-[#0b101d] border-b border-slate-800 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Application</th>
                <th className="py-2.5 px-3">Proto</th>
                <th className="py-2.5 px-3">Endpoint</th>
                <th className="py-2.5 px-3">Interface</th>
                <th className="py-2.5 px-3">Decision</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((f) => (
                <tr key={f.id} className="hover:bg-slate-800/35">
                  <td className="py-2 px-3 text-slate-500 tabular-mono whitespace-nowrap">
                    {new Date(f.timestamp_ms).toLocaleTimeString()}
                  </td>
                  <td className="py-2 px-3">
                    <div className="flex items-center gap-2 max-w-[200px]">
                      <AppIcon exePath={f.exe_path} size={22} />
                      <span className="font-semibold text-slate-200 truncate">{f.app_name || `PID ${f.pid}`}</span>
                    </div>
                  </td>
                  <td className="py-2 px-3 tabular-mono text-slate-400">{f.protocol}</td>
                  <td className="py-2 px-3 tabular-mono">
                    {f.domain_sni && <div className="text-cyan-300 font-semibold">{f.domain_sni}</div>}
                    <div className="text-slate-400 text-[11px]">
                      {f.remote_addr}:{f.remote_port}
                    </div>
                  </td>
                  <td className="py-2 px-3 text-slate-300 truncate max-w-[150px]">{f.target_adapter_name || '—'}</td>
                  <td className="py-2 px-3">
                    <span className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border ${actionBadge(f.action_taken)}`}>
                      {f.action_taken}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-right">
                    {f.exe_path && f.exe_path !== 'System' && (
                      <div className="inline-flex items-center gap-1">
                        <Tooltip content="Lock App to Primary VPN">
                          <button
                            onClick={() => quickCreateRule(f, 'VPN_ONLY')}
                            aria-label="Lock App to VPN"
                            className="p-1.5 rounded bg-emerald-500/10 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30"
                          >
                            <Lock className="w-3 h-3" />
                          </button>
                        </Tooltip>
                        <Tooltip content="Use the regular connection for this app. This can expose your usual public IP.">
                          <button
                            onClick={() => quickCreateRule(f, 'DIRECT_ONLY')}
                            aria-label="Bypass VPN"
                            className="p-1.5 rounded bg-cyan-500/10 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30"
                          >
                            <Wifi className="w-3 h-3" />
                          </button>
                        </Tooltip>
                        <Tooltip content="Block App">
                          <button
                            onClick={() => quickCreateRule(f, 'BLOCK')}
                            aria-label="Block App"
                            className="p-1.5 rounded bg-rose-500/10 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30"
                          >
                            <ShieldBan className="w-3 h-3" />
                          </button>
                        </Tooltip>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
