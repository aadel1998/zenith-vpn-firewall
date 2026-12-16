import React from 'react';
import {
  Activity,
  BookOpen,
  AppWindow,
  Globe,
  LayoutDashboard,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
} from 'lucide-react';
import type { EngineStatus } from '../lib/types';
import { Tooltip } from './Tooltip';

export type NavTab = 'dashboard' | 'apps' | 'websites' | 'monitor' | 'diagnostics' | 'settings' | 'help';

interface Props {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  status: EngineStatus;
  appRulesCount: number;
  websiteRulesCount: number;
  pendingPromptsCount: number;
  onLaunchEngine: () => void;
}

export const Sidebar: React.FC<Props> = ({
  activeTab,
  onSelectTab,
  status,
  appRulesCount,
  websiteRulesCount,
  pendingPromptsCount,
  onLaunchEngine,
}) => {
  const navItems: {
    id: NavTab;
    label: string;
    tip: string;
    icon: React.ReactNode;
    badge?: number;
    badgeColor?: string;
  }[] = [
    {
      id: 'dashboard',
      label: 'Overview',
      tip: 'Protection status, live throughput & VPN interfaces',
      icon: <LayoutDashboard className="w-4 h-4" />,
    },
    {
      id: 'apps',
      label: 'Applications',
      tip: 'Choose which apps must use a VPN, including programs they start.',
      icon: <AppWindow className="w-4 h-4" />,
      badge: appRulesCount || undefined,
    },
    {
      id: 'websites',
      label: 'Websites & IPs',
      tip: 'Lock websites and address ranges',
      icon: <Globe className="w-4 h-4" />,
      badge: websiteRulesCount || undefined,
    },
    {
      id: 'monitor',
      label: 'Live Monitor',
      tip: 'See which apps are connecting and which requests Zenith blocked.',
      icon: <Activity className="w-4 h-4" />,
      badge: pendingPromptsCount || undefined,
      badgeColor: pendingPromptsCount ? 'bg-amber-500 text-slate-950' : undefined,
    },
    {
      id: 'diagnostics',
      label: 'Leak Audit',
      tip: 'Check your public IP and firewall rules',
      icon: <Stethoscope className="w-4 h-4" />,
    },
    {
      id: 'settings',
      label: 'Settings',
      tip: 'Back up rules, set defaults or keep protection running after a restart.',
      icon: <Settings className="w-4 h-4" />,
    },
    {
      id: 'help',
      label: 'Help & setup',
      tip: 'Find step-by-step instructions, check a VPN lock or troubleshoot an offline app.',
      icon: <BookOpen className="w-4 h-4" />,
    },
  ];

  return (
    <aside className="w-56 shrink-0 bg-[#0b101d] border-r border-slate-800/80 flex flex-col justify-between select-none overflow-y-auto">
      <div>
        <div className="px-4 py-4 flex items-center gap-3 border-b border-slate-800/70">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500/25 to-emerald-500/20 border border-cyan-400/40 flex items-center justify-center shadow-lg shadow-cyan-950/50">
            <svg viewBox="0 0 24 24" className="w-5 h-5 text-cyan-300" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" />
              <path d="M9 9h6l-6 6h6" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-white">ZENITH</div>
            <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <span>VPN Firewall</span>
              <span className="px-1.5 py-0.2 rounded bg-slate-800/90 text-[10px] text-cyan-300 border border-slate-700/80">
                {status.is_service_running ? 'Service' : 'Portable'}
              </span>
            </div>
          </div>
        </div>

        <nav className="p-2.5 flex flex-col gap-1">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <Tooltip key={item.id} content={item.tip} side="right" delayMs={350}>
                <button
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onSelectTab(item.id)}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-[13px] font-medium transition-all relative ${
                    active
                      ? 'bg-cyan-500/12 text-cyan-300 border border-cyan-500/30 shadow-sm'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                  }`}
                >
                  {active && (
                    <span className="absolute left-0 top-2 bottom-2 w-0.5 rounded-r bg-cyan-400" />
                  )}
                  <span className="flex items-center gap-2.5">
                    {item.icon}
                    <span>{item.label}</span>
                  </span>
                  {item.badge !== undefined && (
                    <span
                      className={`px-1.5 py-0.5 text-[10px] font-semibold rounded-md tabular-mono ${
                        item.badgeColor || 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              </Tooltip>
            );
          })}
        </nav>
      </div>

      <div className="p-3 border-t border-slate-800/70">
        {!status.engine_connected ? (
          <Tooltip content="Start protection and approve the Windows prompt. If you cancel, Zenith cannot apply new rules." side="right">
            <button
              onClick={onLaunchEngine}
              className="w-full px-3 py-2.5 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-xs font-semibold flex items-center justify-center gap-2 transition-colors"
            >
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>Start Engine</span>
            </button>
          </Tooltip>
        ) : (
          <Tooltip
            content={`WFP Base Filtering Engine: ${status.wfp_filter_count} active filters · WinDivert Driver: ${status.divert_active ? 'Running' : 'Inactive'}`}
            side="right"
          >
            <div className="w-full px-3 py-2.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-1.5 cursor-default">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 text-emerald-400 font-semibold">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Kernel Active
                </span>
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              </div>
              <div className="text-[11px] text-slate-400 flex justify-between tabular-mono">
                <span>Filters {status.wfp_filter_count}</span>
                <span>Divert {status.divert_active ? 'ON' : 'OFF'}</span>
              </div>
            </div>
          </Tooltip>
        )}
      </div>
    </aside>
  );
};
