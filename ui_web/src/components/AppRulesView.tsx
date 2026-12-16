import React, { useMemo, useState } from 'react';
import {
  FolderOpen,
  Globe,
  Lock,
  Network,
  Plus,
  Search,
  Shield,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { bridge } from '../lib/bridge';
import type {
  AdapterInfo,
  AdapterSelector,
  AppMatchType,
  AppRule,
  DiscoveredApp,
  RuleAction,
} from '../lib/types';
import { AdapterSelectorControl } from './AdapterSelectorControl';
import { AppIcon } from './AppIcon';
import { ToggleSwitch } from './ToggleSwitch';
import { InfoTip, Tooltip } from './Tooltip';

interface Props {
  lockState: (rule: AppRule) => string;
  rules: AppRule[];
  adapters: AdapterInfo[];
  onUpsertRule: (rule: AppRule) => Promise<void>;
  onDeleteRule: (id: string) => Promise<void>;
}

const ACTION_OPTIONS: { value: RuleAction; label: string; short: string; badgeCls: string }[] = [
  {
    value: 'VPN_ONLY',
    label: 'VPN Only (Strict Kill Switch)',
    short: 'VPN Only',
    badgeCls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  },
  {
    value: 'DIRECT_ONLY',
    label: 'Direct Bypass (Physical WAN)',
    short: 'Direct Bypass',
    badgeCls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  },
  {
    value: 'BLOCK_WAN',
    label: 'Block Internet (Allow LAN)',
    short: 'Block WAN',
    badgeCls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  },
  {
    value: 'BLOCK',
    label: 'Block All (WAN + LAN)',
    short: 'Block All',
    badgeCls: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  },
  {
    value: 'ALLOW',
    label: 'Allow Normal',
    short: 'Allow',
    badgeCls: 'bg-slate-700/50 text-slate-300 border-slate-600',
  },
  {
    value: 'PROMPT',
    label: 'Ask on Connect',
    short: 'Ask',
    badgeCls: 'bg-violet-500/15 text-violet-300 border-violet-500/35',
  },
];

const DEFAULT_PRIMARY_SELECTOR: AdapterSelector = {
  mode: 'PRIMARY_VPN',
  vendor_tag: '',
  description_pattern: '',
  alias_pattern: '',
  preferred_guid: '',
};

export const AppRulesView: React.FC<Props> = ({
  lockState,
  rules,
  adapters,
  onUpsertRule,
  onDeleteRule,
}) => {
  const [search, setSearch] = useState('');
  const [filterAction, setFilterAction] = useState<string>('ALL');
  const [modalOpen, setModalOpen] = useState(false);
  const [pickerTab, setPickerTab] = useState<'RUNNING' | 'INSTALLED' | 'CUSTOM'>('RUNNING');
  const [discovered, setDiscovered] = useState<DiscoveredApp[]>([]);
  const [scanFailed, setScanFailed] = useState(false);
  const [loadingApps, setLoadingApps] = useState(false);
  const [appSearch, setAppSearch] = useState('');

  const [draftName, setDraftName] = useState('');
  const [draftMatchType, setDraftMatchType] = useState<AppMatchType>('PORTABLE_PATH');
  const [draftPattern, setDraftPattern] = useState('');
  const [draftRawHint, setDraftRawHint] = useState('');
  const [draftAction, setDraftAction] = useState<RuleAction>('VPN_ONLY');
  const [draftAdapter, setDraftAdapter] = useState<AdapterSelector>(DEFAULT_PRIMARY_SELECTOR);
  const [draftAllowLan, setDraftAllowLan] = useState(true);
  const [draftBlockIpv6, setDraftBlockIpv6] = useState(true);
  const [draftForceDns, setDraftForceDns] = useState(true);
  const [draftIncludeChildren, setDraftIncludeChildren] = useState(true);

  // Bulk add: tick many apps in the list, then lock them all in one click.
  const [selectedExes, setSelectedExes] = useState<Set<string>>(new Set());
  const [bulkWholeFolder, setBulkWholeFolder] = useState(true);
  const [bulkSaving, setBulkSaving] = useState(false);

  const toggleSelected = (exePath: string) => {
    setSelectedExes((prev) => {
      const next = new Set(prev);
      const key = exePath.toLowerCase();
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const openAddModal = async () => {
    setModalOpen(true);
    setSelectedExes(new Set());
    setDraftIncludeChildren(true);
    setDraftName('');
    setDraftPattern('');
    setDraftRawHint('');
    setDraftMatchType('PORTABLE_PATH');
    setDraftAction('VPN_ONLY');
    setDraftAdapter(DEFAULT_PRIMARY_SELECTOR);
    setAppSearch('');

    if (bridge.isWebView()) {
      setScanFailed(false);
      setLoadingApps(true);
      try {
        const list = await bridge.listApps(true);
        setDiscovered(list);
      } catch {
        setDiscovered([]);
        setScanFailed(true);
      } finally {
        setLoadingApps(false);
      }
    }
  };

  const handleBrowseExe = async () => {
    if (!bridge.isWebView()) return;
    const res = await bridge.pickExeFile();
    if (res?.path) {
      setDraftName(res.process_name.replace(/\.exe$/i, ''));
      setDraftMatchType('PORTABLE_PATH');
      setDraftPattern(res.portable_pattern || res.path);
      setDraftRawHint(res.path);
      setPickerTab('CUSTOM');
    }
  };

  const handleBrowseFolder = async () => {
    if (!bridge.isWebView()) return;
    const res = await bridge.pickFolder();
    if (res?.path) {
      const segs = res.path.split('\\').filter(Boolean);
      setDraftName((segs[segs.length - 1] || 'App Folder') + ' (Folder)');
      setDraftMatchType('FOLDER_TREE');
      setDraftPattern(res.portable_pattern);
      setDraftRawHint(res.path);
      setPickerTab('CUSTOM');
    }
  };

  const pickDiscoveredApp = (app: DiscoveredApp) => {
    setDraftName(app.display_name);
    setDraftMatchType('PORTABLE_PATH');
    setDraftPattern(app.portable_pattern || app.exe_path);
    setDraftRawHint(app.exe_path);
    setPickerTab('CUSTOM');
  };

  const saveDraftRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftPattern.trim()) return;
    await onUpsertRule({
      id: '',
      enabled: true,
      display_name: draftName.trim() || draftPattern.trim(),
      match_type: draftMatchType,
      pattern: draftPattern.trim(),
      raw_path_hint: draftRawHint.trim(),
      action: draftAction,
      target_adapter:
        draftAction === 'DIRECT_ONLY'
          ? { ...draftAdapter, mode: draftAdapter.mode === 'PRIMARY_VPN' ? 'DIRECT_WAN' : draftAdapter.mode }
          : draftAdapter,
      allow_lan: draftAllowLan,
      block_ipv6_leak: draftBlockIpv6,
      force_vpn_dns: draftForceDns,
      kill_existing_on_drop: true,
      include_children: draftIncludeChildren,
      notes: '',
      hit_count: 0,
      blocked_count: 0,
    });
    setModalOpen(false);
  };

  // Folder of an exe as a FOLDER_TREE pattern, or null when that folder is shared by many
  // programs (Windows, System32, a bare Program Files) and must not be locked as a whole.
  const folderPatternFor = (app: DiscoveredApp): string | null => {
    const base = app.portable_pattern || app.exe_path;
    const cut = base.lastIndexOf('\\');
    if (cut <= 0) return null;
    const folder = base.slice(0, cut);
    const lower = folder.toLowerCase();
    const shared = [
      '%systemroot%', '%windir%', 'c:\\windows',
      '%programfiles%', '%programfiles(x86)%', 'c:\\program files', 'c:\\program files (x86)',
      '%localappdata%', '%appdata%', '%localappdata%\\programs', '%userprofile%',
    ];
    if (lower.startsWith('c:\\windows') || lower.startsWith('%systemroot%') || lower.startsWith('%windir%')) return null;
    if (shared.includes(lower)) return null;
    return folder + '\\*';
  };

  const saveSelectedApps = async () => {
    const picked = discovered.filter((d) => selectedExes.has(d.exe_path.toLowerCase()));
    if (picked.length === 0) return;
    setBulkSaving(true);
    try {
      const done = new Set<string>();
      for (const app of picked) {
        const folder = bulkWholeFolder ? folderPatternFor(app) : null;
        const key = (folder || app.exe_path).toLowerCase();
        if (done.has(key)) continue; // two exes of one app folder -> one rule
        done.add(key);
        await onUpsertRule({
          id: '',
          enabled: true,
          display_name: folder ? `${app.display_name} (whole app)` : app.display_name,
          match_type: folder ? 'FOLDER_TREE' : 'PORTABLE_PATH',
          pattern: folder || app.portable_pattern || app.exe_path,
          raw_path_hint: app.exe_path,
          action: 'VPN_ONLY',
          target_adapter: DEFAULT_PRIMARY_SELECTOR,
          allow_lan: true,
          block_ipv6_leak: true,
          force_vpn_dns: true,
          kill_existing_on_drop: true,
          include_children: true,
          notes: '',
          hit_count: 0,
          blocked_count: 0,
        });
      }
      setModalOpen(false);
    } finally {
      setBulkSaving(false);
    }
  };

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (filterAction !== 'ALL' && r.action !== filterAction) return false;
      if (!q) return true;
      return (
        r.display_name.toLowerCase().includes(q) ||
        r.pattern.toLowerCase().includes(q) ||
        r.raw_path_hint.toLowerCase().includes(q)
      );
    });
  }, [rules, search, filterAction]);

  const filteredDiscovered = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return discovered.filter((d) => {
      if (pickerTab === 'RUNNING' && !d.is_running) return false;
      if (pickerTab === 'INSTALLED' && d.is_running) return false;
      if (!q) return true;
      return (
        d.display_name.toLowerCase().includes(q) ||
        d.process_name.toLowerCase().includes(q) ||
        d.exe_path.toLowerCase().includes(q)
      );
    });
  }, [discovered, pickerTab, appSearch]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-bold text-white">Applications Firewall</h2>
          <InfoTip
            side="bottom"
            text="Choose Lock an app, tick the apps you want and confirm. VPN Only blocks their internet access when the selected VPN goes offline."
          />
        </div>

        <button
          onClick={openAddModal}
          className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-lg shadow-cyan-500/15"
        >
          <Plus className="w-4 h-4" />
          Lock an app
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter app rules..."
            className="w-full pl-9 pr-3 py-2 bg-slate-900/90 border border-slate-800 rounded-xl text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center gap-1 bg-slate-900/80 border border-slate-800 rounded-xl p-1">
          {[
            { id: 'ALL', label: 'All' },
            { id: 'VPN_ONLY', label: 'VPN Only' },
            { id: 'DIRECT_ONLY', label: 'Direct' },
            { id: 'BLOCK', label: 'Blocked' },
          ].map((f) => (
            <button
              key={f.id}
              onClick={() => setFilterAction(f.id)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-colors ${
                filterAction === f.id
                  ? 'bg-cyan-500/20 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Rules List */}
      {filteredRules.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center space-y-3">
          <ShieldCheck className="w-9 h-9 text-cyan-500/60 mx-auto" />
          <div className="text-sm font-semibold text-slate-200">No Application Rules</div>
          <button
            onClick={openAddModal}
            className="px-4 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-xs font-semibold"
          >
            + Lock an app
          </button>
        </div>
      ) : (
        <div className="space-y-2">
          {filteredRules.map((rule) => {
            const actionMeta = ACTION_OPTIONS.find((o) => o.value === rule.action) ?? ACTION_OPTIONS[0];
            return (
              <div
                key={rule.id}
                className={`rounded-xl px-4 py-3 border transition-all flex flex-wrap items-center justify-between gap-3 ${
                  rule.enabled
                    ? 'bg-slate-900/75 border-slate-800 hover:border-slate-700'
                    : 'bg-slate-950/50 border-slate-800/50 opacity-60'
                }`}
              >
                <div className="flex items-center gap-3 min-w-[230px] flex-1">
                  <AppIcon exePath={rule.raw_path_hint || rule.pattern} size={34} />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-white truncate">{rule.display_name}</span>
                      <Tooltip content={`Scope: ${rule.match_type} (${rule.pattern})`}>
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700/70">
                          {rule.match_type === 'PORTABLE_PATH'
                            ? 'Portable'
                            : rule.match_type === 'FOLDER_TREE'
                            ? 'Folder'
                            : rule.match_type === 'PROCESS_NAME'
                            ? 'Process'
                            : 'Exact'}
                        </span>
                      </Tooltip>
                      {rule.action === 'VPN_ONLY' && (
                        <Tooltip content="VPN connection status. Use Leak Audit to check your protection.">
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 flex items-center gap-1">
                            <Lock className="w-2.5 h-2.5" /> {lockState(rule)}
                          </span>
                        </Tooltip>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-500 tabular-mono truncate mt-0.5">{rule.pattern}</div>
                  </div>
                </div>

                {/* Compact Guard Pills + Behavior + Target VPN */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1 mr-1">
                    <Tooltip content="Keep this on to stop the app using IPv6 when the VPN only supports IPv4.">
                      <button
                        aria-pressed={rule.block_ipv6_leak}
                        onClick={() => onUpsertRule({ ...rule, block_ipv6_leak: !rule.block_ipv6_leak })}
                        className={`px-1.5 py-1 rounded-md text-[10px] font-semibold border flex items-center gap-1 ${
                          rule.block_ipv6_leak
                            ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
                            : 'bg-slate-900 text-slate-500 border-slate-800'
                        }`}
                      >
                        <Shield className="w-2.5 h-2.5" />
                        IPv6
                      </button>
                    </Tooltip>

                    <Tooltip content="Keep this on to apply the rule to programs launched by the app, such as a terminal or Git. It needs the running engine and WinDivert.">
                      <button
                        aria-pressed={rule.include_children ?? true}
                        onClick={() => onUpsertRule({ ...rule, include_children: !(rule.include_children ?? true) })}
                        className={`px-1.5 py-1 rounded-md text-[10px] font-semibold border flex items-center gap-1 ${
                          rule.include_children ?? true
                            ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
                            : 'bg-slate-900 text-slate-500 border-slate-800'
                        }`}
                      >
                        <Network className="w-2.5 h-2.5" />
                        Child apps {(rule.include_children ?? true) ? 'on' : 'off'}
                      </button>
                    </Tooltip>

                    <Tooltip content="Use the selected VPN to look up website addresses. Windows can reuse cached results.">
                      <button
                        aria-pressed={rule.force_vpn_dns}
                        onClick={() => onUpsertRule({ ...rule, force_vpn_dns: !rule.force_vpn_dns })}
                        className={`px-1.5 py-1 rounded-md text-[10px] font-semibold border flex items-center gap-1 ${
                          rule.force_vpn_dns
                            ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
                            : 'bg-slate-900 text-slate-500 border-slate-800'
                        }`}
                      >
                        <Globe className="w-2.5 h-2.5" />
                        DNS
                      </button>
                    </Tooltip>

                    <Tooltip content={rule.allow_lan ? 'Local devices such as printers are allowed. Click to restrict access.' : 'Local access is restricted. Click to allow printers and other nearby devices.'}>
                      <button
                        aria-pressed={rule.allow_lan}
                        onClick={() => onUpsertRule({ ...rule, allow_lan: !rule.allow_lan })}
                        className={`px-1.5 py-1 rounded-md text-[10px] font-semibold border flex items-center gap-1 ${
                          rule.allow_lan
                            ? 'bg-slate-800 text-slate-300 border-slate-700'
                            : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                        }`}
                      >
                        <Network className="w-2.5 h-2.5" />
                        LAN
                      </button>
                    </Tooltip>
                  </div>

                  <select aria-label={`Rule for ${rule.display_name}`}
                    value={rule.action}
                    onChange={(e) => {
                      const nextAct = e.target.value as RuleAction;
                      onUpsertRule({
                        ...rule,
                        action: nextAct,
                        target_adapter:
                          nextAct === 'DIRECT_ONLY'
                            ? { ...rule.target_adapter, mode: 'DIRECT_WAN' }
                            : rule.target_adapter.mode === 'DIRECT_WAN'
                            ? DEFAULT_PRIMARY_SELECTOR
                            : rule.target_adapter,
                      });
                    }}
                    className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold border bg-slate-950 focus:outline-none ${actionMeta.badgeCls}`}
                  >
                    {ACTION_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value} className="bg-slate-900 text-slate-100">
                        {opt.short}
                      </option>
                    ))}
                  </select>

                  {(rule.action === 'VPN_ONLY' || rule.action === 'DIRECT_ONLY') && (
                    <AdapterSelectorControl
                      value={rule.target_adapter}
                      adapters={adapters}
                      allowPrimaryOption={rule.action === 'VPN_ONLY'}
                      allowDirectOption={rule.action === 'DIRECT_ONLY'}
                      compact
                      onChange={(sel) => onUpsertRule({ ...rule, target_adapter: sel })}
                    />
                  )}

                  <ToggleSwitch
                    checked={rule.enabled}
                    ariaLabel={`Enable ${rule.display_name}`}
                    onChange={(v) => onUpsertRule({ ...rule, enabled: v })}
                  />

                  <Tooltip content="Remove this rule immediately. To pause it temporarily, use the switch instead.">
                    <button
                      onClick={() => onDeleteRule(rule.id)}
                      aria-label="Delete rule"
                      className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </Tooltip>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Lock an app Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-[#0d1424] border border-slate-700/80 shadow-2xl overflow-hidden flex flex-col max-h-[88vh]">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-bold text-white">Lock an app</h3>
                <InfoTip text="Tick one or more boxes to lock apps to the primary VPN. Select a row to customize one rule. If an app is missing, use Browse .exe." />
              </div>
              <button aria-label="Close app picker" onClick={() => setModalOpen(false)} className="p-1.5 rounded-lg text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="px-5 pt-2.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex gap-1">
                {[
                  { id: 'RUNNING', label: 'Running' },
                  { id: 'INSTALLED', label: 'Installed' },
                  { id: 'CUSTOM', label: 'Rule Config' },
                ].map((t) => (
                  <button
                    key={t.id}
                    onClick={() => setPickerTab(t.id as typeof pickerTab)}
                    className={`px-3 py-2 text-xs font-semibold border-b-2 transition-colors ${
                      pickerTab === t.id
                        ? 'border-cyan-400 text-cyan-300'
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <div className="flex gap-2 pb-2">
                <button
                  type="button"
                  onClick={handleBrowseExe}
                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
                  Browse .exe
                </button>
                <button
                  type="button"
                  onClick={handleBrowseFolder}
                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
                >
                  Browse Folder
                </button>
              </div>
            </div>

            <p className="px-5 pt-3 text-xs leading-5 text-slate-300">
              {pickerTab === 'CUSTOM'
                ? 'Choose VPN Only to block internet access when the selected VPN is offline.'
                : 'Tick boxes to lock several apps at once. Select an app name to customize its rule.'}
            </p>
            {pickerTab !== 'CUSTOM' ? (
              <div className="p-4 flex-1 overflow-hidden flex flex-col gap-3">
                <div className="relative">
                  <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    aria-label="Search applications" autoFocus value={appSearch}
                    onChange={(e) => setAppSearch(e.target.value)}
                    placeholder="Search apps..."
                    className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
                  {loadingApps ? (
                    <div className="py-10 text-center text-xs text-slate-400">Scanning applications...</div>
                  ) : scanFailed ? (
                    <p role="alert">Unable to list apps. Check the engine or browse for a file.</p>
                  ) : filteredDiscovered.length === 0 ? (
                    <div className="py-10 text-center text-xs text-slate-500">No matches. Use Browse .exe or Rule Config.</div>
                  ) : (
                    filteredDiscovered.map((app, i) => (
                      <div
                        key={`${app.exe_path}_${i}`}
                        role="button"
                        tabIndex={0}
                        onClick={() => pickDiscoveredApp(app)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') pickDiscoveredApp(app);
                        }}
                        className={`w-full text-left px-3 py-2 rounded-xl hover:bg-slate-800/90 border hover:border-cyan-500/40 flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                          selectedExes.has(app.exe_path.toLowerCase())
                            ? 'bg-cyan-500/10 border-cyan-500/40'
                            : 'bg-slate-900/70 border-slate-800/70'
                        }`}
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <input
                            type="checkbox"
                            aria-label={`Select ${app.display_name}`}
                            checked={selectedExes.has(app.exe_path.toLowerCase())}
                            onClick={(e) => e.stopPropagation()}
                            onChange={() => toggleSelected(app.exe_path)}
                            className="accent-cyan-500 w-4 h-4 shrink-0"
                          />
                          <AppIcon exePath={app.exe_path} size={28} />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold text-white truncate">{app.display_name}</div>
                            <div className="text-[11px] text-slate-400 tabular-mono truncate">{app.exe_path}</div>
                          </div>
                        </div>
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-semibold shrink-0">
                          Edit →
                        </span>
                      </div>
                    ))
                  )}
                </div>

                {selectedExes.size > 0 && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
                    <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={bulkWholeFolder}
                        onChange={(e) => setBulkWholeFolder(e.target.checked)}
                        className="accent-cyan-500"
                      />
                      Lock each app's whole folder
                      <InfoTip text="Include helpers inside the app folder. Clear this box if unrelated programs share that folder. Child apps are handled separately." />
                    </label>
                    <button
                      type="button"
                      disabled={bulkSaving}
                      onClick={saveSelectedApps}
                      className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-xs font-bold flex items-center gap-1.5"
                    >
                      <Lock className="w-3.5 h-3.5" />
                      {bulkSaving ? 'Saving...' : `Lock ${selectedExes.size} app${selectedExes.size === 1 ? '' : 's'} to VPN`}
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <form onSubmit={saveDraftRule} className="p-5 space-y-4 overflow-y-auto">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-300 mb-1">Display Name</label>
                    <input
                      value={draftName}
                      onChange={(e) => setDraftName(e.target.value)}
                      placeholder="e.g. Google Chrome"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-white focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div>
                    <label className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300 mb-1">
                      <span>Match Scope</span>
                      <InfoTip text="Choose the app folder for helpers. Choose an exact path for one file. A process name can match unrelated apps with the same filename." />
                    </label>
                    <select
                      value={draftMatchType}
                      onChange={(e) => setDraftMatchType(e.target.value as AppMatchType)}
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-white focus:outline-none focus:border-cyan-500"
                    >
                      <option value="PORTABLE_PATH">Portable Env Path</option>
                      <option value="PROCESS_NAME">Process Name / Wildcard</option>
                      <option value="FOLDER_TREE">Entire App Folder</option>
                      <option value="EXACT_PATH">Exact Local Path</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-300 mb-1">Pattern / Path</label>
                  <input
                    required
                    value={draftPattern}
                    onChange={(e) => setDraftPattern(e.target.value)}
                    placeholder="%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-cyan-200 tabular-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-300 mb-1">Behavior</label>
                    <select
                      value={draftAction}
                      onChange={(e) => setDraftAction(e.target.value as RuleAction)}
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-white focus:outline-none focus:border-cyan-500"
                    >
                      {ACTION_OPTIONS.map((o) => (
                        <option key={o.value} value={o.value}>
                          {o.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  {(draftAction === 'VPN_ONLY' || draftAction === 'DIRECT_ONLY') && (
                    <div>
                      <label className="block text-[11px] font-semibold text-slate-300 mb-1">
                        {draftAction === 'VPN_ONLY' ? 'Target VPN' : 'Bypass Interface'}
                      </label>
                      <AdapterSelectorControl
                        value={draftAdapter}
                        adapters={adapters}
                        allowPrimaryOption={draftAction === 'VPN_ONLY'}
                        allowDirectOption={draftAction === 'DIRECT_ONLY'}
                        onChange={setDraftAdapter}
                      />
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap gap-4 pt-1 text-xs text-slate-300">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={draftAllowLan} onChange={(e) => setDraftAllowLan(e.target.checked)} className="accent-cyan-500" />
                    Allow LAN
                    <InfoTip text="Allow access to nearby printers and shared folders on your local network." />
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={draftBlockIpv6} onChange={(e) => setDraftBlockIpv6(e.target.checked)} className="accent-cyan-500" />
                    IPv6 Guard
                    <InfoTip text="Blocks IPv6 traffic when VPN only tunnels IPv4" />
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={draftForceDns} onChange={(e) => setDraftForceDns(e.target.checked)} className="accent-cyan-500" />
                    VPN DNS
                    <InfoTip text="Forces DNS queries through the target VPN interface" />
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={draftIncludeChildren} onChange={(e) => setDraftIncludeChildren(e.target.checked)} className="accent-cyan-500" />
                    Lock programs it starts
                    <InfoTip text="Terminals, git, node, curl and other programs this app launches get the same rule. Recommended for IDEs and AI agents." />
                  </label>
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setModalOpen(false)}
                    className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 font-semibold"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold"
                  >
                    Save Rule
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
