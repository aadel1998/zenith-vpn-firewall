import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { AppRulesView } from './components/AppRulesView';
import { AskPromptModal } from './components/AskPromptModal';
import { DashboardView } from './components/DashboardView';
import { DiagnosticsView } from './components/DiagnosticsView';
import { LiveMonitorView } from './components/LiveMonitorView';
import { SettingsView } from './components/SettingsView';
import { HelpView } from './components/HelpView';
import { Sidebar, type NavTab } from './components/Sidebar';
import { InfoTip } from './components/Tooltip';
import { VpnHeaderBar } from './components/VpnHeaderBar';
import { WebsiteRulesView } from './components/WebsiteRulesView';
import { bridge, selectorFromAdapter } from './lib/bridge';
import type {
  AdapterInfo,
  AdapterSelector,
  AppRule,
  EngineStatus,
  FlowEvent,
  GlobalSettings,
  PromptRequest,
  RuleAction,
  WebsiteRule,
  ZenithConfig,
} from './lib/types';

const DEFAULT_CONFIG: ZenithConfig = {
  schema_version: 1,
  settings: {
    protection_enabled: true,
    global_kill_switch: false,
    unknown_app_mode: 'ALLOW_DEFAULT',
    primary_vpn: {
      mode: 'PRIMARY_VPN',
      vendor_tag: '',
      description_pattern: '',
      alias_pattern: '',
      preferred_guid: '',
    },
    block_ipv6_globally_on_vpn: true,
    block_doh_bypass: true,
    allow_lan_globally: true,
    block_quic_for_website_rules: true,
    boot_time_kill_switch: false,
    start_with_windows: false,
    start_minimized: false,
    vpn_dns_fallback: '1.1.1.1',
  },
  app_rules: [],
  website_rules: [],
};

const DEFAULT_STATUS: EngineStatus = {
  engine_connected: false,
  is_elevated: false,
  is_service_installed: false,
  is_service_running: false,
  portable_mode: true,
  wfp_active: false,
  divert_active: false,
  kill_switch_engaged: false,
  wfp_filter_count: 0,
  active_proxied_tcp: 0,
  active_proxied_udp: 0,
  total_blocked_packets: 0,
  total_vpn_routed_packets: 0,
  total_bytes_tx: 0,
  total_bytes_rx: 0,
  tx_bps: 0,
  rx_bps: 0,
  active_primary_vpn_name: 'Connecting...',
  active_primary_vpn_up: false,
  last_error: '',
};

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [status, setStatus] = useState<EngineStatus>(DEFAULT_STATUS);
  const [config, setConfig] = useState<ZenithConfig>(DEFAULT_CONFIG);
  const [adapters, setAdapters] = useState<AdapterInfo[]>([]);
  const [flows, setFlows] = useState<FlowEvent[]>([]);
  const [pendingPrompts, setPendingPrompts] = useState<PromptRequest[]>([]);
  const [rxHistory, setRxHistory] = useState<number[]>(Array(36).fill(0));
  const [txHistory, setTxHistory] = useState<number[]>(Array(36).fill(0));
  const [bannerError, setBannerError] = useState<string>('');

  const lastEventIdRef = useRef<number>(0);
  const connectedRef = useRef<boolean>(false);

  const loadSnapshot = useCallback(async () => {
    if (!bridge.isWebView()) return;
    try {
      const snap = await bridge.getSnapshot();
      connectedRef.current = true;
      setStatus(snap.status);
      setConfig(snap.config);
      setAdapters(snap.adapters);
      setPendingPrompts(snap.pending_prompts);
      setFlows(snap.recent_flows.slice(-400));
      lastEventIdRef.current = snap.last_event_id;
      setBannerError('');
    } catch {
      connectedRef.current = false;
      setStatus((prev) => ({ ...prev, engine_connected: false }));
    }
  }, []);

  useEffect(() => {
    let busy = true;
    void loadSnapshot().finally(() => { busy = false; });
    const timer = setInterval(async () => {
      if (busy || !bridge.isWebView()) return;
      busy = true;
      try {
        if (!connectedRef.current) {
          await loadSnapshot();
          return;
        }
        const res = await bridge.getEvents(lastEventIdRef.current);
        setStatus(res.status);
        setConfig(res.config);
        setAdapters(res.adapters);
        setPendingPrompts(res.pending_prompts);
        lastEventIdRef.current = res.last_event_id;
        if (res.events.length > 0) {
          setFlows((prev) => [...prev, ...res.events].slice(-500));
        }
        setRxHistory((prev) => [...prev.slice(-35), res.status.rx_bps]);
        setTxHistory((prev) => [...prev.slice(-35), res.status.tx_bps]);
      } catch {
        connectedRef.current = false;
        setStatus((prev) => ({ ...prev, engine_connected: false }));
      } finally {
        busy = false;
      }
    }, 600);
    return () => clearInterval(timer);
  }, [loadSnapshot]);

  const lockState = (rule: {enabled: boolean; target_adapter: {mode: string}}) => {
    if (!rule.enabled || !config.settings.protection_enabled) return 'Off';
    if (!status.engine_connected || !status.wfp_active || !status.divert_active || status.last_error)
      return 'Protection unverified';
    if (rule.target_adapter.mode !== 'PRIMARY_VPN') return 'Custom VPN · check connection';
    return status.active_primary_vpn_up ? 'VPN connected · ' + status.active_primary_vpn_name : 'VPN offline';
  };

  const handleLaunchEngine = async () => {
    setBannerError('');
    try {
      await bridge.launchEngine();
      await loadSnapshot();
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleUpdateSettings = async (next: GlobalSettings) => {
    setConfig((prev) => ({ ...prev, settings: next }));
    if (!bridge.isWebView()) return;
    const res = await bridge.setSettings(next);
    setConfig(res.config);
    setStatus(res.status);
  };

  const handleSetPrimaryVpn = async (adapter: AdapterInfo) => {
    const sel = selectorFromAdapter(adapter);
    await handleUpdateSettings({ ...config.settings, primary_vpn: sel });
  };

  const handleRefreshAdapters = async () => {
    if (!bridge.isWebView()) return;
    const list = await bridge.listAdapters();
    setAdapters(list);
  };

  const handleUpsertAppRule = async (rule: AppRule) => {
    const res = await bridge.upsertAppRule(rule);
    setConfig(res.config);
  };

  const handleDeleteAppRule = async (id: string) => {
    const res = await bridge.deleteAppRule(id);
    setConfig(res.config);
  };

  const handleUpsertWebsiteRule = async (rule: WebsiteRule) => {
    const res = await bridge.upsertWebsiteRule(rule);
    setConfig(res.config);
  };

  const handleDeleteWebsiteRule = async (id: string) => {
    const res = await bridge.deleteWebsiteRule(id);
    setConfig(res.config);
  };

  const handleResolvePrompt = async (
    promptId: string,
    action: RuleAction,
    remember: boolean,
    targetAdapter?: AdapterSelector
  ) => {
    const res = await bridge.resolvePrompt(promptId, action, remember, targetAdapter);
    setConfig(res.config);
    setPendingPrompts((prev) => prev.filter((p) => p.prompt_id !== promptId));
  };

  const handleImportConfig = async (imported: ZenithConfig) => {
    const res = await bridge.importConfig(imported);
    setConfig(res.config);
  };

  return (
    <div className="h-screen w-screen flex bg-[#070b14] text-slate-100 overflow-hidden">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        status={status}
        appRulesCount={config.app_rules.length}
        websiteRulesCount={config.website_rules.length}
        pendingPromptsCount={pendingPrompts.length}
        onLaunchEngine={handleLaunchEngine}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <VpnHeaderBar
          status={status}
          settings={config.settings}
          adapters={adapters}
          onUpdateSettings={handleUpdateSettings}
          onRefreshAdapters={handleRefreshAdapters}
        />

        {(!status.engine_connected || bannerError || status.last_error) && (
          <div role="alert" className="px-5 py-2 bg-amber-950/35 border-b border-amber-500/35 flex items-center justify-between gap-3 text-xs text-amber-200">
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span className="truncate">
                {bannerError || (status.engine_connected && status.last_error && "Protection unverified. Check Leak Audit and reconnect your VPN.") ||
                  (bridge.isWebView() ? 'Engine disconnected · protection unverified' : 'Preview only · protection is unavailable')}
              </span>
              <InfoTip
                side="bottom"
                text={
                  bridge.isWebView()
                    ? 'Start the engine and accept the Windows prompt to apply your rules.'
                    : 'Open ZenithVPN.exe for live Windows adapter discovery and kernel firewall control.'
                }
              />
            </div>
            {bridge.isWebView() && !status.engine_connected && (
              <button
                onClick={handleLaunchEngine}
                className="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold shrink-0"
              >
                Start Engine
              </button>
            )}
          </div>
        )}

        <main key={activeTab} className="flex-1 overflow-y-auto p-5">
          {activeTab === 'help' && <HelpView navigate={setActiveTab} />}
          {activeTab === 'dashboard' && (
            <DashboardView
              status={status}
              config={config}
              adapters={adapters}
              rxHistory={rxHistory}
              txHistory={txHistory}
              onSetPrimaryVpn={handleSetPrimaryVpn}
              onNavigate={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'apps' && (
            <AppRulesView
              lockState={lockState}
              rules={config.app_rules}
              adapters={adapters}
              onUpsertRule={handleUpsertAppRule}
              onDeleteRule={handleDeleteAppRule}
            />
          )}

          {activeTab === 'websites' && (
            <WebsiteRulesView
              lockState={lockState}
              rules={config.website_rules}
              adapters={adapters}
              onUpsertRule={handleUpsertWebsiteRule}
              onDeleteRule={handleDeleteWebsiteRule}
            />
          )}

          {activeTab === 'monitor' && (
            <LiveMonitorView
              flows={flows}
              onClearFlows={() => setFlows([])}
              onQuickAppRule={handleUpsertAppRule}
            />
          )}

          {activeTab === 'diagnostics' && <DiagnosticsView />}

          {activeTab === 'settings' && (
            <SettingsView
              status={status}
              settings={config.settings}
              onUpdateSettings={handleUpdateSettings}
              onImportConfig={handleImportConfig}
              onRefreshStatus={loadSnapshot}
            />
          )}
        </main>
      </div>

      {pendingPrompts.length > 0 && (
        <AskPromptModal
          prompt={pendingPrompts[0]}
          adapters={adapters}
          onResolve={handleResolvePrompt}
        />
      )}
    </div>
  );
}

export default App;
