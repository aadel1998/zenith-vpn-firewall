import type {
  AdapterInfo,
  AdapterSelector,
  AppRule,
  DiagnosticsReport,
  DiscoveredApp,
  EngineStatus,
  FlowEvent,
  GlobalSettings,
  PromptRequest,
  RuleAction,
  SnapshotPayload,
  WebsiteRule,
  ZenithConfig,
} from './types';

interface PendingCall {
  resolve: (val: unknown) => void;
  reject: (err: Error) => void;
  timeout: ReturnType<typeof setTimeout>;
}

declare global {
  interface Window {
    chrome?: {
      webview?: {
        postMessage: (msg: unknown) => void;
        addEventListener: (type: string, listener: (ev: { data: unknown }) => void) => void;
      };
    };
  }
}

class ZenithBridge {
  private pending = new Map<string, PendingCall>();
  private seq = 1;
  private initialized = false;
  private iconCache = new Map<string, string>();

  private ensureInit() {
    if (this.initialized) return;
    this.initialized = true;
    window.chrome?.webview?.addEventListener('message', (ev) => {
      try {
        const msg = typeof ev.data === 'string' ? JSON.parse(ev.data) : (ev.data as Record<string, unknown>);
        const id = String(msg?.id ?? '');
        const entry = this.pending.get(id);
        if (!entry) return;
        this.pending.delete(id);
        clearTimeout(entry.timeout);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(String(msg.error || 'Unknown RPC error')));
        }
      } catch (e) {
        console.error('Bridge parse failure', e);
      }
    });
  }

  public isWebView(): boolean {
    return Boolean(window.chrome?.webview);
  }

  private invoke<T>(type: 'rpc' | 'host', method: string, params: Record<string, unknown> = {}): Promise<T> {
    this.ensureInit();
    if (!window.chrome?.webview) {
      return Promise.reject(new Error('Not running inside Zenith WebView2 Host'));
    }
    const id = `m_${this.seq++}`;
    return new Promise<T>((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Zenith host request timed out: ${method}`));
      }, 60_000);
      this.pending.set(id, {
        resolve: (v) => resolve(v as T),
        reject,
        timeout,
      });
      try {
        window.chrome!.webview!.postMessage({ id, type, method, params });
      } catch (e) {
        clearTimeout(timeout);
        this.pending.delete(id);
        reject(e instanceof Error ? e : new Error(String(e)));
      }
    });
  }

  public launchEngine(): Promise<void> {
    return this.invoke('host', 'launch_engine');
  }

  public pickExeFile(): Promise<{ path: string; portable_pattern: string; process_name: string }> {
    return this.invoke('host', 'pick_exe_file');
  }

  public pickFolder(): Promise<{ path: string; portable_pattern: string }> {
    return this.invoke('host', 'pick_folder');
  }

  public saveJsonFile(content: string): Promise<{ path: string }> {
    return this.invoke('host', 'save_json_file', { content });
  }

  public openJsonFile(): Promise<{ path: string; content: string }> {
    return this.invoke('host', 'open_json_file');
  }

  public hideToTray(): Promise<void> {
    return this.invoke('host', 'hide_to_tray');
  }

  public async getAppIcon(exePath: string): Promise<string> {
    if (!exePath) return '';
    const cached = this.iconCache.get(exePath);
    if (cached !== undefined) return cached;
    try {
      const res = await this.invoke<{ data_uri: string }>('host', 'get_app_icon', { exe_path: exePath });
      const uri = res?.data_uri ?? '';
      this.iconCache.set(exePath, uri);
      return uri;
    } catch {
      return '';
    }
  }

  public getSnapshot(): Promise<SnapshotPayload> {
    return this.invoke('rpc', 'get_snapshot');
  }

  public getEvents(sinceId: number): Promise<{
    status: EngineStatus;
    config: ZenithConfig;
    adapters: AdapterInfo[];
    pending_prompts: PromptRequest[];
    events: FlowEvent[];
    last_event_id: number;
  }> {
    return this.invoke('rpc', 'get_events', { since_id: sinceId });
  }

  public setSettings(settings: GlobalSettings): Promise<{ config: ZenithConfig; status: EngineStatus }> {
    return this.invoke('rpc', 'set_settings', { settings });
  }

  public upsertAppRule(rule: AppRule): Promise<{ rule: AppRule; config: ZenithConfig }> {
    return this.invoke('rpc', 'upsert_app_rule', { rule });
  }

  public deleteAppRule(id: string): Promise<{ config: ZenithConfig }> {
    return this.invoke('rpc', 'delete_app_rule', { id });
  }

  public upsertWebsiteRule(rule: WebsiteRule): Promise<{ rule: WebsiteRule; config: ZenithConfig }> {
    return this.invoke('rpc', 'upsert_website_rule', { rule });
  }

  public deleteWebsiteRule(id: string): Promise<{ config: ZenithConfig }> {
    return this.invoke('rpc', 'delete_website_rule', { id });
  }

  public async listApps(includeInstalled = true): Promise<DiscoveredApp[]> {
    const res = await this.invoke<{ apps: DiscoveredApp[] }>('rpc', 'list_apps', {
      include_installed: includeInstalled,
    });
    return res.apps;
  }

  public async listAdapters(): Promise<AdapterInfo[]> {
    const res = await this.invoke<{ adapters: AdapterInfo[] }>('rpc', 'list_adapters');
    return res.adapters;
  }

  public resolvePrompt(
    promptId: string,
    action: RuleAction,
    remember: boolean,
    targetAdapter?: AdapterSelector
  ): Promise<{ config: ZenithConfig }> {
    return this.invoke('rpc', 'resolve_prompt', {
      prompt_id: promptId,
      action,
      remember,
      ...(targetAdapter ? { target_adapter: targetAdapter } : {}),
    });
  }

  public async runDiagnostics(): Promise<DiagnosticsReport> {
    const res = await this.invoke<{ report: DiagnosticsReport }>('rpc', 'run_diagnostics');
    return res.report;
  }

  public exportConfig(): Promise<{ json: string; path: string }> {
    return this.invoke('rpc', 'export_config');
  }

  public importConfig(config: ZenithConfig): Promise<{ config: ZenithConfig }> {
    return this.invoke('rpc', 'import_config', { config });
  }

  public installService(): Promise<{ status: EngineStatus }> {
    return this.invoke('rpc', 'install_service');
  }

  public uninstallService(): Promise<{ status: EngineStatus }> {
    return this.invoke('rpc', 'uninstall_service');
  }
}

export const bridge = new ZenithBridge();

export function selectorFromAdapter(adapter: AdapterInfo): AdapterSelector {
  if (adapter.category === 'PHYSICAL_WAN' || adapter.category === 'HOTSPOT_TETHER') {
    return {
      mode: 'SPECIFIC_ADAPTER',
      vendor_tag: adapter.vendor_tag,
      description_pattern: adapter.description || adapter.display_name,
      alias_pattern: adapter.friendly_name,
      preferred_guid: adapter.guid,
    };
  }
  return {
    mode: 'SPECIFIC_ADAPTER',
    vendor_tag: adapter.vendor_tag,
    description_pattern: adapter.description || adapter.display_name,
    alias_pattern: adapter.friendly_name,
    preferred_guid: adapter.guid,
  };
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatBps(bps: number): string {
  return `${formatBytes(bps)}/s`;
}
