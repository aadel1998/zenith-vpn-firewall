export type RuleAction =
  | 'VPN_ONLY'
  | 'DIRECT_ONLY'
  | 'BLOCK'
  | 'BLOCK_WAN'
  | 'ALLOW'
  | 'PROMPT';

export type AdapterCategory =
  | 'VPN_COMMERCIAL'
  | 'VPN_TUNNEL'
  | 'VPN_RAS'
  | 'HOTSPOT_TETHER'
  | 'PHYSICAL_WAN'
  | 'VIRTUAL_OTHER';

export type SelectorMode = 'PRIMARY_VPN' | 'SPECIFIC_ADAPTER' | 'DIRECT_WAN';

export type AppMatchType =
  | 'EXACT_PATH'
  | 'PORTABLE_PATH'
  | 'FOLDER_TREE'
  | 'PROCESS_NAME'
  | 'UWP_FAMILY';

export interface AdapterSelector {
  mode: SelectorMode;
  vendor_tag: string;
  description_pattern: string;
  alias_pattern: string;
  preferred_guid: string;
}

export interface AdapterInfo {
  id: string;
  guid: string;
  luid: number;
  if_index: number;
  friendly_name: string;
  display_name: string;
  description: string;
  vendor_tag: string;
  category: AdapterCategory;
  is_up: boolean;
  is_connected: boolean;
  is_default_route: boolean;
  has_default_v4_route: boolean;
  transient_route_managed: boolean;
  has_ipv4: boolean;
  has_ipv6: boolean;
  is_installed_only: boolean;
  interface_metric: number;
  rx_bytes: number;
  tx_bytes: number;
  ipv4_addresses: string[];
  ipv6_addresses: string[];
  gateways_v4: string[];
  dns_v4: string[];
}

export interface AppRule {
  id: string;
  enabled: boolean;
  display_name: string;
  match_type: AppMatchType;
  pattern: string;
  raw_path_hint: string;
  action: RuleAction;
  target_adapter: AdapterSelector;
  allow_lan: boolean;
  block_ipv6_leak: boolean;
  force_vpn_dns: boolean;
  kill_existing_on_drop: boolean;
  /** Programs this app starts (terminal, git, node, helpers) get the same rule. */
  include_children: boolean;
  notes: string;
  hit_count: number;
  blocked_count: number;
}

export interface WebsiteRule {
  id: string;
  enabled: boolean;
  domain_pattern: string;
  is_cidr: boolean;
  action: RuleAction;
  target_adapter: AdapterSelector;
  allow_lan: boolean;
  block_quic_fallback: boolean;
  force_vpn_dns: boolean;
  notes: string;
  resolved_ips: string[];
  hit_count: number;
  blocked_count: number;
}

export interface GlobalSettings {
  protection_enabled: boolean;
  global_kill_switch: boolean;
  unknown_app_mode: 'ALLOW_DEFAULT' | 'PROMPT' | 'BLOCK_DEFAULT';
  primary_vpn: AdapterSelector;
  block_ipv6_globally_on_vpn: boolean;
  block_doh_bypass: boolean;
  allow_lan_globally: boolean;
  block_quic_for_website_rules: boolean;
  boot_time_kill_switch: boolean;
  start_with_windows: boolean;
  start_minimized: boolean;
  vpn_dns_fallback: string;
}

export interface ZenithConfig {
  schema_version: number;
  settings: GlobalSettings;
  app_rules: AppRule[];
  website_rules: WebsiteRule[];
}

export interface DiscoveredApp {
  display_name: string;
  exe_path: string;
  portable_pattern: string;
  process_name: string;
  source: 'RUNNING' | 'INSTALLED' | 'UWP';
  pid: number;
  is_running: boolean;
  uwp_family: string;
}

export interface FlowEvent {
  id: number;
  timestamp_ms: number;
  pid: number;
  app_name: string;
  exe_path: string;
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  domain_sni: string;
  target_adapter_name: string;
  action_taken: string;
  matched_rule_id: string;
  bytes_tx: number;
  bytes_rx: number;
}

export interface PromptRequest {
  prompt_id: string;
  pid: number;
  app_name: string;
  exe_path: string;
  portable_pattern: string;
  protocol: string;
  remote_addr: string;
  remote_port: number;
  domain_sni: string;
  created_ms: number;
}

export interface EngineStatus {
  engine_connected: boolean;
  is_elevated: boolean;
  is_service_installed: boolean;
  is_service_running: boolean;
  portable_mode: boolean;
  wfp_active: boolean;
  divert_active: boolean;
  kill_switch_engaged: boolean;
  wfp_filter_count: number;
  active_proxied_tcp: number;
  active_proxied_udp: number;
  total_blocked_packets: number;
  total_vpn_routed_packets: number;
  total_bytes_tx: number;
  total_bytes_rx: number;
  tx_bps: number;
  rx_bps: number;
  active_primary_vpn_name: string;
  active_primary_vpn_up: boolean;
  last_error: string;
}

export interface AdapterEgressProbe {
  adapter_name: string;
  if_index: number;
  local_ip: string;
  dns_server_tested: string;
  resolved_probe_ip: string;
  public_egress_ip: string;
  reachable: boolean;
  error: string;
}

export interface WfpFilterAuditEntry {
  filter_id: number;
  name: string;
  layer: string;
  action: string;
  persistent: boolean;
}

export interface DiagnosticsReport {
  timestamp_ms: number;
  wfp_initialized: boolean;
  wfp_filter_count: number;
  divert_running: boolean;
  adapter_probes: AdapterEgressProbe[];
  wfp_filters: WfpFilterAuditEntry[];
  summary: string;
}

export interface SnapshotPayload {
  status: EngineStatus;
  config: ZenithConfig;
  adapters: AdapterInfo[];
  pending_prompts: PromptRequest[];
  recent_flows: FlowEvent[];
  last_event_id: number;
}
