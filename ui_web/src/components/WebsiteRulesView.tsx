import React, { useState } from 'react';
import { Globe, Lock, Plus, Shield, ShieldAlert, Trash2 } from 'lucide-react';
import type { AdapterInfo, AdapterSelector, RuleAction, WebsiteRule } from '../lib/types';
import { AdapterSelectorControl } from './AdapterSelectorControl';
import { ToggleSwitch } from './ToggleSwitch';
import { InfoTip, Tooltip } from './Tooltip';

interface Props {
  lockState: (rule: WebsiteRule) => string;
  rules: WebsiteRule[];
  adapters: AdapterInfo[];
  onUpsertRule: (rule: WebsiteRule) => Promise<void>;
  onDeleteRule: (id: string) => Promise<void>;
}

const DEFAULT_PRIMARY: AdapterSelector = {
  mode: 'PRIMARY_VPN',
  vendor_tag: '',
  description_pattern: '',
  alias_pattern: '',
  preferred_guid: '',
};

const QUICK_EXAMPLES = ['ifconfig.me', '*.openai.com', 'ipleak.net', '*.github.com', '104.16.0.0/12'];

export const WebsiteRulesView: React.FC<Props> = ({
  lockState,
  rules,
  adapters,
  onUpsertRule,
  onDeleteRule,
}) => {
  const [domainInput, setDomainInput] = useState('');
  const [action, setAction] = useState<RuleAction>('VPN_ONLY');
  const [targetAdapter, setTargetAdapter] = useState<AdapterSelector>(DEFAULT_PRIMARY);
  const [forceDns, setForceDns] = useState(true);
  const [blockQuic, setBlockQuic] = useState(true);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    // Many sites at once: split on commas, spaces, semicolons or new lines.
    const items = Array.from(
      new Set(
        domainInput
          .split(/[\s,;]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    );
    if (items.length === 0) return;
    for (const cleaned of items) {
      await addOne(cleaned);
    }
    setDomainInput('');
  };

  const addOne = async (cleaned: string) => {
    await onUpsertRule({
      id: '',
      enabled: true,
      domain_pattern: cleaned,
      is_cidr: false,
      action,
      target_adapter:
        action === 'DIRECT_ONLY'
          ? { ...targetAdapter, mode: targetAdapter.mode === 'PRIMARY_VPN' ? 'DIRECT_WAN' : targetAdapter.mode }
          : targetAdapter,
      allow_lan: false,
      block_quic_fallback: blockQuic,
      force_vpn_dns: forceDns,
      notes: '',
      resolved_ips: [],
      hit_count: 0,
      blocked_count: 0,
    });
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <h2 className="text-base font-bold text-white">Websites & IP Routing</h2>
        <InfoTip
          side="bottom"
          text="Enter example.com without https:// or a page path. Add *.example.com for subdomains. To cover every site, lock the whole browser."
        />
      </div>

      {/* Add Website Form */}
      <form
        onSubmit={handleAdd}
        className="rounded-2xl p-4 bg-slate-900/75 border border-slate-800/80 space-y-3"
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-end">
          <div className="lg:col-span-5">
            <label className="block text-[11px] font-semibold text-slate-300 mb-1">
              Websites, wildcards or IP ranges (paste many, one per line or comma-separated)
            </label>
            <textarea aria-label="Websites or IP ranges"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  e.currentTarget.form?.requestSubmit();
                }
              }}
              rows={domainInput.includes('\n') ? 4 : 1}
              placeholder="example.com, *.example.com"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700/80 rounded-xl text-xs text-white tabular-mono placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 resize-y"
            />
          </div>

          <div className="lg:col-span-3">
            <label className="block text-[11px] font-semibold text-slate-300 mb-1">Behavior</label>
            <select
              value={action}
              onChange={(e) => setAction(e.target.value as RuleAction)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700/80 rounded-xl text-xs text-white focus:outline-none focus:border-cyan-500"
            >
              <option value="VPN_ONLY">VPN Only (Kill Switch)</option>
              <option value="DIRECT_ONLY">Direct Bypass</option>
              <option value="BLOCK">Block Website</option>
            </select>
          </div>

          <div className="lg:col-span-3">
            {action !== 'BLOCK' && (
              <>
                <label className="block text-[11px] font-semibold text-slate-300 mb-1">Target VPN</label>
                <AdapterSelectorControl
                  value={targetAdapter}
                  adapters={adapters}
                  allowPrimaryOption={action === 'VPN_ONLY'}
                  allowDirectOption={action === 'DIRECT_ONLY'}
                  onChange={setTargetAdapter}
                />
              </>
            )}
          </div>

          <div className="lg:col-span-1">
            <button
              type="submit"
              className="w-full py-2 px-3 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1 transition-colors"
            >
              <Plus className="w-4 h-4" />
              Add
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {QUICK_EXAMPLES.map((ex) => (
              <button
                key={ex}
                type="button"
                onClick={() => setDomainInput(ex)}
                className="px-2 py-0.5 rounded-md bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-slate-700/70 tabular-mono"
              >
                {ex}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-3 text-xs">
            <Tooltip content="Look up this site through the VPN. Windows may reuse a cached address.">
              <button
                type="button"
                onClick={() => setForceDns(!forceDns)}
                className={`px-2 py-1 rounded-lg text-[11px] font-semibold border flex items-center gap-1 ${
                  forceDns
                    ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                <Globe className="w-3 h-3" /> VPN DNS
              </button>
            </Tooltip>

            <Tooltip content="Restrict some browser connections to improve website matching">
              <button
                type="button"
                onClick={() => setBlockQuic(!blockQuic)}
                className={`px-2 py-1 rounded-lg text-[11px] font-semibold border flex items-center gap-1 ${
                  blockQuic
                    ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                <Shield className="w-3 h-3" /> Improve matching
              </button>
            </Tooltip>
          </div>
        </div>
      </form>

      <p className="text-xs leading-5 text-slate-400">
        Enter a domain without https:// or a page path. Press Enter to add, or Shift + Enter for another line.
        Lock the entire browser in Applications if you need to cover every website.
      </p>
      {/* Website Rules List */}
      {rules.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center space-y-2">
          <Globe className="w-9 h-9 text-cyan-500/50 mx-auto" />
          <div className="text-sm font-semibold text-slate-200">No Website Rules</div>
        </div>
      ) : (
        <div className="space-y-2">
          {rules.map((w) => (
            <div
              key={w.id}
              className={`rounded-xl px-4 py-3 border flex flex-wrap items-center justify-between gap-3 ${
                w.enabled
                  ? 'bg-slate-900/75 border-slate-800'
                  : 'bg-slate-950/50 border-slate-800/50 opacity-60'
              }`}
            >
              <div className="min-w-[220px] flex-1">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span className="text-sm font-bold text-white tabular-mono">{w.domain_pattern}</span>
                  <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700">
                    {w.is_cidr ? 'IP range' : 'Website'}
                  </span>
                  {w.action === 'VPN_ONLY' && (
                    <Tooltip content="VPN connection status">
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 flex items-center gap-1">
                        <Lock className="w-2.5 h-2.5" /> {lockState(w)}
                      </span>
                    </Tooltip>
                  )}
                  {w.action === 'BLOCK' && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/15 text-rose-300 border border-rose-500/30 flex items-center gap-1">
                      <ShieldAlert className="w-2.5 h-2.5" /> Blocked
                    </span>
                  )}
                </div>

                {w.resolved_ips.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {w.resolved_ips.slice(0, 5).map((ip) => (
                      <span
                        key={ip}
                        className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] text-cyan-300 tabular-mono"
                      >
                        {ip}
                      </span>
                    ))}
                    {w.resolved_ips.length > 5 && (
                      <span className="text-[10px] text-slate-500">+{w.resolved_ips.length - 5}</span>
                    )}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={w.action}
                  onChange={(e) => onUpsertRule({ ...w, action: e.target.value as RuleAction })}
                  className="px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-slate-950 border border-slate-700 text-slate-200 focus:outline-none"
                >
                  <option value="VPN_ONLY">VPN Only</option>
                  <option value="DIRECT_ONLY">Direct Bypass</option>
                  <option value="BLOCK">Block</option>
                </select>

                {w.action !== 'BLOCK' && (
                  <AdapterSelectorControl
                    value={w.target_adapter}
                    adapters={adapters}
                    allowPrimaryOption={w.action === 'VPN_ONLY'}
                    allowDirectOption={w.action === 'DIRECT_ONLY'}
                    compact
                    onChange={(sel) => onUpsertRule({ ...w, target_adapter: sel })}
                  />
                )}

                <ToggleSwitch
                  checked={w.enabled}
                  ariaLabel={`Enable ${w.domain_pattern}`}
                  onChange={(v) => onUpsertRule({ ...w, enabled: v })}
                />

                <Tooltip content="Remove this website rule. An app lock still applies to the browser.">
                  <button
                    onClick={() => onDeleteRule(w.id)}
                    aria-label="Delete website rule"
                    className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </Tooltip>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
