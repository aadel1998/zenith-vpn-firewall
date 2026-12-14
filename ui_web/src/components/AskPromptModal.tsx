import React, { useState } from 'react';
import { Lock, ShieldAlert, ShieldBan, Wifi } from 'lucide-react';
import type { AdapterInfo, AdapterSelector, PromptRequest, RuleAction } from '../lib/types';
import { AdapterSelectorControl } from './AdapterSelectorControl';
import { AppIcon } from './AppIcon';

interface Props {
  prompt: PromptRequest;
  adapters: AdapterInfo[];
  onResolve: (promptId: string, action: RuleAction, remember: boolean, targetAdapter?: AdapterSelector) => Promise<void>;
}

export const AskPromptModal: React.FC<Props> = ({ prompt, adapters, onResolve }) => {
  const [remember, setRemember] = useState(true);
  const [target, setTarget] = useState<AdapterSelector>({
    mode: 'PRIMARY_VPN',
    vendor_tag: '',
    description_pattern: '',
    alias_pattern: '',
    preferred_guid: '',
  });

  return (
    <div className="fixed bottom-5 right-5 z-50 w-96 rounded-2xl bg-[#0e1628] border border-amber-500/50 shadow-2xl p-4 space-y-3">
      <div className="flex items-start gap-3">
        <div className="p-2 rounded-xl bg-amber-500/15 text-amber-400 shrink-0">
          <ShieldAlert className="w-5 h-5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-xs font-bold text-amber-300 uppercase tracking-wide">
            New Application Connection Request
          </div>
          <div className="flex items-center gap-2 mt-1.5">
            <AppIcon exePath={prompt.exe_path} size={28} />
            <div className="min-w-0">
              <div className="text-sm font-bold text-white truncate">{prompt.app_name}</div>
              <div className="text-[11px] text-slate-400 tabular-mono truncate">{prompt.portable_pattern}</div>
            </div>
          </div>
          <div className="mt-2 px-2.5 py-1.5 rounded-lg bg-slate-950/80 border border-slate-800 text-[11px] tabular-mono text-slate-300">
            {prompt.protocol} → {prompt.domain_sni || prompt.remote_addr}:{prompt.remote_port}
          </div>
        </div>
      </div>

      <div>
        <label className="block text-[10px] font-semibold text-slate-400 mb-1">VPN Target (if Lock to VPN)</label>
        <AdapterSelectorControl
          value={target}
          adapters={adapters}
          allowPrimaryOption
          compact
          onChange={setTarget}
        />
      </div>

      <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
        <input
          type="checkbox"
          checked={remember}
          onChange={(e) => setRemember(e.target.checked)}
          className="accent-cyan-500"
        />
        Save as permanent firewall rule
      </label>

      <div className="grid grid-cols-3 gap-2 pt-1">
        <button
          onClick={() => onResolve(prompt.prompt_id, 'VPN_ONLY', remember, target)}
          className="px-2 py-2 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-200 text-xs font-bold flex items-center justify-center gap-1"
        >
          <Lock className="w-3.5 h-3.5" /> VPN Only
        </button>
        <button
          onClick={() =>
            onResolve(prompt.prompt_id, 'DIRECT_ONLY', remember, {
              mode: 'DIRECT_WAN',
              vendor_tag: '',
              description_pattern: '',
              alias_pattern: '',
              preferred_guid: '',
            })
          }
          className="px-2 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-xs font-bold flex items-center justify-center gap-1"
        >
          <Wifi className="w-3.5 h-3.5" /> Direct
        </button>
        <button
          onClick={() => onResolve(prompt.prompt_id, 'BLOCK', remember)}
          className="px-2 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-bold flex items-center justify-center gap-1"
        >
          <ShieldBan className="w-3.5 h-3.5" /> Block
        </button>
      </div>
    </div>
  );
};
