import React, { useState } from 'react';
import { CheckCircle2, Play, ShieldCheck, Stethoscope, XCircle } from 'lucide-react';
import { bridge } from '../lib/bridge';
import type { DiagnosticsReport } from '../lib/types';
import { InfoTip } from './Tooltip';

export const DiagnosticsView: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [error, setError] = useState<string>('');

  const handleRun = async () => {
    setLoading(true);
    setError('');
    try {
      const rep = await bridge.runDiagnostics();
      setReport(rep);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-bold text-white">Leak Audit</h2>
          <InfoTip
            side="bottom"
            text="Run Audit contacts a public IP service through each available connection, including your regular internet. Compare the results with the IP shown inside the locked app."
          />
        </div>

        <button
          onClick={handleRun}
          disabled={loading}
          className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs flex items-center gap-2 transition-colors shadow-lg shadow-cyan-500/15"
        >
          <Play className="w-4 h-4" />
          {loading ? 'Probing...' : 'Run Audit'}
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-950/30 border border-rose-500/40 text-xs text-rose-200">{error}</div>
      )}

      {!report && !loading && (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center space-y-2">
          <Stethoscope className="w-9 h-9 text-cyan-500/60 mx-auto" />
          <div className="text-sm font-semibold text-slate-200">Check your connections</div>
          <p className="mx-auto max-w-md text-sm leading-6 text-slate-300">
            This sends a test request through each available connection, including your regular internet.
            Compare the VPN result with the public IP shown inside your locked app.
          </p>
          <button
            onClick={handleRun}
            className="mt-1 px-4 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-xs font-semibold"
          >
            Run Live Egress & WFP Audit
          </button>
        </div>
      )}

      {report && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
              <div>
                <div className="text-sm font-bold text-white">{report.summary}</div>
                <div className="text-[11px] text-slate-400 tabular-mono">
                  {new Date(report.timestamp_ms).toLocaleTimeString()}
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 overflow-x-auto">
            <div className="px-4 py-3 border-b border-slate-800 text-xs font-bold text-slate-200 flex items-center gap-2">
              <span>Adapter Egress & DNS Probes</span>
              <InfoTip text="Each row tests one network connection. A reachable VPN does not prove that every app is using it." />
            </div>
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-950/70 text-[11px] uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Adapter</th>
                  <th className="py-2.5 px-4">Local IP</th>
                  <th className="py-2.5 px-4">DNS</th>
                  <th className="py-2.5 px-4">Public Exit IP</th>
                  <th className="py-2.5 px-4">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 tabular-mono">
                {report.adapter_probes.map((p) => (
                  <tr key={p.if_index} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-4 font-sans font-semibold text-white">
                      {p.adapter_name} <span className="text-slate-500 text-[10px]">if#{p.if_index}</span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">{p.local_ip}</td>
                    <td className="py-2.5 px-4 text-slate-400">{p.dns_server_tested}</td>
                    <td className="py-2.5 px-4 text-cyan-300 font-bold">{p.public_egress_ip || '—'}</td>
                    <td className="py-2.5 px-4 font-sans">
                      {p.reachable ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Verified
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400">
                          <XCircle className="w-3.5 h-3.5" /> {p.error || 'Unreachable'}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 text-xs font-bold text-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span>Windows Filtering Platform (BFE) Filters</span>
                <InfoTip text="These are the rules Zenith installed in Windows. One app can need several filters." />
              </div>
              <span className="text-cyan-400 tabular-mono">{report.wfp_filters.length} active</span>
            </div>
            <div className="max-h-72 overflow-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="sticky top-0 bg-slate-950 text-[11px] uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-4">ID</th>
                    <th className="py-2 px-4">Rule</th>
                    <th className="py-2 px-4">Layer</th>
                    <th className="py-2 px-4">Action</th>
                    <th className="py-2 px-4">Mode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/50">
                  {report.wfp_filters.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500">
                        No active WFP filters.
                      </td>
                    </tr>
                  ) : (
                    report.wfp_filters.map((f) => (
                      <tr key={f.filter_id}>
                        <td className="py-2 px-4 tabular-mono text-slate-500">{f.filter_id}</td>
                        <td className="py-2 px-4 text-slate-200">{f.name}</td>
                        <td className="py-2 px-4 tabular-mono text-[11px] text-slate-400">{f.layer}</td>
                        <td className="py-2 px-4">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              f.action === 'BLOCK' ? 'bg-rose-500/15 text-rose-300' : 'bg-emerald-500/15 text-emerald-300'
                            }`}
                          >
                            {f.action}
                          </span>
                        </td>
                        <td className="py-2 px-4 text-slate-400 text-[11px]">
                          {f.persistent ? 'Fail-Closed' : 'Dynamic'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
