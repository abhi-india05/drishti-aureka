import React from "react";
import { CheckCircle2, XCircle, MinusCircle, Lock } from "lucide-react";

export function BenchmarksAuditPage({ bench, audit }: { bench: any; audit: any }) {
  const bins = Array.isArray(bench?.reliability_bins) ? bench.reliability_bins : [];

  return (
    <div className="space-y-6">
      {/* Drishti Bench Metrics */}
      <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
          <h3 className="font-semibold text-sm text-cyan-300">Drishti Bench — Ground-Truth Evaluation Scorecard</h3>
          <span className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 px-2.5 py-1 rounded">
            Honesty Note: ML trained & benchmarked on synthetic lab data (demobank.test)
          </span>
        </div>
        {bench?.metrics ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2">ID</th>
                  <th>Metric</th>
                  <th>Measured</th>
                  <th>Target</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {bench.metrics.map((m: any) => (
                  <tr key={m.id}>
                    <td className="py-2 font-mono font-bold text-cyan-300">{m.id}</td>
                    <td>{m.name}</td>
                    <td className="font-mono font-bold">
                      {m.value}{m.unit ? ` ${m.unit}` : ""}
                    </td>
                    <td className="font-mono text-slate-400">{m.target}</td>
                    <td>
                      {m.applicable === false ? (
                        <span className="inline-flex items-center gap-1 text-slate-400">
                          <MinusCircle className="w-3.5 h-3.5" /> N/A
                        </span>
                      ) : m.passed ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" /> PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-400">
                          <XCircle className="w-3.5 h-3.5" /> REVIEW
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">Run a scan to generate Drishti Bench metrics.</p>
        )}

        {/* Reliability Calibration Bins */}
        {bins.length > 0 && (
          <div className="pt-3 border-t border-slate-800 space-y-2">
            <h4 className="text-xs font-semibold text-slate-200">Attribution Probability Calibration (Reliability Bins)</h4>
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2 text-xs font-mono">
              {bins.map((b: any) => (
                <div key={b.bin} className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex justify-between text-slate-300">
                    <span>Bin {b.bin}</span>
                    <span className="text-slate-500">n={b.count}</span>
                  </div>
                  <div className="text-[11px] text-cyan-300">Conf: {(b.confidence * 100).toFixed(1)}% · Acc: {(b.accuracy * 100).toFixed(1)}%</div>
                  <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
                    <div className="h-full bg-cyan-500" style={{ width: `${Math.round(b.accuracy * 100)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Scope Manifest & Tamper-Evident Audit Chain */}
      <div className="grid md:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
          <h3 className="font-semibold text-sm flex items-center gap-2">
            <Lock className="w-4 h-4 text-emerald-400" /> HMAC-SHA256 Signed Scope Manifest
          </h3>
          <pre className="text-xs bg-slate-950 p-3 rounded border border-slate-800 text-slate-300 overflow-x-auto">
            {audit?.scope_manifest || "Loading..."}
          </pre>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-sm">Tamper-Evident Hash-Chained Audit Log</h3>
            {audit?.audit_chain?.valid && (
              <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono">
                CHAIN VERIFIED ({audit.audit_chain.entries} rows)
              </span>
            )}
          </div>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs font-mono">
            {(audit?.logs || []).slice(0, 30).map((l: any) => (
              <div key={l.id} className="p-2 rounded bg-slate-950 border border-slate-800 flex justify-between gap-2">
                <span className={l.allowed ? "text-emerald-300" : "text-red-400"}>
                  [{l.allowed ? "ALLOW" : "DENY"}] {l.action} → {l.target} ({l.technique})
                </span>
                <span className="text-slate-500">{l.hash}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
