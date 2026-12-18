import React, { useState } from "react";
import { api } from "../../api/client";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

export function VendorsTab({
  thirdParties,
  scanId,
  onInspect
}: {
  thirdParties: any[];
  scanId?: number;
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [blast, setBlast] = useState<any>(null);
  const [history, setHistory] = useState<any>(null);

  const handleBlast = async (vendorId: number, vendorName: string) => {
    setHistory(null);
    const res = await api.getBlastRadius(vendorId, scanId);
    setBlast({ ...res, vendorName });
  };

  const handleHistory = async (vendorId: number) => {
    setBlast(null);
    const res = await api.getVendorHistory(vendorId);
    setHistory(res);
  };

  return (
    <div className="space-y-4">
      {blast && (
        <div className="p-4 rounded-xl bg-purple-950/40 border border-purple-500/40 text-xs space-y-2">
          <div className="flex justify-between">
            <h4 className="font-bold text-purple-200">Blast Radius Analysis: {blast.vendorName}</h4>
            <button onClick={() => setBlast(null)} className="text-slate-400 hover:text-white">Close</button>
          </div>
          <p><b>Affected Banking Journeys:</b> {blast.affected_journeys.join(", ") || "None"}</p>
          <p><b>Affected Assets:</b> {blast.affected_assets.map((a: any) => a.fqdn).join(", ")}</p>
          <p><b>Aggregate External Risk at Stake:</b> <span className="font-mono text-red-300">{blast.total_risk_at_stake}</span></p>
        </div>
      )}

      {history && (
        <div data-testid="vendor-history-panel" className="p-4 rounded-xl bg-cyan-950/30 border border-cyan-500/40 text-xs space-y-2">
          <div className="flex justify-between">
            <h4 className="font-bold text-cyan-200">Historical Vendor Risk: {history.name} ({history.category})</h4>
            <button onClick={() => setHistory(null)} className="text-slate-400 hover:text-white">Close</button>
          </div>
          {(!history.history || history.history.length === 0) ? (
            <p className="text-slate-400">No historical scan observations recorded for this vendor yet.</p>
          ) : (
            <table className="w-full text-left text-[11px]">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-1">Scan</th>
                  <th>Timestamp</th>
                  <th>Risk Score</th>
                  <th>Dependencies</th>
                  <th>Missing SRI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {history.history.map((pt: any) => (
                  <tr key={pt.scan_id}>
                    <td className="py-1 text-cyan-300">#{pt.scan_id}</td>
                    <td className="text-slate-400">{(pt.timestamp || "").slice(0, 19).replace("T", " ")}</td>
                    <td className="font-bold text-amber-300">{pt.risk_score} / 100</td>
                    <td>{pt.dependency_count}</td>
                    <td>{pt.missing_sri_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">Vendor & Rationale</th>
              <th>Category & Journeys</th>
              <th>Risk Score</th>
              <th>Dependencies</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {thirdParties.map((v) => (
              <tr key={v.id} className="hover:bg-slate-800/40">
                <td className="p-3">
                  <div className="font-semibold text-purple-300">{v.name}</div>
                  {v.risk_rationale && (
                    <div className="text-[11px] text-slate-400 mt-0.5 max-w-xs">{v.risk_rationale}</div>
                  )}
                </td>
                <td>
                  <div className="text-slate-200">{v.category}</div>
                  {Array.isArray(v.affected_journeys) && v.affected_journeys.length > 0 && (
                    <div className="text-[10px] text-cyan-300 mt-0.5">{v.affected_journeys.join(", ")}</div>
                  )}
                </td>
                <td className="font-mono font-bold text-amber-300">
                  <div>{v.risk_score} / 100</div>
                  {v.js_vuln_count > 0 && (
                    <span className="inline-block mt-1 px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 text-[10px]">
                      {v.js_vuln_count} JS vuln(s)
                    </span>
                  )}
                </td>
                <td className="text-slate-300">
                  {v.dependencies.map((d: any) => (
                    <span
                      key={d.id}
                      onClick={() => onInspect({ subjectType: "dep", subjectId: d.id, title: `${v.name} (${d.kind}) on ${d.asset}` })}
                      className="inline-block mr-1.5 mb-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-800 cursor-pointer hover:border-cyan-500"
                    >
                      {d.asset} [{d.kind}{d.has_sri === false ? " · NO SRI" : ""}]
                    </span>
                  ))}
                </td>
                <td>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      onClick={() => handleBlast(v.id, v.name)}
                      className="px-2.5 py-1 rounded bg-purple-600/30 border border-purple-500/40 text-purple-200 hover:bg-purple-600/50"
                    >
                      Blast Radius
                    </button>
                    <button
                      onClick={() => handleHistory(v.id)}
                      className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-cyan-200 hover:bg-slate-700"
                    >
                      History
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
