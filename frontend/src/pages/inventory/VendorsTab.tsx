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

  const handleBlast = async (vendorId: number, vendorName: string) => {
    const res = await api.getBlastRadius(vendorId, scanId);
    setBlast({ ...res, vendorName });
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

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">Vendor</th>
              <th>Category</th>
              <th>Risk Score</th>
              <th>Dependencies</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {thirdParties.map((v) => (
              <tr key={v.id} className="hover:bg-slate-800/40">
                <td className="p-3 font-semibold text-purple-300">{v.name}</td>
                <td>{v.category}</td>
                <td className="font-mono font-bold text-amber-300">{v.risk_score} / 100</td>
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
                  <button
                    onClick={() => handleBlast(v.id, v.name)}
                    className="px-2.5 py-1 rounded bg-purple-600/30 border border-purple-500/40 text-purple-200 hover:bg-purple-600/50"
                  >
                    Blast Radius
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
