import React, { useState } from "react";
import { api } from "../../api/client";
import { ConfidenceBadge, EnvBadge } from "../../components/Badges";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

export function AssetsTab({ assets, onInspect }: { assets: any[]; onInspect: (t: EvidenceTarget) => void }) {
  const [history, setHistory] = useState<any>(null);
  const [histErr, setHistErr] = useState<string | null>(null);

  const openHistory = async (e: React.MouseEvent, assetId: number) => {
    e.stopPropagation(); setHistErr(null);
    try { setHistory(await api.getAssetHistory(assetId)); } catch (err: any) { setHistErr(err?.message || "Failed to load asset history."); }
  };

  return (
    <div className="space-y-4">
      {histErr && <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-900">{histErr}</div>}

      {history && (
        <div data-testid="asset-history-panel" className="p-4 rounded-xl bg-white shadow-sm border border-blue-300 text-xs space-y-2.5">
          <div className="flex justify-between items-center">
            <div>
              <h4 className="font-bold text-blue-700">Asset Details & Historical Timeline: {history.asset.fqdn}</h4>
              <p className="text-[11px] text-slate-500">{history.asset.ownership_classification?.label} · Status: {history.asset.status} · First seen Scan #{history.asset.first_seen_scan} · Last seen Scan #{history.asset.last_seen_scan}</p>
            </div>
            <button onClick={() => setHistory(null)} className="text-slate-500 hover:text-slate-900">Close</button>
          </div>
          <div className="grid sm:grid-cols-3 gap-2 font-mono text-[11px]">
            <div className="p-2 rounded bg-slate-50 border border-slate-200">Findings: <b>{history.findings?.length ?? 0}</b></div>
            <div className="p-2 rounded bg-slate-50 border border-slate-200">SBOM Components: <b>{history.sbom_components?.length ?? 0}</b></div>
            <div className="p-2 rounded bg-slate-50 border border-slate-200">Threat Matches: <b>{history.threat_matches?.length ?? 0}</b></div>
          </div>
          {history.timeline?.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[11px] font-mono">
                <thead className="text-slate-500 border-b border-slate-200"><tr><th className="py-1">Scan</th><th>IP</th><th>Env</th><th>Ports</th><th>Attribution</th></tr></thead>
                <tbody className="divide-y divide-slate-100">
                  {history.timeline.map((pt: any) => (<tr key={pt.scan_id}><td className="py-1 text-blue-700">#{pt.scan_id}</td><td>{pt.ip || "-"}</td><td>{pt.env}</td><td>{pt.ports_count}</td><td>{pt.attribution_score != null ? `${Math.round(pt.attribution_score * 100)}%` : "-"}</td></tr>))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-500 border-b border-slate-200">
            <tr><th className="p-3">FQDN & Ownership</th><th>IP / Cloud</th><th>Environment</th><th>Attribution</th><th>Banking Journeys</th><th>Ports</th><th>History</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {assets.map((a) => (
              <tr key={a.id} onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn, extra: { cert: a.cert_info, infra: a.infra_info, ownership: a.ownership_classification, attribution_top3: a.attribution_expl, model_version: a.attribution_model_version } })} className="hover:bg-slate-50 cursor-pointer">
                <td className="p-3 font-mono text-blue-700">
                  <div>{a.fqdn} {a.is_shadow && <span className="ml-1 px-1.5 py-0.5 text-[10px] rounded bg-rose-50 border border-rose-200 text-rose-700">SHADOW</span>}</div>
                  {a.ownership_classification?.label && <div className="text-[10px] text-slate-500">{a.ownership_classification.label}</div>}
                </td>
                <td className="font-mono text-slate-700">{a.ip || a.infra_info?.cloud || "CNAME"}</td>
                <td><EnvBadge env={a.env} /></td>
                <td><ConfidenceBadge value={a.attribution_score} /></td>
                <td className="text-slate-700">{(a.journeys || []).join(", ")}</td>
                <td className="font-mono text-slate-500">{(a.ports || []).map((p: any) => p.port).join(", ") || "-"}</td>
                <td><button onClick={(e) => openHistory(e, a.id)} className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-blue-700 text-[11px]">History</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
