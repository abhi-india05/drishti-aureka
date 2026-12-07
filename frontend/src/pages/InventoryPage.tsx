import React, { useState } from "react";
import { api } from "../api/client";
import { ConfidenceBadge, EnvBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";

export function InventoryPage({
  assets,
  apis,
  thirdParties,
  onInspect,
  onRefresh
}: {
  assets: any[];
  apis: any[];
  thirdParties: any[];
  onInspect: (t: EvidenceTarget) => void;
  onRefresh: () => void;
}) {
  const [tab, setTab] = useState<"assets" | "shadow" | "apis" | "vendors">("assets");
  const [blast, setBlast] = useState<any>(null);

  const shadowAssets = assets.filter((a) => a.is_shadow || a.analyst_label);

  const handleFeedback = async (assetId: number, label: "confirmed" | "rejected") => {
    await api.submitFeedback(assetId, label);
    onRefresh();
  };

  const handleBlast = async (vendorId: number, vendorName: string) => {
    const res = await api.getBlastRadius(vendorId);
    setBlast({ ...res, vendorName });
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-2 border-b border-slate-800 pb-3">
        {[
          ["assets", `All Assets (${assets.length})`],
          ["shadow", `Shadow Assets (${shadowAssets.length})`],
          ["apis", `API Inventory (${apis.length})`],
          ["vendors", `Third-Party Vendors (${thirdParties.length})`]
        ].map(([k, label]) => (
          <button
            key={k}
            onClick={() => setTab(k as any)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400 hover:text-slate-200"}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "assets" && (
        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">FQDN</th>
                <th>IP / Cloud</th>
                <th>Environment</th>
                <th>Attribution</th>
                <th>Banking Journeys</th>
                <th>Ports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {assets.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn, extra: { cert: a.cert_info, infra: a.infra_info, attribution_top3: a.attribution_expl } })}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="p-3 font-mono text-cyan-300">
                    {a.fqdn} {a.is_shadow && <span className="ml-1 px-1.5 py-0.5 text-[10px] rounded bg-pink-500/20 text-pink-300">SHADOW</span>}
                  </td>
                  <td className="font-mono text-slate-300">{a.ip || a.infra_info?.cloud || "CNAME"}</td>
                  <td><EnvBadge env={a.env} /></td>
                  <td><ConfidenceBadge value={a.attribution_score} /></td>
                  <td className="text-slate-300">{(a.journeys || []).join(", ")}</td>
                  <td className="font-mono text-slate-400">{(a.ports || []).map((p: any) => p.port).join(", ") || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "shadow" && (
        <div className="space-y-3">
          {shadowAssets.map((a) => (
            <div key={a.id} className="p-4 rounded-xl bg-slate-900 border border-pink-500/30 flex flex-col md:flex-row justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-bold text-pink-300">{a.fqdn}</span>
                  <EnvBadge env={a.env} />
                  <span className="text-xs text-slate-400">Attribution Score: <ConfidenceBadge value={a.attribution_score} /></span>
                  {a.analyst_label && <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">Analyst: {a.analyst_label}</span>}
                </div>
                <p className="text-xs text-slate-400">Top 3 Logistic Regression Attribution Features:</p>
                <div className="flex flex-wrap gap-2">
                  {(a.attribution_expl || []).map((e: any) => (
                    <span key={e.feature} className="text-xs font-mono px-2 py-1 rounded bg-slate-950 border border-slate-800 text-cyan-300">
                      {e.feature} (+{e.contribution})
                    </span>
                  ))}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => handleFeedback(a.id, "confirmed")}
                  className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold"
                >
                  Confirm & Onboard
                </button>
                <button
                  onClick={() => handleFeedback(a.id, "rejected")}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs"
                >
                  Reject
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "apis" && (
        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Type</th>
                <th>Endpoint URL</th>
                <th>Auth</th>
                <th>Status</th>
                <th>Risk</th>
                <th>Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {apis.map((x) => (
                <tr
                  key={x.id}
                  onClick={() => onInspect({ subjectType: "api", subjectId: x.id, title: `${x.api_type} ${x.base_url}`, extra: { endpoints: x.endpoints, docs: x.docs_url } })}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="p-3 font-semibold text-amber-300">{x.api_type}</td>
                  <td className="font-mono text-cyan-300">{x.base_url}</td>
                  <td className="font-mono">{x.auth_type}</td>
                  <td>
                    {x.documented ? (
                      <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">Documented</span>
                    ) : (
                      <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-semibold">Undocumented</span>
                    )}
                  </td>
                  <td className="font-mono font-bold text-red-300">{x.risk_score}</td>
                  <td><ConfidenceBadge value={x.confidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "vendors" && (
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
      )}
    </div>
  );
}
