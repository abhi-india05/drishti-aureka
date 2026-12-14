import React from "react";
import { ConfidenceBadge, EnvBadge } from "../../components/Badges";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

export function AssetsTab({
  assets,
  onInspect
}: {
  assets: any[];
  onInspect: (t: EvidenceTarget) => void;
}) {
  return (
    <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-slate-400 border-b border-slate-800">
          <tr>
            <th className="p-3">FQDN</th>
            <th>IP / Cloud</th>
            <th>Environment</th>
            <th>Attribution</th>
            <th>Model</th>
            <th>Banking Journeys</th>
            <th>Ports</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/60">
          {assets.map((a) => (
            <tr
              key={a.id}
              onClick={() =>
                onInspect({
                  subjectType: "asset",
                  subjectId: a.id,
                  title: a.fqdn,
                  extra: {
                    cert: a.cert_info,
                    infra: a.infra_info,
                    attribution_top3: a.attribution_expl,
                    model_version: a.attribution_model_version
                  }
                })
              }
              className="hover:bg-slate-800/50 cursor-pointer"
            >
              <td className="p-3 font-mono text-cyan-300">
                {a.fqdn}{" "}
                {a.is_shadow && (
                  <span className="ml-1 px-1.5 py-0.5 text-[10px] rounded bg-pink-500/20 text-pink-300">
                    SHADOW
                  </span>
                )}
              </td>
              <td className="font-mono text-slate-300">{a.ip || a.infra_info?.cloud || "CNAME"}</td>
              <td><EnvBadge env={a.env} /></td>
              <td><ConfidenceBadge value={a.attribution_score} /></td>
              <td className="font-mono text-[11px] text-slate-400">{a.attribution_model_version || "synthetic-baseline"}</td>
              <td className="text-slate-300">{(a.journeys || []).join(", ")}</td>
              <td className="font-mono text-slate-400">{(a.ports || []).map((p: any) => p.port).join(", ") || "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
