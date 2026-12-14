import React from "react";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

export function InfrastructureTab({
  infrastructure,
  assets,
  onInspect
}: {
  infrastructure: any[];
  assets: any[];
  onInspect: (t: EvidenceTarget) => void;
}) {
  const rows = infrastructure.length > 0 ? infrastructure : assets;
  return (
    <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
      {rows.length === 0 ? (
        <div className="p-6 text-center text-xs text-slate-400">No infrastructure records available for this scan.</div>
      ) : (
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">Asset</th>
              <th>IP</th>
              <th>ASN / Org</th>
              <th>Cloud / CDN / WAF</th>
              <th>DNS Provider</th>
              <th>Open Ports</th>
              <th>TLS</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {rows.map((row: any) => {
              const aid = row.asset_id ?? row.id;
              const asn = row.asn ?? row.infra_info?.asn ?? "unknown";
              const asOrg = row.as_org ?? row.infra_info?.as_org ?? "";
              const cloud = row.cloud ?? row.infra_info?.cloud ?? "none";
              const cdn = row.cdn_waf ?? row.infra_info?.cdn_waf ?? "none";
              const dnsProv = row.dns_provider ?? row.infra_info?.dns_provider ?? "unknown";
              const tls = row.tls ?? row.cert_info ?? {};
              return (
                <tr
                  key={aid}
                  onClick={() => onInspect({ subjectType: "asset", subjectId: aid, title: `Infrastructure: ${row.fqdn}`, extra: { ip: row.ip, asn, cloud, cdn_waf: cdn, tls } })}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="p-3 font-mono text-cyan-300">{row.fqdn}</td>
                  <td className="font-mono text-slate-300">{row.ip || "CNAME"}</td>
                  <td className="font-mono text-slate-400">{asn}{asOrg ? ` (${asOrg})` : ""}</td>
                  <td className="text-slate-300">{cloud !== "none" ? cloud : cdn}</td>
                  <td className="text-slate-400">{dnsProv}</td>
                  <td className="font-mono text-slate-400">{(row.ports || []).map((p: any) => `${p.port}/${p.service}`).join(", ") || "-"}</td>
                  <td className="font-mono text-slate-400">
                    {tls.present ? `${tls.tls_version || "TLS"} (${tls.days_remaining ?? "?"}d)` : "-"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}
