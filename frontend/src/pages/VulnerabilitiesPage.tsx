import React, { useState } from "react";
import { ConfidenceBadge, SeverityBadge, VerdictBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";

export function VulnerabilitiesPage({
  vulns,
  onInspect
}: {
  vulns: any[];
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [filter, setFilter] = useState<"all" | "actionable" | "suppressed">("all");

  const filtered = vulns.filter((v) => {
    if (filter === "actionable") return v.verdict === "Applicable" || v.verdict === "Likely";
    if (filter === "suppressed") return v.verdict === "Not applicable" || v.verdict === "Unlikely";
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex gap-2">
          {[
            ["all", `All Findings (${vulns.length})`],
            ["actionable", `Actionable (${vulns.filter((v) => v.verdict === "Applicable" || v.verdict === "Likely").length})`],
            ["suppressed", `Suppressed / Backported (${vulns.filter((v) => v.verdict === "Not applicable" || v.verdict === "Unlikely").length})`]
          ].map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setFilter(k as any)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium ${filter === k ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400"}`}
            >
              {lbl}
            </button>
          ))}
        </div>
        <p className="text-xs text-slate-400">Click any row to inspect raw signals, backport advisories & risk breakdown.</p>
      </div>

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">CVE / Finding</th>
              <th>Asset & Tech</th>
              <th>CVSS / EPSS / KEV</th>
              <th>Verdict</th>
              <th>Risk</th>
              <th>Conf</th>
              <th>Analyst Rationale</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {filtered.map((v) => (
              <tr
                key={v.id}
                onClick={() => onInspect({ subjectType: "finding", subjectId: v.id, title: v.title, extra: { verdict: v.verdict, signals: v.signals, risk_breakdown: v.risk_breakdown } })}
                className="hover:bg-slate-800/50 cursor-pointer"
              >
                <td className="p-3 font-mono font-semibold text-slate-100">{v.cve_id || v.kind}</td>
                <td>
                  <div className="font-mono text-cyan-300">{v.asset}</div>
                  <div className="text-[11px] text-slate-400">{v.technology}</div>
                </td>
                <td className="font-mono">
                  {v.cvss ? `${v.cvss} / ${(v.epss * 100).toFixed(0)}%` : "-"}
                  {v.kev && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-red-600 text-white text-[10px] font-bold">KEV</span>}
                </td>
                <td><VerdictBadge verdict={v.verdict} /></td>
                <td><SeverityBadge severity={v.severity} score={v.risk_score} /></td>
                <td><ConfidenceBadge value={v.confidence} /></td>
                <td className="max-w-xs text-slate-300 pr-3">{v.rationale}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
