import React, { useState } from "react";
import { ConfidenceBadge, SeverityBadge, VerdictBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";

const REGULATORY_DISCLAIMER =
  "Regulatory mappings are indicative thematic associations, not legal advice, compliance certification, or a determination of regulatory compliance. Verify applicable requirements against authoritative source documents.";

function renderTagLabel(tag: any): { framework: string; theme: string; reason: string } {
  if (typeof tag === "string") {
    return { framework: tag, theme: "", reason: "" };
  }
  return {
    framework: tag.framework || "Theme",
    theme: tag.theme || "",
    reason: tag.reason || ""
  };
}

export function VulnerabilitiesPage({
  vulns,
  onInspect
}: {
  vulns: any[];
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [filter, setFilter] = useState<"all" | "actionable" | "suppressed" | "js_osv">("all");

  const isJsOsv = (v: any) => v.kind === "js_vuln" || Boolean(v.osv_id);

  const filtered = vulns.filter((v) => {
    if (filter === "actionable") return v.verdict === "Applicable" || v.verdict === "Likely";
    if (filter === "suppressed") return v.verdict === "Not applicable" || v.verdict === "Unlikely";
    if (filter === "js_osv") return isJsOsv(v);
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-2">
          {[
            ["all", `All Findings (${vulns.length})`],
            ["actionable", `Actionable (${vulns.filter((v) => v.verdict === "Applicable" || v.verdict === "Likely").length})`],
            ["js_osv", `JS / OSV Libraries (${vulns.filter(isJsOsv).length})`],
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
        <p className="text-xs text-slate-400">Click any row to inspect raw signals, regulatory theme rationale, OSV ranges & risk breakdown.</p>
      </div>

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
        {filtered.length === 0 ? (
          <div data-testid="empty-vulns-state" className="p-6 text-center text-xs text-slate-400">
            No vulnerability findings match the selected filter.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">CVE / OSV Advisory</th>
                <th>Asset & Tech / Provenance</th>
                <th>CVSS / EPSS / KEV</th>
                <th>Verdict</th>
                <th>Risk</th>
                <th>Conf</th>
                <th>Regulatory Themes</th>
                <th>Analyst Rationale</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((v) => {
                const tags = Array.isArray(v.compliance_tags) ? v.compliance_tags.map(renderTagLabel) : [];
                return (
                  <tr
                    key={v.id}
                    onClick={() =>
                      onInspect({
                        subjectType: "finding",
                        subjectId: v.id,
                        title: v.title,
                        extra: {
                          verdict: v.verdict,
                          osv_id: v.osv_id,
                          osv_aliases: v.osv_aliases,
                          affected_ranges: v.affected_ranges,
                          fingerprint_method: v.fingerprint_method,
                          source_url: v.source_url,
                          regulatory_themes: v.compliance_tags,
                          signals: v.signals,
                          risk_breakdown: v.risk_breakdown
                        }
                      })
                    }
                    className="hover:bg-slate-800/50 cursor-pointer"
                  >
                    <td className="p-3 font-mono font-semibold text-slate-100">
                      <div>{v.cve_id || v.osv_id || v.kind}</div>
                      {v.osv_id && v.cve_id && (
                        <span className="inline-block mt-1 px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 text-[10px]">
                          OSV: {v.osv_id}
                        </span>
                      )}
                      {v.osv_id && !v.cve_id && Array.isArray(v.osv_aliases) && v.osv_aliases.length > 0 && (
                        <span className="inline-block mt-1 px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                          {v.osv_aliases[0]}
                        </span>
                      )}
                    </td>
                    <td>
                      <div className="font-mono text-cyan-300">{v.asset}</div>
                      <div className="text-[11px] text-slate-400">{v.technology}</div>
                      {(v.fingerprint_method || v.source_url) && (
                        <div className="mt-1 space-y-0.5 text-[10px] font-mono text-slate-400">
                          {v.fingerprint_method && (
                            <span className="inline-block px-1.5 py-0.5 rounded bg-teal-500/15 text-teal-300 border border-teal-500/30">
                              {v.fingerprint_method}
                            </span>
                          )}
                          {v.source_url && (
                            <div className="truncate max-w-[220px] text-slate-500" title={v.source_url}>
                              {v.source_url}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="font-mono">
                      <div>
                        {v.cvss ? `${v.cvss} / ${(v.epss * 100).toFixed(0)}%` : "-"}
                        {v.kev && (
                          <span
                            title={v.kev_context ? `CISA KEV (${v.kev_context.date_added || "listed"}) · Ransomware: ${v.kev_context.known_ransomware_use} · ${v.kev_context.required_action}` : "Listed in CISA KEV catalog"}
                            className="ml-1.5 px-1.5 py-0.5 rounded bg-red-600 text-white text-[10px] font-bold"
                          >
                            KEV
                          </span>
                        )}
                      </div>
                      {v.kev_context && (
                        <div className="text-[10px] text-amber-300 mt-0.5">
                          KEV {v.kev_context.date_added || ""}{v.kev_context.known_ransomware_use === "Known" ? " · Ransomware" : ""}
                        </div>
                      )}
                      {v.threat_match_count > 0 && (
                        <div className="text-[10px] text-cyan-300 mt-0.5">
                          {v.threat_match_count} TI match(es)
                        </div>
                      )}
                    </td>
                    <td><VerdictBadge verdict={v.verdict} /></td>
                    <td><SeverityBadge severity={v.severity} score={v.risk_score} /></td>
                    <td><ConfidenceBadge value={v.confidence} /></td>
                    <td className="max-w-[190px]">
                      {tags.length === 0 ? (
                        <span className="text-[11px] text-slate-500">Unmapped</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {tags.map((t: { framework: string; theme: string; reason: string }, i: number) => (
                            <span
                              key={`${t.framework}-${i}`}
                              title={t.reason || t.theme}
                              className="inline-block px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-200 border border-indigo-500/30 text-[10px]"
                            >
                              {t.framework}{t.theme ? `: ${t.theme}` : ""}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="max-w-xs text-slate-300 pr-3">{v.rationale}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <p data-testid="vulns-regulatory-disclaimer" className="text-[11px] text-amber-200/80 bg-amber-950/20 border border-amber-500/30 rounded p-2.5">
        {REGULATORY_DISCLAIMER}
      </p>
    </div>
  );
}
