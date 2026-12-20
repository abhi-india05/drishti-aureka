import React, { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { ConfidenceBadge, SeverityBadge, VerdictBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";
import { PageHeader, InlineRiskMeter } from "../components/ui/Primitives";

const REGULATORY_DISCLAIMER =
  "Indicative mapping to high-level regulatory security themes — not legal advice, not an official audit opinion, and not a compliance certification.";

export function VulnerabilitiesPage({
  vulns,
  cveFunnel,
  onInspect
}: {
  vulns: any[];
  cveFunnel?: any;
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [filter, setFilter] = useState<"all" | "actionable" | "suppressed" | "js_osv">("all");
  const [search, setSearch] = useState("");

  const counts = useMemo(
    () => ({
      all: vulns.length,
      actionable: vulns.filter((v) => v.verdict === "Applicable" || v.verdict === "Likely").length,
      suppressed: vulns.filter((v) => v.verdict === "Not applicable" || v.verdict === "Unlikely").length,
      js_osv: vulns.filter((v) => v.kind === "js_vuln" || Boolean(v.osv_id)).length
    }),
    [vulns]
  );

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return vulns.filter((v) => {
      if (filter === "actionable" && !(v.verdict === "Applicable" || v.verdict === "Likely")) return false;
      if (filter === "suppressed" && !(v.verdict === "Not applicable" || v.verdict === "Unlikely")) return false;
      if (filter === "js_osv" && !(v.kind === "js_vuln" || Boolean(v.osv_id))) return false;
      if (q) {
        const hay = `${v.title || ""} ${v.asset || ""} ${v.cve_id || ""} ${v.osv_id || ""} ${v.technology || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [vulns, filter, search]);

  const rawCand = cveFunnel?.raw_candidates || 0;
  const verFilt = cveFunnel?.after_version_filter || 0;
  const bpFilt = cveFunnel?.after_backport_check || 0;
  const finalAct = cveFunnel?.final_actionable || counts.actionable;

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Vulnerability Management"
        title="Findings, Backport-Aware CVE Funnel & OSV Intelligence"
        description="Deterministic vulnerability correlation separating verified exposures from distro-backported false positives, enriched with CISA KEV and regulatory themes."
      />

      {/* Dark Tapered 4-Stage CVE Applicability Funnel (shown when funnel metrics exist) */}
      {rawCand > 0 && (
        <div className="rounded-2xl bg-[#0B101D] text-white p-5 border border-slate-800 shadow-md space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">Deterministic CVE Noise-Reduction Funnel</h3>
            <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 font-mono text-[11px] font-bold">
              {Math.round(((rawCand - finalAct) / Math.max(1, rawCand)) * 100)}% Noise Eliminated
            </span>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            {[
              ["01 · Raw CPE/Banner Matches", rawCand, "w-full", "bg-slate-600"],
              ["02 · SemVer Range Verified", verFilt, "w-4/5", "bg-blue-500"],
              ["03 · Distro Backport Checked", bpFilt, "w-3/5", "bg-amber-500"],
              ["04 · Final Actionable", finalAct, "w-2/5", "bg-rose-600"]
            ].map(([lbl, num, w, bg]: any) => (
              <div key={lbl} className="p-3 rounded-xl bg-white/[0.04] border border-white/10 space-y-1.5">
                <p className="text-[11px] text-slate-400">{lbl}</p>
                <p className="text-xl font-bold font-mono text-white tabular-nums">{num}</p>
                <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden"><div className={`h-full rounded-full ${w} ${bg}`} /></div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Filter Pills + Search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {[
            ["all", `All Findings (${counts.all})`],
            ["actionable", `Actionable (${counts.actionable})`],
            ["suppressed", `Suppressed / Backported (${counts.suppressed})`],
            ["js_osv", `JS / OSV Libraries (${counts.js_osv})`]
          ].map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setFilter(k as any)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
                filter === k
                  ? "bg-[#090D16] text-white border-[#090D16]"
                  : "bg-white text-slate-700 border-slate-200 hover:bg-slate-50"
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="Search vulnerabilities"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by CVE, OSV, asset..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Findings Table */}
      <div className="rounded-2xl bg-white border border-slate-200 shadow-sm overflow-x-auto">
        {visible.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No findings match the selected filter.</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase text-[10px] tracking-wider border-b border-slate-200">
              <tr>
                <th className="p-3.5">Finding &amp; ID</th>
                <th>Asset &amp; Technology</th>
                <th>CVSS / EPSS / KEV</th>
                <th>Verdict</th>
                <th>Severity &amp; Risk</th>
                <th>Conf</th>
                <th>Regulatory Theme</th>
                <th className="pr-3.5">Rationale</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {visible.map((v) => {
                const tags = Array.isArray(v.compliance_tags) ? v.compliance_tags : [];
                return (
                  <tr
                    key={v.id}
                    onClick={() =>
                      onInspect({
                        subjectType: "finding",
                        subjectId: v.id,
                        title: v.title,
                        extra: {
                          cve_id: v.cve_id,
                          osv_id: v.osv_id,
                          osv_aliases: v.osv_aliases,
                          affected_ranges: v.affected_ranges,
                          source_url: v.source_url,
                          fingerprint_method: v.fingerprint_method,
                          kev_context: v.kev_context,
                          signals: v.signals,
                          risk_breakdown: v.risk_breakdown,
                          remediation_action: v.remediation_action
                        }
                      })
                    }
                    className="hover:bg-blue-50/40 cursor-pointer align-top"
                  >
                    <td className="p-3.5 max-w-xs">
                      <div className="font-semibold text-slate-900">{v.title}</div>
                      <div className="flex flex-wrap gap-1 mt-1 font-mono text-[10px]">
                        {v.cve_id && <span className="px-1.5 py-0.2 rounded bg-slate-100 border border-slate-200 text-slate-700">{v.cve_id}</span>}
                        {v.osv_id && (
                          <span className="px-1.5 py-0.2 rounded bg-purple-50 border border-purple-200 text-purple-800 font-semibold">
                            OSV: {v.osv_id}
                          </span>
                        )}
                        {v.osv_id && <span className="sr-only">{v.osv_id}</span>}
                      </div>
                    </td>
                    <td className="py-3.5 pr-2">
                      <div className="font-mono font-semibold text-blue-800">{v.asset}</div>
                      <div className="text-[11px] text-slate-500">{v.technology}</div>
                      {(v.fingerprint_method || v.source_url) && (
                        <div className="mt-1 space-y-0.5 text-[10px] font-mono text-slate-500">
                          {v.fingerprint_method && (
                            <span className="inline-block px-1.5 py-0.2 rounded bg-teal-50 text-teal-800 border border-teal-200">
                              {v.fingerprint_method}
                            </span>
                          )}
                          {v.source_url && (
                            <div className="truncate max-w-[210px] text-slate-400" title={v.source_url}>
                              {v.source_url}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 font-mono text-[11px] text-slate-700">
                      <div>
                        {v.cvss ? `${v.cvss} / ${(Number(v.epss || 0) * 100).toFixed(0)}%` : "-"}
                        {v.kev && (
                          <span
                            title={v.kev_context ? `CISA KEV (${v.kev_context.date_added || "listed"}) · Ransomware: ${v.kev_context.known_ransomware_use}` : "Listed in CISA KEV catalog"}
                            className="ml-1.5 px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold"
                          >
                            KEV
                          </span>
                        )}
                      </div>
                      {v.kev_context && (
                        <div className="text-[10px] text-amber-800 mt-0.5">
                          KEV {v.kev_context.date_added || ""}{v.kev_context.known_ransomware_use === "Known" ? " · Ransomware" : ""}
                        </div>
                      )}
                      {v.threat_match_count > 0 && (
                        <div className="text-[10px] text-blue-700 font-semibold mt-0.5">{v.threat_match_count} TI match(es)</div>
                      )}
                    </td>
                    <td className="py-3.5"><VerdictBadge verdict={v.verdict} /></td>
                    <td className="py-3.5 space-y-1">
                      <SeverityBadge severity={v.severity} score={v.risk_score} />
                      <div><InlineRiskMeter score={v.risk_score} /></div>
                    </td>
                    <td className="py-3.5"><ConfidenceBadge value={v.confidence} /></td>
                    <td className="py-3.5 max-w-[190px]">
                      {tags.length === 0 ? (
                        <span className="text-[11px] text-slate-400">Unmapped</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {tags.map((t: { framework: string; theme: string; reason: string }, i: number) => (
                            <span
                              key={`${t.framework}-${i}`}
                              title={t.reason || t.theme}
                              className="inline-block px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-800 border border-indigo-200 text-[10px]"
                            >
                              {t.framework}{t.theme ? `: ${t.theme}` : ""}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 max-w-xs text-slate-600 pr-3.5 leading-relaxed">{v.rationale}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <p data-testid="vulns-regulatory-disclaimer" className="text-[11px] text-amber-900 bg-amber-50 border border-amber-200 rounded-xl p-3">
        {REGULATORY_DISCLAIMER}
      </p>
    </div>
  );
}
