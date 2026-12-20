import React from "react";
import { Printer, ShieldCheck, AlertTriangle, Scale, Layers } from "lucide-react";

export function BoardBriefPage({
  brief,
  loading = false,
  error = null
}: {
  brief: any;
  loading?: boolean;
  error?: string | null;
}) {
  if (loading) {
    return (
      <div data-testid="board-brief-loading" className="p-8 rounded-2xl bg-white border border-slate-200 text-center text-xs text-slate-500 shadow-sm">
        Generating executive board brief from persisted scan data...
      </div>
    );
  }

  if (error) {
    return (
      <div role="alert" data-testid="board-brief-error" className="p-5 rounded-2xl bg-rose-50 border border-rose-200 text-xs text-rose-900">
        Unable to generate board brief: {error}
      </div>
    );
  }

  if (!brief || brief.empty) {
    return (
      <div data-testid="board-brief-empty" className="p-8 rounded-2xl bg-white border border-slate-200 text-center space-y-2 shadow-sm">
        <p className="text-sm font-semibold text-slate-800">{brief?.message || "No completed scans available to generate a board brief."}</p>
        {brief?.regulatory_disclaimer && <p className="text-xs text-amber-800">{brief.regulatory_disclaimer}</p>}
      </div>
    );
  }

  const rs = brief.risk_summary || {};
  const sev = rs.severity_counts || {};
  const scan = brief.scan || {};
  const reg = brief.regulatory_summary || {};
  const ev = brief.evidence_and_confidence_caveat || {};
  const tiSum = brief.threat_intelligence_summary;
  const sbomSum = brief.supply_chain_sbom_summary;
  const remPost = brief.remediation_posture;

  return (
    <div className="space-y-4">
      <div className="no-print flex flex-wrap items-center justify-between gap-2 p-3.5 rounded-xl bg-white border border-slate-200 shadow-sm">
        <div className="text-xs text-slate-700">
          Deterministic offline executive brief for <b>Scan #{scan.id}</b> ({scan.mode} · {scan.status}
          {scan.is_historical ? " · Historical Snapshot" : " · Latest"}).
        </div>
        <button
          onClick={() => window.print()}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#090D16] hover:bg-slate-800 text-xs font-semibold text-white"
        >
          <Printer className="w-3.5 h-3.5" />
          Print / Save One-Page PDF
        </button>
      </div>

      <article
        data-testid="board-brief-sheet"
        className="print-sheet max-w-5xl mx-auto p-6 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-5 text-xs text-slate-800"
      >
        <div className="border-b border-slate-200 pb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <p className="text-[10px] font-bold uppercase tracking-widest text-blue-700">Executive Cyber Risk Briefing</p>
            <h2 className="text-lg font-bold text-slate-900 mt-0.5">{brief.title}</h2>
            <p className="text-[11px] text-slate-500 mt-0.5 font-mono">
              Scan #{scan.id} ({scan.mode}) · Generated {String(brief.generated_at || "").slice(0, 19).replace("T", " ")} UTC
            </p>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-slate-100 border border-slate-200 font-mono text-[10px] font-semibold text-slate-700">
            {brief.llm_used ? "LLM-Assisted Narrative" : "Deterministic Template (Offline)"}
          </span>
        </div>

        <p className="text-xs text-slate-700 leading-relaxed bg-slate-50 border border-slate-200 rounded-xl p-3.5">
          {brief.executive_summary}
        </p>

        {/* Key Executive KPIs */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
          <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
            <div className="text-[10px] text-slate-500">External Risk Score</div>
            <div className="text-xl font-bold text-rose-700">{rs.total_risk}</div>
            <div className="text-[10px] text-slate-500">Crit {sev.Critical ?? 0} · High {sev.High ?? 0}</div>
          </div>
          <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
            <div className="text-[10px] text-slate-500">Assets / Shadow</div>
            <div className="text-xl font-bold text-slate-900">{rs.assets} / {rs.shadow_assets}</div>
            <div className="text-[10px] text-slate-500">{rs.nonprod_exposed} non-prod exposed</div>
          </div>
          <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
            <div className="text-[10px] text-slate-500">APIs / Vendors</div>
            <div className="text-xl font-bold text-slate-900">{rs.apis} / {rs.third_parties}</div>
            <div className="text-[10px] text-slate-500">{rs.undocumented_apis} undoc API(s)</div>
          </div>
          <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
            <div className="text-[10px] text-slate-500">Audit &amp; Evidence</div>
            <div className="text-xl font-bold text-emerald-700">{ev.audit_chain_valid ? "VALID" : "CHECK"}</div>
            <div className="text-[10px] text-slate-500">{ev.evidence_records_up_to_scan ?? 0} evidence rows</div>
          </div>
        </div>

        {/* v1.3 Persisted TI, SBOM & Remediation Posture */}
        {(tiSum || sbomSum || remPost) && (
          <div className="grid sm:grid-cols-3 gap-3 font-mono text-[11px]">
            {tiSum && (
              <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
                <div className="font-sans font-bold text-slate-700 mb-1">Threat Intelligence</div>
                <div>Active Matches: <b>{tiSum.active_matches}</b> (Confirmed: {tiSum.confirmed_matches})</div>
                <div>KEV Matched Findings: <b>{tiSum.kev_matched_findings}</b></div>
              </div>
            )}
            {sbomSum && (
              <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
                <div className="font-sans font-bold text-slate-700 mb-1">SBOM Supply Chain</div>
                <div>Packages: <b>{sbomSum.total_components}</b> (Vuln: {sbomSum.vulnerable_components})</div>
                <div>Typosquats: <b>{sbomSum.typosquat_suspects}</b> · Licence Flags: <b>{sbomSum.license_policy_flags}</b></div>
              </div>
            )}
            {remPost && (
              <div className="print-card p-3 rounded-xl bg-slate-50 border border-slate-200">
                <div className="font-sans font-bold text-slate-700 mb-1">Remediation Posture</div>
                <div>System-Verified Fixed: <b>{remPost.system_verified_fixed}</b></div>
                <div>Analyst Claimed: <b>{remPost.analyst_marked_fixed}</b> · Reopened: <b>{remPost.reopened}</b></div>
              </div>
            )}
          </div>
        )}

        <div className="grid md:grid-cols-2 gap-4">
          <div className="print-card p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
            <h3 className="font-bold text-slate-900 flex items-center gap-1.5"><Layers className="w-3.5 h-3.5 text-blue-700" /> Affected Banking Journeys</h3>
            {(brief.affected_journeys || []).map((j: any) => (
              <div key={j.journey} className="flex justify-between font-mono text-[11px]">
                <span className="font-sans font-semibold text-slate-800">{j.journey}</span>
                <span>{j.finding_count} findings · risk {j.risk_sum}</span>
              </div>
            ))}
          </div>

          <div className="print-card p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
            <h3 className="font-bold text-slate-900 flex items-center gap-1.5"><AlertTriangle className="w-3.5 h-3.5 text-amber-600" /> Top Third-Party Vendors</h3>
            {(brief.third_party_risks?.top_vendors || []).map((v: any) => (
              <div key={v.id} className="flex justify-between font-mono text-[11px]">
                <span className="font-sans font-semibold text-slate-800">{v.name}</span>
                <span>risk {v.risk_score} · {v.affected_assets} asset(s)</span>
              </div>
            ))}
          </div>
        </div>

        <div className="print-card p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
          <h3 className="font-bold text-slate-900 flex items-center gap-1.5"><ShieldCheck className="w-3.5 h-3.5 text-emerald-700" /> Top Fix-First Remediation Priorities</h3>
          {(brief.top_remediations || []).map((r: any, i: number) => (
            <div key={i} className="flex justify-between gap-2 text-[11px]">
              <span className="text-slate-800">{i + 1}. {r.action}</span>
              <span className="font-mono font-bold text-emerald-700 shrink-0">-{r.risk_removed} ({r.risk_share_pct}%)</span>
            </div>
          ))}
        </div>

        {Array.isArray(reg.themes) && reg.themes.length > 0 && (
          <div className="print-card p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5">
            <h3 className="font-bold text-slate-900 flex items-center gap-1.5"><Scale className="w-3.5 h-3.5 text-indigo-700" /> Regulatory Theme Summary</h3>
            <div className="flex flex-wrap gap-2">
              {reg.themes.map((t: any, i: number) => (
                <span key={i} className="px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 text-indigo-900 text-[11px]">
                  {t.framework}: {t.theme} ({t.finding_count})
                </span>
              ))}
            </div>
          </div>
        )}

        <div className="space-y-1.5 pt-2 border-t border-slate-200 text-[11px]">
          <p data-testid="brief-regulatory-disclaimer" className="text-amber-900 bg-amber-50 border border-amber-200 rounded-lg p-2.5">
            {brief.regulatory_disclaimer}
          </p>
          <p data-testid="brief-synthetic-disclosure" className="text-slate-600 bg-slate-50 border border-slate-200 rounded-lg p-2.5">
            {brief.synthetic_data_disclosure}
          </p>
        </div>
      </article>
    </div>
  );
}
