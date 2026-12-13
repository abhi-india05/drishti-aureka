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
      <div data-testid="board-brief-loading" className="p-8 rounded-xl bg-slate-900 border border-slate-800 text-center text-sm text-slate-400">
        Generating executive board brief from persisted scan data...
      </div>
    );
  }

  if (error) {
    return (
      <div role="alert" data-testid="board-brief-error" className="p-5 rounded-xl bg-red-950/40 border border-red-500/40 text-sm text-red-200">
        Unable to generate board brief: {error}
      </div>
    );
  }

  if (!brief || brief.empty) {
    return (
      <div data-testid="board-brief-empty" className="p-8 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-2">
        <p className="text-sm text-slate-300">{brief?.message || "No completed scans available to generate a board brief."}</p>
        {brief?.regulatory_disclaimer && (
          <p className="text-xs text-amber-300">{brief.regulatory_disclaimer}</p>
        )}
      </div>
    );
  }

  const rs = brief.risk_summary || {};
  const sev = rs.severity_counts || {};
  const scan = brief.scan || {};
  const reg = brief.regulatory_summary || {};
  const ev = brief.evidence_and_confidence_caveat || {};

  return (
    <div className="space-y-4">
      <div className="no-print flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-slate-900 border border-slate-800">
        <div className="text-xs text-slate-300">
          Deterministic offline executive brief for <b>Scan #{scan.id}</b> ({scan.mode} · {scan.status}
          {scan.is_historical ? " · Historical Snapshot" : " · Latest"}).
        </div>
        <button
          onClick={() => window.print()}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
        >
          <Printer className="w-3.5 h-3.5" />
          Print / Save One-Page PDF
        </button>
      </div>

      {/* Printable One-Page Sheet */}
      <article
        data-testid="board-brief-sheet"
        className="print-sheet max-w-5xl mx-auto p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-4 text-xs"
      >
        {/* 1. Title, Generation Timestamp & Selected Scan */}
        <div className="border-b border-slate-700 pb-3 flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div>
            <p className="text-[10px] uppercase tracking-wider text-cyan-400 print-muted font-semibold">
              Drishti EASM · Executive Cyber Risk Brief
            </p>
            <h2 className="text-lg font-bold text-slate-100 print-accent">{brief.title}</h2>
          </div>
          <div className="text-right font-mono text-[11px] text-slate-400 print-muted space-y-0.5">
            <div>Scan #{scan.id} · Mode: {scan.mode} · Status: {scan.status}</div>
            <div>Generated: {brief.generated_at}</div>
            <div>Engine: {brief.llm_used ? "Cached LLM Prose" : "Deterministic Template (Offline)"}</div>
          </div>
        </div>

        {/* 2. Executive Summary & Overall Risk / Severity KPIs */}
        <p className="text-xs text-slate-200 print-accent leading-relaxed">{brief.executive_summary}</p>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800">
            <p className="text-[10px] text-slate-400 print-muted uppercase">External Risk Score</p>
            <p className="text-lg font-bold text-red-400 print-accent">
              {rs.total_risk}
              {rs.risk_delta !== 0 && (
                <span className="ml-1.5 text-[11px] font-mono">
                  ({rs.risk_delta > 0 ? `+${rs.risk_delta}` : rs.risk_delta})
                </span>
              )}
            </p>
          </div>
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800">
            <p className="text-[10px] text-slate-400 print-muted uppercase">Critical / High Findings</p>
            <p className="text-lg font-bold text-orange-300 print-accent">
              {sev.Critical ?? 0} Crit · {sev.High ?? 0} High
            </p>
            <p className="text-[10px] text-slate-400 print-muted">
              {rs.actionable_findings ?? 0} actionable ({rs.suppressed_findings ?? 0} suppressed)
            </p>
          </div>
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800">
            <p className="text-[10px] text-slate-400 print-muted uppercase">Exposure Footprint</p>
            <p className="text-base font-bold text-slate-100 print-accent">
              {rs.assets ?? 0} Assets · {rs.apis ?? 0} APIs
            </p>
            <p className="text-[10px] text-slate-400 print-muted">
              {rs.shadow_assets ?? 0} shadow · {rs.nonprod_exposed ?? 0} non-prod · {rs.undocumented_apis ?? 0} undoc APIs
            </p>
          </div>
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800">
            <p className="text-[10px] text-slate-400 print-muted uppercase">Supply Chain & Audit</p>
            <p className="text-base font-bold text-purple-300 print-accent">{rs.third_parties ?? 0} Third Parties</p>
            <p className="text-[10px] text-emerald-400 print-muted">
              Audit Chain: {ev.audit_chain_valid ? `Verified (${ev.audit_entries})` : "Check Required"}
            </p>
          </div>
        </div>

        {/* 3. Two-Column Core Executive Grid */}
        <div className="grid md:grid-cols-2 gap-3">
          {/* Fix-First Remediations */}
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-1.5 text-emerald-300 print-accent">
              <ShieldCheck className="w-3.5 h-3.5" /> Highest-Impact Remediation Priorities
            </h3>
            {(brief.top_remediations || []).length === 0 ? (
              <p className="text-[11px] text-slate-400 print-muted">No actionable remediation items recorded for this scan.</p>
            ) : (
              <ol className="space-y-1.5 list-decimal list-inside text-[11px]">
                {brief.top_remediations.map((r: any, i: number) => (
                  <li key={i} className="text-slate-200 print-accent">
                    <span className="font-medium">{r.action}</span>{" "}
                    <span className="font-mono text-emerald-400 print-muted">
                      (-{r.risk_removed} risk / {r.risk_share_pct}%, closes {r.finding_count})
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </div>

          {/* Affected Business Journeys */}
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-1.5 text-cyan-300 print-accent">
              <Layers className="w-3.5 h-3.5" /> Key Affected Banking Journeys
            </h3>
            {(brief.affected_journeys || []).length === 0 ? (
              <p className="text-[11px] text-slate-400 print-muted">No banking journey exposures mapped for this scan.</p>
            ) : (
              <table className="w-full text-left text-[11px]">
                <thead className="text-slate-400 print-muted border-b border-slate-800">
                  <tr>
                    <th className="py-1">Journey</th>
                    <th>Assets</th>
                    <th>Crit/High</th>
                    <th className="text-right">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {brief.affected_journeys.map((j: any) => (
                    <tr key={j.journey}>
                      <td className="py-1 font-medium text-slate-200 print-accent">{j.journey}</td>
                      <td className="font-mono">{j.asset_count}</td>
                      <td className="font-mono">{j.critical_high_count}</td>
                      <td className="font-mono text-right font-semibold">{j.risk_sum}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {/* Third-Party & Supply-Chain Risks */}
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-1.5 text-purple-300 print-accent">
              <AlertTriangle className="w-3.5 h-3.5" /> Top Third-Party & Supply-Chain Risks
            </h3>
            {(brief.third_party_risks?.top_vendors || []).length === 0 ? (
              <p className="text-[11px] text-slate-400 print-muted">No external third-party vendor dependencies recorded.</p>
            ) : (
              <ul className="space-y-1 text-[11px]">
                {brief.third_party_risks.top_vendors.map((v: any) => (
                  <li key={v.id} className="flex justify-between gap-2">
                    <span className="text-slate-200 print-accent">
                      <b>{v.name}</b> ({v.category}) · {v.affected_assets} asset(s)
                      {v.missing_sri_count > 0 ? ` · ${v.missing_sri_count} missing SRI` : ""}
                    </span>
                    <span className="font-mono font-semibold text-amber-300 print-accent">{v.risk_score}/100</span>
                  </li>
                ))}
              </ul>
            )}
            {(brief.third_party_risks?.top_attack_paths || []).length > 0 && (
              <div className="pt-1.5 border-t border-slate-800 space-y-0.5 text-[10px] text-slate-400 print-muted">
                <p className="font-semibold text-slate-300 print-accent">Top Attack Paths:</p>
                {brief.third_party_risks.top_attack_paths.map((p: any, i: number) => (
                  <div key={i}>• [{p.pattern}] {p.title} (Score {p.score})</div>
                ))}
              </div>
            )}
          </div>

          {/* Notable Changes & Regulatory Themes */}
          <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-1.5 text-amber-300 print-accent">
              <Scale className="w-3.5 h-3.5" /> Changes & Regulatory Theme Summary
            </h3>
            {(brief.notable_changes || []).length === 0 ? (
              <p className="text-[11px] text-slate-400 print-muted">No new or changed exposures recorded in Scan #{scan.id}.</p>
            ) : (
              <ul className="space-y-0.5 text-[11px] text-slate-200 print-accent">
                {brief.notable_changes.slice(0, 3).map((c: any, i: number) => (
                  <li key={i}>• {c.summary} <span className="font-mono text-slate-400 print-muted">({c.risk_delta >= 0 ? `+${c.risk_delta}` : c.risk_delta} risk)</span></li>
                ))}
              </ul>
            )}

            <div className="pt-1.5 border-t border-slate-800 space-y-1">
              {(reg.frameworks || []).length === 0 ? (
                <p className="text-[11px] text-slate-400 print-muted">No regulatory theme associations in this scan.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {reg.frameworks.map((fw: any) => (
                    <span key={fw.framework} className="px-2 py-0.5 rounded bg-indigo-500/15 border border-indigo-500/30 text-[10px] text-indigo-200 print-accent">
                      {fw.framework}: {fw.finding_associations} finding assoc. ({fw.critical_high_associations} Crit/High)
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* 4. Evidence Caveat, Regulatory Disclaimer & Synthetic Disclosure */}
        <div className="print-card p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 text-[10px] text-slate-400 print-muted">
          <p>
            <b className="text-slate-200 print-accent">Evidence & Confidence Caveat:</b> Avg finding confidence {Math.round((ev.average_finding_confidence || 0) * 100)}% across {ev.evidence_records_up_to_scan ?? 0} stored evidence record(s). {ev.note}
          </p>
          <p data-testid="brief-regulatory-disclaimer">
            <b className="text-amber-300 print-accent">Regulatory Disclaimer:</b> {brief.regulatory_disclaimer}
          </p>
          <p data-testid="brief-synthetic-disclosure">
            <b className="text-cyan-300 print-accent">Data Disclosure:</b> {brief.synthetic_data_disclosure}
          </p>
        </div>
      </article>
    </div>
  );
}
