import React from "react";
import { AlertTriangle, ShieldAlert, GitCompare, Wrench, Scale } from "lucide-react";
import { SeverityBadge, ConfidenceBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";

export function OverviewPage({
  data,
  onInspect
}: {
  data: any;
  onInspect: (t: EvidenceTarget) => void;
}) {
  if (!data || data.empty) {
    return (
      <div className="p-8 rounded-xl bg-slate-900 border border-slate-800 text-center">
        <p className="text-slate-300">No scans completed yet. Click <b>Run Lab Scan</b> above to discover the attack surface.</p>
      </div>
    );
  }

  const k = data.kpis;
  const f = data.cve_funnel || {};
  const fpCut = f.raw_candidates
    ? Math.round(((f.raw_candidates - f.final_actionable) / f.raw_candidates) * 100)
    : 0;

  return (
    <div className="space-y-6">
      {data.historical_data_available === false && (
        <div role="alert" className="p-3 rounded-lg bg-amber-950/40 border border-amber-500/40 text-xs text-amber-200">
          Historical snapshot observations are unavailable for Scan #{data.scan_id}. Current active data is intentionally not substituted.
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
          <p className="text-xs text-slate-400">External Risk Score</p>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="text-2xl font-bold text-red-400">{k.total_risk}</span>
            {k.risk_delta !== 0 && (
              <span className={`text-xs font-mono ${k.risk_delta > 0 ? "text-red-400" : "text-emerald-400"}`}>
                {k.risk_delta > 0 ? `+${k.risk_delta}` : k.risk_delta} vs prev
              </span>
            )}
          </div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
          <p className="text-xs text-slate-400">Assets / Shadow Assets</p>
          <p className="text-2xl font-bold mt-1">
            {k.assets} <span className="text-sm font-medium text-pink-400">/ {k.shadow_assets} shadow</span>
          </p>
        </div>
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
          <p className="text-xs text-slate-400">APIs / Undocumented</p>
          <p className="text-2xl font-bold mt-1">
            {k.apis} <span className="text-sm font-medium text-amber-400">/ {k.undocumented_apis} undoc</span>
          </p>
        </div>
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
          <p className="text-xs text-slate-400">Exposed Non-Prod / Vendors</p>
          <p className="text-2xl font-bold mt-1">
            {k.nonprod_exposed} <span className="text-sm font-medium text-purple-400">/ {k.third_parties} vendors</span>
          </p>
        </div>
      </div>

      {/* CVE Applicability Funnel + Change Feed */}
      <div className="grid md:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold flex items-center gap-2 text-sm">
              <ShieldAlert className="w-4 h-4 text-cyan-400" /> Backport-Aware CVE Funnel
            </h3>
            <span className="text-xs font-mono text-emerald-400">{fpCut}% false-positive noise removed</span>
          </div>
          <div className="space-y-2 text-xs">
            {[
              ["Raw CPE Candidates", f.raw_candidates || 0, "bg-slate-600"],
              ["After Version-Range Filter", f.after_version_filter || 0, "bg-amber-600"],
              ["After Ubuntu/Distro Backport Check", f.after_backport_check || 0, "bg-orange-500"],
              ["Final Actionable (Applicable / Likely)", f.final_actionable || 0, "bg-red-500"]
            ].map(([label, val, cls]) => {
              const pct = Math.max(8, Math.round(((val as number) / Math.max(1, f.raw_candidates || 1)) * 100));
              return (
                <div key={label as string}>
                  <div className="flex justify-between mb-1">
                    <span className="text-slate-300">{label}</span>
                    <span className="font-mono font-bold">{val}</span>
                  </div>
                  <div className="h-2 bg-slate-800 rounded overflow-hidden">
                    <div className={`h-full ${cls}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
          <h3 className="font-semibold flex items-center gap-2 text-sm">
            <GitCompare className="w-4 h-4 text-cyan-400" /> What Changed Since Last Scan
          </h3>
          {(!data.recent_changes || data.recent_changes.length === 0) ? (
            <p className="text-xs text-slate-400">
              Baseline scan captured. Trigger a rescan (or click <b>Simulate Forgotten UAT</b>) to view live diff events and risk deltas.
            </p>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {data.recent_changes.map((c: any) => {
                const isTechChange = c.entity_type === "technology" && c.event_type === "CHANGED";
                const d = c.diff || {};
                const delta = Number(c.risk_delta || 0);
                const dirColors: Record<string, string> = {
                  upgrade: "bg-emerald-500/20 text-emerald-300",
                  distro_patch_upgrade: "bg-emerald-500/20 text-emerald-300",
                  downgrade: "bg-red-500/20 text-red-300",
                  distro_patch_downgrade: "bg-red-500/20 text-red-300",
                  changed: "bg-amber-500/20 text-amber-300"
                };
                return (
                  <div
                    key={c.id}
                    onClick={() => {
                      if (isTechChange && d.tech_id) {
                        onInspect({
                          subjectType: "tech",
                          subjectId: Number(d.tech_id),
                          title: `Version Change: ${c.entity_key}`,
                          extra: d
                        });
                      }
                    }}
                    className={`p-2.5 rounded bg-slate-950 border border-slate-800 space-y-1 text-xs ${isTechChange && d.tech_id ? "cursor-pointer hover:border-cyan-500/50" : ""}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300 font-mono">{c.event_type}</span>
                        {isTechChange && d.direction && (
                          <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] uppercase ${dirColors[d.direction] || "bg-slate-800 text-slate-300"}`}>
                            {String(d.direction).replace(/_/g, " ")}
                          </span>
                        )}
                        <span className="text-slate-200 font-medium">{c.entity_key}</span>
                      </div>
                      <span className={`font-mono shrink-0 ${delta > 0 ? "text-red-400" : delta < 0 ? "text-emerald-400" : "text-slate-400"}`}>
                        {delta > 0 ? `+${delta}` : delta} risk
                      </span>
                    </div>
                    {isTechChange && (
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400 font-mono">
                        <span>{d.old_version} → {d.new_version}</span>
                        {Array.isArray(d.cves_added) && d.cves_added.length > 0 && (
                          <span className="text-red-300">+{d.cves_added.length} CVE ({d.cves_added.join(", ")})</span>
                        )}
                        {Array.isArray(d.cves_removed) && d.cves_removed.length > 0 && (
                          <span className="text-emerald-300">-{d.cves_removed.length} CVE ({d.cves_removed.join(", ")})</span>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>


      {/* Regulatory Lens Summary (I-8) */}
      {data.regulatory_summary && (
        <div data-testid="regulatory-lens-card" className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold flex items-center gap-2 text-sm">
              <Scale className="w-4 h-4 text-cyan-400" /> Regulatory Lens — Banking Security Themes
            </h3>
            <span className="text-[11px] font-mono text-slate-400">
              Mapping config v{data.regulatory_summary.config_version || "1.1.0"} · {data.regulatory_summary.unmapped_actionable_findings ?? 0} unmapped finding(s)
            </span>
          </div>

          {(data.regulatory_summary.themes || []).length === 0 ? (
            <p className="text-xs text-slate-400">No actionable findings mapped to regulatory themes in this scan.</p>
          ) : (
            <div className="grid md:grid-cols-2 gap-3">
              {data.regulatory_summary.themes.map((t: any, idx: number) => (
                <div key={`${t.framework}-${t.theme}-${idx}`} className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-cyan-300">{t.document || t.framework}</span>
                    <span className="font-mono text-amber-300 shrink-0">
                      {t.finding_count} finding(s) · {t.critical_high_count} Crit/High
                    </span>
                  </div>
                  <p className="text-slate-200 font-medium">{t.theme}</p>
                  {t.reason && <p className="text-[11px] text-slate-400">{t.reason}</p>}
                </div>
              ))}
            </div>
          )}

          <p data-testid="regulatory-disclaimer" className="text-[11px] text-amber-200/90 bg-amber-950/30 border border-amber-500/30 rounded p-2.5">
            {data.regulatory_summary.disclaimer || data.regulatory_disclaimer}
          </p>
        </div>
      )}

      {/* Fix-First Remediation Ranking */}
      <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
        <h3 className="font-semibold flex items-center gap-2 text-sm">
          <Wrench className="w-4 h-4 text-emerald-400" /> Fix-First Remediation Groups (Maximum Risk Reduction)
        </h3>
        <div className="divide-y divide-slate-800">
          {(data.fix_first || []).map((g: any, idx: number) => (
            <div key={idx} className="py-3 flex flex-col md:flex-row md:items-center justify-between gap-2 text-sm">
              <div>
                <p className="font-medium text-slate-100">{idx + 1}. {g.action}</p>
                <div className="flex flex-wrap gap-1.5 mt-1">
                  {g.compliance.map((tag: string) => (
                    <span key={tag} className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300">{tag}</span>
                  ))}
                </div>
              </div>
              <div className="text-right shrink-0">
                <p className="text-emerald-400 font-mono font-bold">-{g.risk_removed} risk ({g.risk_share_pct}%)</p>
                <p className="text-xs text-slate-400">Closes {g.finding_count} finding(s)</p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Top Prioritised Risks */}
      <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
        <h3 className="font-semibold flex items-center gap-2 text-sm">
          <AlertTriangle className="w-4 h-4 text-red-400" /> Highest External Risks (Click any row for Evidence)
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2">Finding</th>
                <th>Asset</th>
                <th>Severity / Risk</th>
                <th>Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(data.top_risks || []).map((r: any) => (
                <tr
                  key={r.id}
                  onClick={() => onInspect({ subjectType: "finding", subjectId: r.id, title: r.title })}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="py-2.5 pr-4 font-medium text-slate-100">{r.title}</td>
                  <td className="font-mono text-cyan-300">{r.asset}</td>
                  <td><SeverityBadge severity={r.severity} score={r.risk_score} /></td>
                  <td><ConfidenceBadge value={r.confidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
