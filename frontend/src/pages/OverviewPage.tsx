import React from "react";
import { AlertTriangle, ShieldAlert, GitCompare, Wrench, Scale, PlusCircle, ArrowRight, CheckCircle2 } from "lucide-react";
import { SeverityBadge, ConfidenceBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";
import { PageHeader, ProvenanceTag, InlineRiskMeter } from "../components/ui/Primitives";

const DEFAULT_DISCLAIMER =
  "Indicative mapping to high-level regulatory security themes — not legal advice, not an official audit opinion, and not a compliance certification.";

export function OverviewPage({
  data,
  onInspect,
  onStartScan,
  onNavigate
}: {
  data: any;
  onInspect: (t: EvidenceTarget) => void;
  onStartScan?: () => void;
  onNavigate?: (page: string) => void;
}) {
  // First-time guided onboarding instead of a wall of zero-value cards
  if (!data || data.empty) {
    return (
      <div data-testid="onboarding-empty-state" className="space-y-6">
        <div className="rounded-2xl bg-[#0B101D] text-white p-8 tactical-grid border border-slate-800 shadow-lg space-y-4">
          <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-blue-500/20 text-blue-300 border border-blue-400/30 text-[11px] font-semibold">
            First-Time Setup · External Attack Surface &amp; Supply Chain Intelligence
          </span>
          <h2 className="text-2xl font-bold tracking-tight">Welcome to Drishti</h2>
          <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
            No completed scans are persisted yet. Follow the 5 guided stages below to verify your authorised scope,
            discover external assets, evaluate backport-aware CVEs, and map supply-chain risk.
          </p>
          {onStartScan && (
            <button
              onClick={onStartScan}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm"
            >
              <PlusCircle className="w-4 h-4" /> Create Your First Scan
            </button>
          )}
        </div>

        <ol className="grid md:grid-cols-5 gap-3 text-xs">
          {[
            ["01", "Understand Drishti", "Separate external domain discovery from SBOM package analysis."],
            ["02", "Verify Signed Scope", "Validate your HMAC-SHA256 scope.yaml before touching any target."],
            ["03", "Discover Assets", "Run Passive Live, Demo Lab, or Offline Fixture discovery."],
            ["04", "Review Findings", "Inspect evidence-backed CVEs, APIs, shadow IT, and vendor risks."],
            ["05", "Prioritise & Track", "Correlate threat intel, assign remediation, and export Board Brief."]
          ].map(([num, title, desc]) => (
            <li key={num} className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm space-y-1.5">
              <span className="font-mono text-[11px] font-bold text-blue-700">{num}</span>
              <h3 className="font-bold text-slate-900">{title}</h3>
              <p className="text-[11px] text-slate-600 leading-relaxed">{desc}</p>
            </li>
          ))}
        </ol>
      </div>
    );
  }

  const k = data.kpis || {};
  const f = data.cve_funnel || {};
  const fpCut = f.raw_candidates
    ? Math.round(((f.raw_candidates - f.final_actionable) / f.raw_candidates) * 100)
    : 0;
  const regThemes = data.regulatory_summary?.themes || [];
  const disclaimer = data.regulatory_disclaimer || DEFAULT_DISCLAIMER;

  const riskNorm = Math.min(100, Math.round((Number(k.total_risk || 0) / 500) * 100));
  const circumference = 2 * Math.PI * 52;
  const dashOffset = circumference * (1 - riskNorm / 100);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Command Overview"
        title="External Attack Surface & Risk Posture"
        description="Deterministic, evidence-first summary of exposed assets, backport-verified vulnerabilities, third-party dependencies, and prioritised remediation actions."
        meta={
          <>
            <span className="font-mono font-semibold text-slate-700">Scan #{data.scan_id}</span>
            <span>· Mode: {data.mode}</span>
            {data.finished_at && <span>· Updated {String(data.finished_at).slice(0, 19).replace("T", " ")} UTC</span>}
            {data.mode !== "passive_live" ? <ProvenanceTag kind="synthetic" /> : <ProvenanceTag kind="direct" />}
          </>
        }
        actions={
          onStartScan ? (
            <button
              onClick={onStartScan}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#090D16] hover:bg-slate-800 text-white text-xs font-semibold shadow-sm"
            >
              <PlusCircle className="w-3.5 h-3.5 text-blue-400" /> Create New Scan
            </button>
          ) : undefined
        }
      />

      {data.historical_data_available === false && (
        <div role="alert" className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900">
          Historical snapshot observations are unavailable for Scan #{data.scan_id}. Current active data is intentionally not substituted.
        </div>
      )}

      {/* Tactical Obsidian Command Hero */}
      <div className="rounded-2xl bg-[#0B101D] text-white p-6 border border-slate-800 shadow-lg tactical-grid">
        <div className="grid lg:grid-cols-12 gap-6 items-center">
          {/* Calibrated Risk Posture Dial */}
          <div className="lg:col-span-4 flex items-center gap-5">
            <div className="relative w-32 h-32 shrink-0">
              <svg viewBox="0 0 120 120" className="w-full h-full -rotate-90" aria-hidden="true">
                <circle cx="60" cy="60" r="52" fill="none" stroke="rgba(148,163,184,0.16)" strokeWidth="9" />
                <circle
                  cx="60"
                  cy="60"
                  r="52"
                  fill="none"
                  stroke={riskNorm >= 70 ? "#E11D48" : riskNorm >= 45 ? "#F59E0B" : "#10B981"}
                  strokeWidth="9"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-[10px] uppercase tracking-wider text-slate-400">Risk Index</span>
                <span className="text-2xl font-bold font-mono text-white tabular-nums">{k.total_risk}</span>
              </div>
            </div>
            <div className="space-y-1.5">
              <p className="text-xs font-semibold uppercase tracking-wider text-rose-400">Aggregate External Risk</p>
              <p className="text-xs text-slate-300 leading-relaxed">
                {k.actionable_findings ?? 0} actionable finding(s) across {k.assets ?? 0} discovered external asset(s).
              </p>
              {k.risk_delta !== 0 && k.risk_delta !== undefined && (
                <span className={`inline-block font-mono text-[11px] px-2 py-0.5 rounded ${k.risk_delta > 0 ? "bg-rose-500/20 text-rose-300" : "bg-emerald-500/20 text-emerald-300"}`}>
                  {k.risk_delta > 0 ? `+${k.risk_delta}` : k.risk_delta} vs prev scan
                </span>
              )}
            </div>
          </div>

          {/* 4 Clickable Telemetry Modules */}
          <div className="lg:col-span-8 grid grid-cols-2 sm:grid-cols-4 gap-3">
            {[
              { lbl: "Discovered Assets", val: k.assets ?? 0, sub: `${k.shadow_assets ?? 0} shadow IT`, dest: "inventory", accent: "border-t-blue-500" },
              { lbl: "Exposed Non-Prod & APIs", val: k.apis ?? 0, sub: `${k.undocumented_apis ?? 0} undocumented · ${k.nonprod_exposed ?? 0} non-prod`, dest: "inventory", accent: "border-t-amber-500" },
              { lbl: "Actionable Findings", val: k.actionable_findings ?? 0, sub: fpCut > 0 ? `${fpCut}% noise filtered` : "Backport verified", dest: "vulns", accent: "border-t-rose-500" },
              { lbl: "Third-Party Vendors", val: k.third_parties ?? 0, sub: "Supply-chain perimeter", dest: "sbom", accent: "border-t-indigo-500" }
            ].map((card) => (
              <button
                key={card.lbl}
                type="button"
                onClick={() => onNavigate?.(card.dest)}
                className={`p-4 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/10 border-t-2 ${card.accent} text-left transition space-y-1`}
              >
                <p className="text-[11px] text-slate-400 font-medium">{card.lbl}</p>
                <p className="text-2xl font-bold font-mono text-white tabular-nums">{card.val}</p>
                <p className="text-[10px] text-slate-300 truncate">{card.sub}</p>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Priority Attention + Fix-First */}
      <div className="grid lg:grid-cols-12 gap-5">
        {/* Top Priority Findings */}
        <section className="lg:col-span-7 rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-600" /> Priority Attention
            </h3>
            {onNavigate && (
              <button onClick={() => onNavigate("vulns")} className="text-xs font-semibold text-blue-700 hover:underline inline-flex items-center gap-1">
                All Findings <ArrowRight className="w-3 h-3" />
              </button>
            )}
          </div>
          {(data.top_risks || []).length === 0 ? (
            <p className="text-xs text-slate-500">No high-priority findings recorded in this scan.</p>
          ) : (
            <div className="space-y-2.5">
              {(data.top_risks || []).map((r: any, idx: number) => (
                <div
                  key={r.id}
                  onClick={() => onInspect({ subjectType: "finding", subjectId: r.id, title: r.title, extra: { compliance_tags: r.compliance_tags } })}
                  className={`p-3.5 rounded-xl bg-slate-50/80 hover:bg-blue-50/40 border border-slate-200 border-l-4 ${
                    r.severity === "Critical" ? "border-l-rose-600" : r.severity === "High" ? "border-l-orange-500" : "border-l-amber-500"
                  } cursor-pointer transition space-y-1.5`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-start gap-2 min-w-0">
                      <span className="font-mono text-[11px] font-bold text-slate-400">#{String(idx + 1).padStart(2, "0")}</span>
                      <div className="min-w-0">
                        <p className="text-xs font-bold text-slate-900">{r.title}</p>
                        <p className="text-[11px] font-mono text-slate-500">{r.asset} · {r.kind}</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <ConfidenceBadge value={r.confidence} />
                      <SeverityBadge severity={r.severity} score={r.risk_score} />
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Fix-First Remediation Groups */}
        <section className="lg:col-span-5 rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Wrench className="w-4 h-4 text-emerald-600" /> Fix-First Actions
            </h3>
            <span className="text-[11px] font-mono text-slate-500">Ranked by risk removed</span>
          </div>
          {(data.fix_first || []).length === 0 ? (
            <p className="text-xs text-slate-500">No grouped remediation actions available.</p>
          ) : (
            <div className="space-y-2.5">
              {(data.fix_first || []).map((g: any, i: number) => (
                <div key={i} className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-semibold text-slate-900 leading-snug">{g.action}</p>
                    <span className="font-mono text-xs font-bold text-emerald-700 shrink-0">-{g.risk_removed}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 font-mono">
                    <span>{g.finding_count} finding(s) · {g.risk_share_pct}% of total risk</span>
                    <InlineRiskMeter score={g.risk_share_pct} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Regulatory Lens & Recent Changes */}
      <div className="grid lg:grid-cols-12 gap-5">
        <section data-testid="regulatory-lens-card" className="lg:col-span-6 rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Scale className="w-4 h-4 text-indigo-600" /> Banking Regulatory Lens (RBI · CERT-In · PCI DSS)
          </h3>
          {regThemes.length === 0 ? (
            <p className="text-xs text-slate-500">No regulatory theme mappings for this scan.</p>
          ) : (
            <div className="space-y-2">
              {regThemes.map((t: any, idx: number) => (
                <div key={idx} className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <span className="font-bold text-indigo-800">{t.framework}</span>
                    <span className="text-slate-400 mx-1.5">·</span>
                    <span className="font-semibold text-slate-900">{t.theme}</span>
                    {t.document && <p className="text-[11px] text-slate-500">{t.document}</p>}
                  </div>
                  <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-indigo-50 text-indigo-800 border border-indigo-200 shrink-0">
                    {t.finding_count} finding(s)
                  </span>
                </div>
              ))}
            </div>
          )}
          <p data-testid="regulatory-disclaimer" className="text-[11px] text-amber-900 bg-amber-50 border border-amber-200 rounded-lg p-2.5 leading-relaxed">
            {disclaimer}
          </p>
        </section>

        <section className="lg:col-span-6 rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-blue-600" /> Recent Attack Surface Changes ({(data.recent_changes || []).length})
          </h3>
          {(data.recent_changes || []).length === 0 ? (
            <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-600 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>No changes detected since the previous completed scan.</span>
            </div>
          ) : (
            <div className="space-y-2 max-h-72 overflow-y-auto">
              {(data.recent_changes || []).map((c: any) => {
                const d = c.diff || {};
                const isTechChange = c.entity_type === "technology" && c.event_type === "CHANGED";
                const cvesAdded: string[] = Array.isArray(d.cves_added) ? d.cves_added : [];
                const cvesRemoved: string[] = Array.isArray(d.cves_removed) ? d.cves_removed : [];
                const clickHandler = () => {
                  if (isTechChange && d.tech_id) {
                    onInspect({ subjectType: "tech", subjectId: d.tech_id, title: `${c.entity_key} (${d.old_version} → ${d.new_version})`, extra: d });
                  }
                };
                return (
                  <div
                    key={c.id}
                    onClick={clickHandler}
                    className={`p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs space-y-1 ${isTechChange ? "cursor-pointer hover:bg-blue-50/50 hover:border-blue-300" : ""}`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900">{c.entity_key}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-200 text-slate-800 font-mono text-[10px] font-semibold">{c.event_type}</span>
                        {c.significance && <SeverityBadge severity={c.significance} />}
                      </div>
                    </div>
                    {isTechChange && (
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-700">
                        <span className="font-bold text-blue-700">{d.old_version} → {d.new_version}</span>
                        {d.direction && <span className="px-1.5 py-0.2 rounded bg-blue-50 text-blue-800 border border-blue-200">{d.direction}</span>}
                        {cvesAdded.length > 0 && <span className="text-rose-700 font-semibold">+{cvesAdded.length} CVE ({cvesAdded.join(", ")})</span>}
                        {cvesRemoved.length > 0 && <span className="text-emerald-700 font-semibold">-{cvesRemoved.length} CVE ({cvesRemoved.join(", ")})</span>}
                      </div>
                    )}
                    {!isTechChange && c.risk_delta !== 0 && (
                      <div className="font-mono text-[11px] text-slate-600">
                        Risk delta: <b className={c.risk_delta > 0 ? "text-rose-700" : "text-emerald-700"}>{c.risk_delta > 0 ? `+${c.risk_delta}` : c.risk_delta}</b>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
