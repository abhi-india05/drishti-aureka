import React, { useEffect, useState } from "react";
import { ArrowLeft, ShieldCheck, ExternalLink } from "lucide-react";
import { api } from "../api/client";
import { EvidenceTarget } from "../components/EvidenceDrawer";
import { PageHeader, ProvenanceTag, StatusPill, InlineRiskMeter } from "../components/ui/Primitives";
import { SeverityBadge, VerdictBadge, EnvBadge } from "../components/Badges";

export function ScanResultsPage({
  scanId,
  onBack,
  onInspect,
  onNavigate
}: {
  scanId: number;
  onBack: () => void;
  onInspect: (t: EvidenceTarget) => void;
  onNavigate: (page: string) => void;
}) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [bundle, setBundle] = useState<any>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    Promise.all([
      api.getScanProgress(scanId).catch(() => null),
      api.getOverview(scanId).catch(() => null),
      api.getAssets(scanId).catch(() => []),
      api.getInfrastructure(scanId).catch(() => []),
      api.getTechnologies(scanId).catch(() => []),
      api.getApis(scanId).catch(() => []),
      api.getVulnerabilities(scanId).catch(() => []),
      api.getThirdParties(scanId).catch(() => []),
      api.getThreatMatches().catch(() => ({ items: [] })),
      api.getGraph(scanId).catch(() => ({ attack_paths: [] })),
      api.getChanges(scanId).catch(() => [])
    ])
      .then(([prog, ov, assets, infra, techs, apis, vulns, tps, ti, graph, changes]) => {
        if (!active) return;
        setBundle({ prog, ov, assets, infra, techs, apis, vulns, tps, ti: ti?.items || [], paths: graph?.attack_paths || [], changes });
      })
      .catch((err: any) => {
        if (!active) return;
        setError(err?.message || "Failed to load scan results.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [scanId]);

  if (loading) {
    return <div className="p-8 rounded-2xl bg-white border border-slate-200 text-xs text-slate-600 text-center">Loading 12-section scan report for Scan #{scanId}...</div>;
  }
  if (error || !bundle) {
    return <div role="alert" className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900">{error || "Scan results unavailable."}</div>;
  }

  const { prog, ov, assets, infra, techs, apis, vulns, tps, ti, paths, changes } = bundle;
  const inCtx = prog?.input_context || {};
  const isSynthetic = (prog?.mode || ov?.mode) !== "passive_live";
  const actionable = (vulns || []).filter((v: any) => v.verdict === "Applicable" || v.verdict === "Likely");

  const EmptyReason = ({ text }: { text: string }) => (
    <p className="text-xs text-slate-500 p-3 rounded-lg bg-slate-50 border border-slate-200">{text}</p>
  );

  return (
    <div data-testid="scan-results-page" className="space-y-5 text-xs">
      <PageHeader
        eyebrow={`Input-to-Results Traceability · Scan #${scanId}`}
        title={`Scan #${scanId} Report — ${inCtx.organization || inCtx.scope_org || "Demo Bank Ltd"}`}
        description="Every finding and observation below is traced directly to its originating scan, collection method, and provenance category."
        meta={
          <>
            <StatusPill status={prog?.scan_status === "completed" ? "ok" : "warn"} label={prog?.scan_status || ov?.status || "completed"} />
            <span className="font-mono">Mode: {prog?.mode || ov?.mode}</span>
            {inCtx.root_domain && <span className="font-mono text-blue-700">Seed: {inCtx.root_domain}</span>}
            {isSynthetic ? <ProvenanceTag kind="synthetic" /> : <ProvenanceTag kind="direct" />}
          </>
        }
        actions={
          <button onClick={onBack} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-700 hover:bg-slate-50 font-semibold">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Scans
          </button>
        }
      />

      {/* Section 1: Scan Overview */}
      <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-3">
        <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">1. Scan Overview</h3><ProvenanceTag kind={isSynthetic ? "synthetic" : "direct"} /></div>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 font-mono">
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200"><div className="text-[10px] text-slate-500">Total Risk</div><div className="text-lg font-bold text-rose-700">{ov?.kpis?.total_risk ?? 0}</div></div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200"><div className="text-[10px] text-slate-500">Assets</div><div className="text-lg font-bold text-slate-900">{assets.length}</div></div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200"><div className="text-[10px] text-slate-500">Actionable Findings</div><div className="text-lg font-bold text-slate-900">{actionable.length}</div></div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200"><div className="text-[10px] text-slate-500">Vendors</div><div className="text-lg font-bold text-slate-900">{tps.length}</div></div>
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200"><div className="text-[10px] text-slate-500">Changes vs Prev</div><div className="text-lg font-bold text-blue-700">{changes.length}</div></div>
        </div>
      </section>

      {/* Sections 2-5 Grid */}
      <div className="grid md:grid-cols-2 gap-4">
        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">2. Discovered Assets ({assets.length})</h3><ProvenanceTag kind="direct" /></div>
          {assets.length === 0 ? <EmptyReason text="No active assets were discovered in this scan." /> : (
            <div className="space-y-1.5 max-h-56 overflow-y-auto">
              {assets.map((a: any) => (
                <div key={a.id} onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn })} className="p-2.5 rounded-lg bg-slate-50 hover:bg-blue-50/50 border border-slate-200 flex items-center justify-between cursor-pointer">
                  <span className="font-mono font-semibold text-blue-800">{a.fqdn}</span>
                  <EnvBadge env={a.env} />
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">3. DNS &amp; Certificate Observations ({infra.length})</h3><ProvenanceTag kind="direct" /></div>
          {infra.length === 0 ? <EmptyReason text="No DNS or TLS observations collected." /> : (
            <div className="space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
              {infra.map((row: any) => (
                <div key={row.asset_id} className="p-2 rounded-lg bg-slate-50 border border-slate-200 flex justify-between gap-2">
                  <span className="text-slate-900 truncate">{row.fqdn}</span>
                  <span className="text-slate-500 shrink-0">{row.ip || "CNAME"} · {row.tls?.present ? `${row.tls.tls_version || "TLS"} (${row.tls.days_remaining ?? "?"}d)` : "No TLS"}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">4. Services &amp; Technologies ({techs.length})</h3><ProvenanceTag kind="direct" /></div>
          {techs.length === 0 ? <EmptyReason text="No software technologies fingerprinted in this scan." /> : (
            <div className="space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
              {techs.map((t: any) => (
                <div key={t.id} className="p-2 rounded-lg bg-slate-50 border border-slate-200 flex justify-between gap-2">
                  <span className="font-semibold text-slate-900">{t.product} {t.version}</span>
                  <span className="text-slate-500">{t.asset}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">5. APIs &amp; Environments ({apis.length})</h3><ProvenanceTag kind="direct" /></div>
          {apis.length === 0 ? <EmptyReason text="No external API endpoints were observed for this scan mode." /> : (
            <div className="space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
              {apis.map((ap: any) => (
                <div key={ap.id} className="p-2 rounded-lg bg-slate-50 border border-slate-200 flex justify-between gap-2">
                  <span className="text-blue-800 truncate">{ap.api_type} {ap.base_url}</span>
                  <span className={ap.documented ? "text-emerald-700" : "text-rose-700 font-bold"}>{ap.documented ? "Doc" : "Undoc"}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Section 6: Vulnerability Findings */}
      <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
        <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">6. Vulnerability Findings ({actionable.length} actionable of {vulns.length})</h3><ProvenanceTag kind="enrichment" /></div>
        {actionable.length === 0 ? <EmptyReason text="No actionable vulnerabilities identified in this scan." /> : (
          <div className="space-y-1.5">
            {actionable.slice(0, 8).map((v: any) => (
              <div key={v.id} onClick={() => onInspect({ subjectType: "finding", subjectId: v.id, title: v.title, extra: v.risk_breakdown })} className="p-3 rounded-lg bg-slate-50 hover:bg-blue-50/50 border border-slate-200 flex flex-wrap items-center justify-between gap-2 cursor-pointer">
                <div><span className="font-semibold text-slate-900">{v.title}</span> <span className="font-mono text-[11px] text-slate-500">({v.asset})</span></div>
                <div className="flex items-center gap-2"><VerdictBadge verdict={v.verdict} /><SeverityBadge severity={v.severity} score={v.risk_score} /></div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Sections 7-12 */}
      <div className="grid md:grid-cols-2 gap-4">
        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">7. Third-Party Relationships ({tps.length})</h3><ProvenanceTag kind="inferred" /></div>
          {tps.length === 0 ? <EmptyReason text="No third-party vendors linked to observed assets." /> : tps.map((v: any) => (
            <div key={v.id} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between">
              <span className="font-semibold text-slate-900">{v.name} <span className="text-slate-500 font-normal">({v.category})</span></span>
              <InlineRiskMeter score={v.risk_score} />
            </div>
          ))}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">8. Threat-Intelligence Matches ({ti.length})</h3><ProvenanceTag kind="enrichment" /></div>
          {ti.length === 0 ? <EmptyReason text="No correlated threat-intelligence matches yet. Sync Threat Feeds under Threat Intelligence." /> : ti.slice(0, 5).map((m: any) => (
            <div key={m.id} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between gap-2">
              <span className="text-slate-800 truncate">{m.match_category}: {m.asset?.fqdn || m.vendor?.name || m.kev?.cve_id}</span>
              <span className="font-mono font-bold text-amber-700 shrink-0">Rel {m.business_relevance_score}</span>
            </div>
          ))}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">9. Attack Paths &amp; Graph ({paths.length})</h3><ProvenanceTag kind="inferred" /></div>
          {paths.length === 0 ? <EmptyReason text="No multi-hop attack paths identified for this scan." /> : paths.map((p: any) => (
            <div key={p.id} className="p-2.5 rounded-lg bg-rose-50/60 border border-rose-200">
              <div className="font-semibold text-rose-900">{p.pattern} — {p.title} (Score {p.score})</div>
              <p className="text-[11px] text-rose-800 mt-0.5">{p.narrative}</p>
            </div>
          ))}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">10. Fix-First Risk Prioritisation</h3><ProvenanceTag kind="inferred" /></div>
          {(ov?.fix_first || []).length === 0 ? <EmptyReason text="No remediation priorities generated." /> : ov.fix_first.slice(0, 4).map((ff: any, idx: number) => (
            <div key={idx} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 flex justify-between gap-2">
              <span className="text-slate-800">{ff.action}</span>
              <span className="font-mono font-bold text-emerald-700 shrink-0">-{ff.risk_removed} ({ff.risk_share_pct}%)</span>
            </div>
          ))}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">11. Evidence &amp; Cryptographic Audit Trail</h3><ShieldCheck className="w-4 h-4 text-emerald-600" /></div>
          <p className="text-slate-600">Every collector probe, scope authorisation, and analyst decision is persisted in the hash-chained audit trail.</p>
          <button onClick={() => onNavigate("audit")} className="inline-flex items-center gap-1 text-blue-700 hover:underline font-semibold">
            Inspect Audit Trail &amp; Scope Verification <ExternalLink className="w-3 h-3" />
          </button>
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <div className="flex items-center justify-between"><h3 className="font-bold text-slate-900 text-sm">12. Changes vs. Previous Scan ({changes.length})</h3><ProvenanceTag kind="direct" /></div>
          {changes.length === 0 ? <EmptyReason text="No changes recorded (either first completed scan or surface unchanged)." /> : changes.slice(0, 5).map((c: any) => (
            <div key={c.id} className="p-2 rounded-lg bg-slate-50 border border-slate-200 flex justify-between font-mono text-[11px]">
              <span className="text-slate-900">{c.event_type} {c.entity_type}: {c.entity_key}</span>
              <span className="text-amber-700">{c.risk_delta >= 0 ? `+${c.risk_delta}` : c.risk_delta}</span>
            </div>
          ))}
        </section>
      </div>
    </div>
  );
}
