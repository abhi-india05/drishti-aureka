import React, { useEffect, useState } from "react";
import { Package, AlertTriangle, ShieldAlert, Upload, RefreshCw, AlertCircle, CheckCircle2 } from "lucide-react";
import { api } from "../api/client";

export function SbomPage() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [blast, setBlast] = useState<any>(null);
  const [filterDepth, setFilterDepth] = useState("");
  const [filterOnlyRisky, setFilterOnlyRisky] = useState(false);
  const [rawJson, setRawJson] = useState("");
  const [showUpload, setShowUpload] = useState(false);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getSbom());
    } catch (err: any) {
      setError(err?.message || "Failed to load SBOM data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const handleLoadDemoSbom = async () => {
    setBusy(true); setError(null);
    try {
      const doc = await api.ingestDemoSbom();
      setNotice(`Ingested curated synthetic CycloneDX SBOM '${doc.name}' (${doc.component_count} components, ${doc.vulnerable_count} vulnerable, ${doc.policy_flag_count} policy/typosquat flags).`);
      await load();
    } catch (err: any) {
      setError(err?.message || "Failed to ingest demo SBOM.");
    } finally {
      setBusy(false);
    }
  };

  const handleIngestCustom = async (e: React.FormEvent) => {
    e.preventDefault(); setError(null);
    let parsed: any;
    try { parsed = JSON.parse(rawJson); } catch { setError("Invalid JSON. Paste a valid CycloneDX or SPDX JSON document."); return; }
    setBusy(true);
    try {
      const doc = await api.ingestSbom({ payload: parsed });
      setNotice(`Ingested ${doc.sbom_format.toUpperCase()} SBOM '${doc.name}' (${doc.component_count} components).`);
      setRawJson(""); setShowUpload(false);
      await load();
    } catch (err: any) {
      setError(err?.message || "SBOM ingestion rejected.");
    } finally {
      setBusy(false);
    }
  };

  const handleBlast = async (componentId: number) => {
    setError(null);
    try { setBlast(await api.getSbomBlastRadius(componentId)); } catch (err: any) { setError(err?.message || "Failed to load blast radius."); }
  };

  const summary = data?.summary;
  const components = (data?.components || []).filter((c: any) => {
    if (filterDepth && c.dependency_depth !== filterDepth) return false;
    if (filterOnlyRisky && !(c.vuln_ids?.length > 0 || c.is_typosquat_suspect || c.license_policy_risk !== "none")) return false;
    return true;
  });

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
        <div className="flex items-center gap-2"><Package className="w-4 h-4 text-blue-600" /><h2 className="font-semibold text-sm text-slate-900">Software Bill of Materials (SBOM) & Supply-Chain Composition</h2></div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => setShowUpload((v) => !v)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs"><Upload className="w-3.5 h-3.5 text-blue-600" /> {showUpload ? "Close Upload" : "Ingest CycloneDX / SPDX JSON"}</button>
          <button disabled={busy} onClick={handleLoadDemoSbom} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#090D16] text-white hover:bg-slate-800 disabled:opacity-50 text-xs font-semibold"><RefreshCw className={`w-3.5 h-3.5 ${busy ? "animate-spin" : ""}`} /> Load Curated Demo SBOM</button>
        </div>
      </div>

      {notice && <div role="status" className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-900 flex items-center gap-2"><CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" /><span>{notice}</span></div>}
      {error && <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-900 flex items-center gap-2"><AlertCircle className="w-4 h-4 shrink-0 text-rose-700" /><span>{error}</span></div>}
      {loading && <p className="text-slate-500">Loading SBOM inventory...</p>}

      {showUpload && (
        <form onSubmit={handleIngestCustom} className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
          <label className="block font-semibold text-slate-800">Paste CycloneDX 1.4/1.5 or SPDX 2.3 JSON</label>
          <textarea rows={6} value={rawJson} onChange={(e) => setRawJson(e.target.value)} placeholder='{"bomFormat":"CycloneDX","specVersion":"1.5","components":[...]}' className="w-full p-2.5 rounded bg-slate-50 border border-slate-200 font-mono text-[11px]" />
          <button disabled={busy || !rawJson.trim()} type="submit" className="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 font-semibold">Ingest SBOM</button>
        </form>
      )}

      {summary && summary.contains_synthetic_fixtures && (
        <div data-testid="sbom-synthetic-banner" className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-900">
          <b>Synthetic Demo SBOM Active:</b> Components labelled <span className="font-mono">SYNTHETIC FIXTURE</span> come from the curated offline demo CycloneDX dataset.
        </div>
      )}

      {summary && (
        <div className="grid sm:grid-cols-3 lg:grid-cols-6 gap-3">
          <div className="p-3 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">SBOM Documents</p><p className="text-lg font-bold font-mono text-blue-700">{summary.total_documents}</p></div>
          <div className="p-3 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Total Packages</p><p className="text-lg font-bold font-mono text-slate-900">{summary.total_components}</p></div>
          <div className="p-3 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Direct / Transitive</p><p className="text-lg font-bold font-mono text-slate-800">{summary.direct_components} / {summary.transitive_components}</p></div>
          <div className="p-3 rounded-xl bg-white shadow-sm border border-rose-200"><p className="text-rose-800 text-[11px]">Vulnerable Packages</p><p className="text-lg font-bold font-mono text-rose-700">{summary.vulnerable_components}</p></div>
          <div className="p-3 rounded-xl bg-white shadow-sm border border-amber-200"><p className="text-amber-800 text-[11px]">Typosquat Suspects</p><p className="text-lg font-bold font-mono text-amber-800">{summary.typosquat_suspects}</p></div>
          <div className="p-3 rounded-xl bg-white shadow-sm border border-indigo-200"><p className="text-indigo-700 text-[11px]">License Policy Flags</p><p className="text-lg font-bold font-mono text-indigo-700">{summary.license_policy_flags}</p></div>
        </div>
      )}

      {blast && (
        <div data-testid="sbom-blast-radius" className="p-4 rounded-xl bg-indigo-50 border border-indigo-200 space-y-2">
          <div className="flex justify-between"><h4 className="font-bold text-indigo-900">Supply-Chain Blast Radius: {blast.component.name}@{blast.component.version}</h4><button onClick={() => setBlast(null)} className="text-slate-500 hover:text-slate-900">Close</button></div>
          <p className="text-slate-800">{blast.business_impact_summary}</p>
          <div className="font-mono text-[11px] text-slate-700 flex flex-wrap gap-3">
            <span>Depth: <b>{blast.dependency_chain.depth}</b></span>
            {blast.dependency_chain.parent_purl && <span>Parent: {blast.dependency_chain.parent_purl}</span>}
            {blast.affected_asset && <span>Asset: <b className="text-blue-700">{blast.affected_asset.fqdn}</b> ({blast.affected_asset.env})</span>}
            {blast.associated_vendor && <span>Vendor: <b className="text-indigo-700">{blast.associated_vendor.name}</b></span>}
          </div>
          <ul className="list-disc pl-5 text-amber-900 space-y-0.5">{(blast.recommendations || []).map((rec: string, idx: number) => (<li key={idx}>{rec}</li>))}</ul>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <select aria-label="Filter SBOM by depth" value={filterDepth} onChange={(e) => setFilterDepth(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
          <option value="">All Depths</option><option value="direct">Direct</option><option value="transitive">Transitive</option><option value="unknown">Unknown</option>
        </select>
        <label className="inline-flex items-center gap-1.5 text-slate-700"><input type="checkbox" checked={filterOnlyRisky} onChange={(e) => setFilterOnlyRisky(e.target.checked)} />Show risky / flagged packages only</label>
      </div>

      <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
        {components.length === 0 ? (
          <div data-testid="empty-sbom-state" className="p-6 text-center text-slate-500">No SBOM components ingested yet. Click &quot;Load Curated Demo SBOM&quot; or upload a CycloneDX/SPDX JSON document.</div>
        ) : (
          <table className="w-full text-left">
            <thead className="text-slate-500 border-b border-slate-200">
              <tr><th className="p-3">Package & Version</th><th>Depth & Parent</th><th>Asset / Vendor</th><th>Vulnerabilities & Flags</th><th>License Policy</th><th>Risk</th><th>Action</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {components.map((c: any) => (
                <tr key={c.id} className="hover:bg-slate-50">
                  <td className="p-3 font-mono"><div className="text-blue-700 font-semibold">{c.name}@{c.version}</div><div className="text-[10px] text-slate-500">{c.ecosystem} · {c.purl}</div></td>
                  <td className="font-mono"><span className={`px-1.5 py-0.5 rounded text-[10px] ${c.dependency_depth === "transitive" ? "bg-amber-500/20 text-amber-800" : "bg-slate-100 text-slate-700"}`}>{c.dependency_depth}</span>{c.parent_purl && <div className="text-[10px] text-slate-500 truncate max-w-[160px]" title={c.parent_purl}>via {c.parent_purl}</div>}</td>
                  <td className="font-mono text-[11px]"><div className="text-slate-800">{c.asset_fqdn || "-"}</div>{c.vendor_name && <div className="text-indigo-700">{c.vendor_name}</div>}</td>
                  <td><div className="flex flex-wrap gap-1">{(c.vuln_ids || []).map((vid: string) => (<span key={vid} className="px-1.5 py-0.5 rounded bg-red-500/20 text-rose-800 font-mono text-[10px]">{vid}</span>))}{c.is_typosquat_suspect && (<span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 font-mono text-[10px]"><AlertTriangle className="w-3 h-3" /> Typosquat (~{c.typosquat_target})</span>)}{!(c.vuln_ids?.length) && !c.is_typosquat_suspect && <span className="text-slate-500">Clean</span>}</div></td>
                  <td className="font-mono text-[11px]"><div>{c.license_id}</div>{c.license_policy_risk !== "none" && (<span className="inline-flex items-center gap-0.5 text-[10px] text-amber-800"><ShieldAlert className="w-3 h-3" /> {c.license_policy_risk}</span>)}</td>
                  <td className="font-mono font-bold text-amber-800">{c.risk_score}</td>
                  <td><button onClick={() => handleBlast(c.id)} className="px-2.5 py-1 rounded bg-indigo-50 border border-indigo-200 text-indigo-900 hover:bg-indigo-100 text-[11px]">Blast Radius</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
