import React, { useState } from "react";
import { Network, Table2 } from "lucide-react";
import { GraphCanvas } from "../components/GraphCanvas";
import { EvidenceTarget } from "../components/EvidenceDrawer";
import { PageHeader } from "../components/ui/Primitives";

const NO_HIDDEN_TYPES = new Set<string>();

export function GraphPage({
  graphData,
  onInspect
}: {
  graphData: any;
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [viewMode, setViewMode] = useState<"canvas" | "table">("canvas");
  const nodes = graphData?.graph?.nodes || [];
  const edges = graphData?.graph?.edges || [];
  const paths = graphData?.attack_paths || [];

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Attack Path Intelligence"
        title="External Attack Surface Graph & Exposure Relationships"
        description="Evidence-backed relationships connecting organisational assets, exposed services, vulnerabilities, threat indicators, SBOM components, and third-party vendors."
        actions={
          <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-xs">
            <button
              onClick={() => setViewMode("canvas")}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md font-semibold ${viewMode === "canvas" ? "bg-[#090D16] text-white" : "text-slate-600 hover:text-slate-900"}`}
            >
              <Network className="w-3.5 h-3.5" /> Visual Graph
            </button>
            <button
              onClick={() => setViewMode("table")}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md font-semibold ${viewMode === "table" ? "bg-[#090D16] text-white" : "text-slate-600 hover:text-slate-900"}`}
            >
              <Table2 className="w-3.5 h-3.5" /> Accessible Table
            </button>
          </div>
        }
      />

      {viewMode === "canvas" ? (
        <div className="rounded-2xl bg-[#0B101D] border border-slate-800 p-4 shadow-md space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
            <div className="flex flex-wrap items-center gap-3 font-mono">
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-blue-500" /> Asset</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> Finding / Attack Path</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-purple-500" /> Third-Party Vendor</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-amber-400" /> Threat Intel / SBOM</span>
            </div>
            <span className="font-mono text-slate-400">{nodes.length} nodes · {edges.length} edges</span>
          </div>
          <GraphCanvas
            elements={graphData?.graph || { nodes: [], edges: [] }}
            hiddenTypes={NO_HIDDEN_TYPES}
            onSelectNode={onInspect}
          />
        </div>
      ) : (
        <div className="rounded-2xl bg-white border border-slate-200 shadow-sm overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase text-[10px] border-b border-slate-200">
              <tr><th className="p-3">Source Node</th><th>Relationship</th><th>Target Node</th><th>Attack Path</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
              {edges.length === 0 ? (
                <tr><td colSpan={4} className="p-6 text-center text-slate-500 font-sans">No graph edges available for this scan.</td></tr>
              ) : (
                edges.map((e: any) => (
                  <tr key={e.data.id} className={e.data.is_attack_path ? "bg-rose-50/50" : ""}>
                    <td className="p-3 text-slate-900">{e.data.source}</td>
                    <td className="text-blue-700">{e.data.relation || "linked_to"}</td>
                    <td className="text-slate-900">{e.data.target}</td>
                    <td>{e.data.is_attack_path ? <span className="px-2 py-0.5 rounded bg-rose-100 text-rose-800 font-bold">YES</span> : "—"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Identified Multi-Hop Attack Paths */}
      <section className="space-y-2.5">
        <h3 className="text-sm font-bold text-slate-900">Identified Multi-Hop Attack Paths ({paths.length})</h3>
        {paths.length === 0 ? (
          <div className="p-5 rounded-xl bg-white border border-slate-200 text-xs text-slate-500">No multi-hop attack paths identified for this scan.</div>
        ) : (
          <div className="grid md:grid-cols-2 gap-3">
            {paths.map((p: any) => (
              <div key={p.id} className="p-4 rounded-xl bg-white border border-slate-200 border-l-4 border-l-rose-600 shadow-sm space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-slate-900">{p.pattern} — {p.title}</span>
                  <span className="font-mono font-bold px-2 py-0.5 rounded bg-rose-50 text-rose-800 border border-rose-200">Score {p.score}</span>
                </div>
                <p className="text-slate-600 leading-relaxed">{p.narrative}</p>
                {Array.isArray(p.nodes) && p.nodes.length > 0 && (
                  <div className="font-mono text-[10px] text-slate-500 pt-1">{p.nodes.join(" → ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
