import React, { useState } from "react";
import { GraphCanvas } from "../components/GraphCanvas";
import { EvidenceTarget } from "../components/EvidenceDrawer";

const ALL_TYPES = ["Organisation", "Asset", "ShadowAsset", "Technology", "CVE", "Finding", "ThirdParty", "API", "Journey"];

export function GraphPage({
  graphData,
  onInspect
}: {
  graphData: any;
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [hidden, setHidden] = useState<Set<string>>(new Set());

  const toggle = (t: string) => {
    const next = new Set(hidden);
    if (next.has(t)) next.delete(t);
    else next.add(t);
    setHidden(next);
  };

  if (!graphData) return <p className="text-sm text-slate-400">Loading graph...</p>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 items-center">
        <span className="text-xs text-slate-400 mr-1">Toggle Layers:</span>
        {ALL_TYPES.map((t) => (
          <button
            key={t}
            onClick={() => toggle(t)}
            className={`px-2.5 py-1 rounded text-xs border ${hidden.has(t) ? "bg-slate-950 border-slate-800 text-slate-500 line-through" : "bg-slate-900 border-slate-700 text-slate-200"}`}
          >
            {t}
          </button>
        ))}
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <GraphCanvas elements={graphData.graph} hiddenTypes={hidden} onSelectNode={onInspect} />
        </div>
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3 max-h-[560px] overflow-y-auto">
          <h3 className="font-semibold text-sm text-red-300">Supply-Chain & Exposure Attack Paths</h3>
          {(graphData.attack_paths || []).map((p: any) => (
            <div key={p.id} className="p-3 rounded-lg bg-slate-950 border border-red-500/30 space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono px-1.5 py-0.5 rounded bg-red-500/20 text-red-300">{p.pattern}</span>
                <span className="font-mono font-bold text-amber-300">Score: {p.score}</span>
              </div>
              <p className="text-xs font-semibold text-slate-100">{p.title}</p>
              <p className="text-xs text-slate-400 leading-relaxed">{p.narrative}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
