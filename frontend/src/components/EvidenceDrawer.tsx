import React, { useEffect, useState } from "react";
import { X, ShieldCheck, Clock } from "lucide-react";
import { api } from "../api/client";

export interface EvidenceTarget {
  subjectType: string;
  subjectId: number;
  title: string;
  extra?: Record<string, any>;
}

export function EvidenceDrawer({
  target,
  scanId,
  onClose
}: {
  target: EvidenceTarget | null;
  scanId?: number;
  onClose: () => void;
}) {
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!target) return;
    setLoading(true);
    api
      .getEvidence(target.subjectType, target.subjectId, scanId)
      .then(setItems)
      .catch(() => setItems([]))
      .finally(() => setLoading(false));
  }, [target, scanId]);

  if (!target) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/50 backdrop-blur-[2px]" onClick={onClose} role="dialog" aria-modal="true" aria-label={`Evidence drawer for ${target.title}`}>
      <div className="w-full max-w-xl bg-white border-l border-slate-200 h-full overflow-y-auto shadow-2xl flex flex-col" onClick={(e) => e.stopPropagation()}>
        <div className="bg-[#090D16] text-white px-5 py-4 flex items-start justify-between gap-3 sticky top-0 z-10">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-blue-400 font-semibold">
              <ShieldCheck className="w-3.5 h-3.5" /> Evidence & Provenance Trail
            </div>
            <h3 className="text-sm font-bold text-white mt-1 break-words">{target.title}</h3>
            {scanId !== undefined && (
              <p className="text-[11px] font-mono text-amber-300 mt-0.5">Historical filter: observations ≤ Scan #{scanId}</p>
            )}
          </div>
          <button onClick={onClose} aria-label="Close evidence drawer" className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 hover:text-white shrink-0">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 flex-1 bg-[#F8FAFC]">
          {target.extra && (
            <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm space-y-2">
              <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Structured Assessment Metadata</p>
              <pre className="text-[11px] text-slate-700 bg-slate-50 border border-slate-200 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap font-mono">
                {JSON.stringify(target.extra, null, 2)}
              </pre>
            </div>
          )}

          <div className="space-y-2.5">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
              Raw Collection Evidence ({items.length})
            </p>
            {loading && <p className="text-xs text-slate-500">Loading persisted evidence records...</p>}
            {!loading && items.length === 0 && (
              <p className="text-xs text-slate-500 p-4 rounded-xl bg-white border border-slate-200">
                No direct collector evidence rows recorded for this subject.
              </p>
            )}
            {items.map((ev) => (
              <div key={ev.id} className="p-3.5 rounded-xl bg-white border border-slate-200 shadow-sm space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-blue-700">{ev.source} · {ev.method}</span>
                  <div className="flex items-center gap-2 text-[11px] text-slate-500 font-mono">
                    <span>Scan #{ev.scan_id}</span>
                    <span>Weight {ev.weight}</span>
                  </div>
                </div>
                <pre className="text-[11px] text-slate-700 bg-slate-50 border border-slate-200 rounded-lg p-2.5 overflow-x-auto whitespace-pre-wrap font-mono">
                  {JSON.stringify(ev.raw, null, 2)}
                </pre>
                <div className="flex items-center gap-1 text-[10px] text-slate-500 font-mono">
                  <Clock className="w-3 h-3" /> Observed {ev.observed_at}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
