import React, { useEffect, useState } from "react";
import { X, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { ConfidenceBadge } from "./Badges";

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
  const [rows, setRows] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!target) return;
    setLoading(true);
    api
      .getEvidence(target.subjectType, target.subjectId, scanId)
      .then(setRows)
      .catch(() => setRows([]))
      .finally(() => setLoading(false));
  }, [target, scanId]);

  if (!target) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-sm no-print">
      <div className="w-full max-w-lg bg-slate-900 border-l border-slate-800 h-full flex flex-col shadow-2xl">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-400">
                Supporting Evidence ({target.subjectType} #{target.subjectId}
                {scanId !== undefined ? ` · As of Scan #${scanId}` : ""})
              </p>
              <h3 className="font-semibold text-slate-100 text-sm">{target.title}</h3>
            </div>
          </div>
          <button onClick={onClose} aria-label="Close evidence drawer" className="p-1.5 rounded hover:bg-slate-800 text-slate-400">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-4 overflow-y-auto space-y-4 flex-1">
          {target.extra && (
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <p className="text-xs font-semibold text-cyan-400 mb-1.5">Context & Score Breakdown</p>
              <pre className="text-xs text-slate-300 overflow-x-auto whitespace-pre-wrap">
                {JSON.stringify(target.extra, null, 2)}
              </pre>
            </div>
          )}

          {loading ? (
            <p className="text-sm text-slate-400">Loading raw evidence rows...</p>
          ) : rows.length === 0 ? (
            <p className="text-sm text-slate-400">
              {scanId !== undefined
                ? `No historical evidence rows recorded for this entity at or before Scan #${scanId}.`
                : "No raw evidence rows found for this node."}
            </p>
          ) : (
            rows.map((ev) => (
              <div key={ev.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-cyan-300">{ev.source} / {ev.method}</span>
                  <div className="flex items-center gap-2">
                    {ev.scan_id && <span className="text-slate-500 font-mono">Scan #{ev.scan_id}</span>}
                    <span className="text-slate-500">Weight:</span>
                    <ConfidenceBadge value={ev.weight} />
                  </div>
                </div>
                <pre className="text-xs text-slate-300 bg-slate-900 p-2 rounded overflow-x-auto whitespace-pre-wrap">
                  {JSON.stringify(ev.raw, null, 2)}
                </pre>
                <p className="text-[11px] text-slate-500">Observed: {ev.observed_at}</p>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
