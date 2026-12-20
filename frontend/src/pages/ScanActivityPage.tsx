import React, { useState } from "react";
import { PlusCircle, Eye, FileBarChart2, Play } from "lucide-react";
import { ScanProgressPanel } from "../components/ScanProgressPanel";
import { PageHeader, StatusPill, ProvenanceTag } from "../components/ui/Primitives";

export function ScanActivityPage({
  scans,
  activeScanId,
  canRunScans = true,
  onSelectScanId,
  onCreateNewScan,
  onScanCompleted,
  onOpenResults,
  onOpenFindings
}: {
  scans: any[];
  activeScanId: number | null;
  canRunScans?: boolean;
  onSelectScanId: (id: number) => void;
  onCreateNewScan: () => void;
  onScanCompleted: () => void;
  onOpenResults: (id: number) => void;
  onOpenFindings: () => void;
}) {
  const [selectedId, setSelectedId] = useState<number | null>(activeScanId ?? (scans[0]?.id ?? null));
  const viewedId = activeScanId ?? selectedId ?? (scans[0]?.id ?? null);

  return (
    <div data-testid="scan-activity-page" className="space-y-6 text-xs">
      <PageHeader
        eyebrow="Attack Surface · Discovery Scans"
        title="Scan Activity & Step-by-Step Execution Timeline"
        description="Monitor live 14-stage backend progress, cancel cooperatively if needed, or inspect execution timelines and 12-section reports from previous scans."
        actions={
          <button
            onClick={onCreateNewScan}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#090D16] hover:bg-slate-800 text-white font-semibold shadow-sm"
          >
            <PlusCircle className="w-3.5 h-3.5 text-blue-400" /> Create New Scan
          </button>
        }
      />

      {viewedId !== null ? (
        <ScanProgressPanel
          scanId={viewedId}
          canCancel={canRunScans}
          onCompleted={() => onScanCompleted()}
          onOpenResults={onOpenResults}
          onOpenFindings={onOpenFindings}
        />
      ) : (
        <div className="p-8 rounded-2xl bg-white border border-slate-200 text-center space-y-2 shadow-sm">
          <p className="text-sm font-semibold text-slate-900">No scans recorded yet</p>
          <p className="text-slate-600">Launch an authorised External Attack Surface scan or Demo Lab scan to observe live stage progress.</p>
          <button onClick={onCreateNewScan} className="mt-2 inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 text-white font-semibold">
            <Play className="w-3.5 h-3.5" /> Create New Scan
          </button>
        </div>
      )}

      {/* Persisted Scan History */}
      <section className="rounded-2xl bg-white border border-slate-200 shadow-sm overflow-x-auto">
        <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
          <h3 className="font-bold text-slate-800">Recorded Scan History ({scans.length})</h3>
          <span className="font-mono text-[11px] text-slate-500">Click any scan to inspect timeline or 12-section results</span>
        </div>
        <table className="w-full text-left">
          <thead className="text-slate-500 uppercase text-[10px] border-b border-slate-200 bg-slate-50/60">
            <tr>
              <th className="p-3.5">Scan</th>
              <th>Mode &amp; Provenance</th>
              <th>Status</th>
              <th>Started (UTC)</th>
              <th>Assets / Risk</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {scans.map((s) => {
              const st = String(s.status || "").toLowerCase();
              const tone = st === "completed" ? "ok" : st === "running" ? "running" : st === "failed" ? "error" : "muted";
              return (
                <tr key={s.id} className={viewedId === s.id ? "bg-blue-50/50" : "hover:bg-slate-50"}>
                  <td className="p-3.5 font-mono font-bold text-slate-900">#{s.id}</td>
                  <td className="space-x-2">
                    <span className="font-mono text-slate-700">{s.mode}</span>
                    {s.mode !== "passive_live" ? <ProvenanceTag kind="synthetic" /> : <ProvenanceTag kind="direct" />}
                  </td>
                  <td><StatusPill status={tone} label={s.cancel_requested && st === "running" ? "Cancelling" : st} /></td>
                  <td className="font-mono text-slate-500">{s.started_at ? String(s.started_at).slice(0, 19).replace("T", " ") : "—"}</td>
                  <td className="font-mono text-slate-700">
                    {s.stats?.assets_discovered ?? "—"} assets · risk {s.stats?.total_risk ?? "—"}
                  </td>
                  <td className="space-x-1.5 whitespace-nowrap">
                    <button
                      onClick={() => { setSelectedId(s.id); onSelectScanId(s.id); }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 font-semibold text-[11px]"
                    >
                      <Eye className="w-3 h-3" /> Timeline
                    </button>
                    {st === "completed" && (
                      <button
                        onClick={() => onOpenResults(s.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-blue-50 border border-blue-200 hover:bg-blue-100 text-blue-800 font-semibold text-[11px]"
                      >
                        <FileBarChart2 className="w-3 h-3" /> 12-Section Results
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
    </div>
  );
}
