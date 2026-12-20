import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Clock,
  AlertTriangle,
  XCircle,
  RefreshCw,
  MinusCircle,
  Square,
  ArrowRight,
  Info
} from "lucide-react";
import { api } from "../api/client";
import { StatusPill } from "./ui/Primitives";

const STALE_THRESHOLD_SEC = 30;

function formatElapsed(startIso?: string | null, endIso?: string | null, nowMs?: number): string {
  if (!startIso) return "—";
  const start = Date.parse(startIso);
  if (Number.isNaN(start)) return "—";
  const end = endIso ? Date.parse(endIso) : (nowMs ?? Date.now());
  const sec = Math.max(0, Math.floor((end - start) / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

export function ScanProgressPanel({
  scanId,
  canCancel = true,
  onCompleted,
  onOpenResults,
  onOpenFindings
}: {
  scanId: number;
  canCancel?: boolean;
  onCompleted?: (progress: any) => void;
  onOpenResults?: (scanId: number) => void;
  onOpenFindings?: () => void;
}) {
  const [progress, setProgress] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [cancellingReq, setCancellingReq] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [notifiedDone, setNotifiedDone] = useState<number | null>(null);

  const isActive =
    progress &&
    ["queued", "initialising", "running", "cancelling"].includes(String(progress.scan_status || "").toLowerCase());

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setInterval> | null = null;

    const poll = async () => {
      try {
        const res = await api.getScanProgress(scanId);
        if (!active) return;
        setProgress(res);
        setError(null);
        setLoading(false);
        const st = String(res.scan_status || "").toLowerCase();
        if (["completed", "failed", "cancelled"].includes(st)) {
          if (timer) clearInterval(timer);
          if (st === "completed" && notifiedDone !== scanId) {
            setNotifiedDone(scanId);
            onCompleted?.(res);
          }
        }
      } catch (err: any) {
        if (!active) return;
        setError(err?.message || "Unable to fetch scan progress.");
        setLoading(false);
      }
    };

    setLoading(true);
    poll();
    timer = setInterval(poll, 2000);
    return () => {
      active = false;
      if (timer) clearInterval(timer);
    };
  }, [scanId]);

  useEffect(() => {
    if (!isActive) return;
    const tick = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(tick);
  }, [isActive]);

  const handleCancel = async () => {
    if (cancellingReq) return;
    setCancellingReq(true);
    setError(null);
    try {
      await api.cancelScan(scanId);
      setConfirmCancel(false);
      const updated = await api.getScanProgress(scanId);
      setProgress(updated);
    } catch (err: any) {
      setError(err?.message || "Cancellation request failed.");
    } finally {
      setCancellingReq(false);
    }
  };

  if (loading && !progress) {
    return (
      <div role="status" className="p-6 rounded-xl bg-white border border-slate-200 flex items-center gap-2.5 text-xs text-slate-600 shadow-sm">
        <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
        <span>Loading real-time execution timeline for Scan #{scanId}...</span>
      </div>
    );
  }

  if (error && !progress) {
    return (
      <div role="alert" className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900">
        Unable to load progress for Scan #{scanId}: {error}
      </div>
    );
  }

  if (!progress) return null;

  const status = String(progress.scan_status || "unknown").toLowerCase();
  const stages: any[] = Array.isArray(progress.stages) ? progress.stages : [];
  const currentStageObj = stages.find((s) => s.id === progress.current_stage) || stages.find((s) => s.status === "running");
  const lastUpdateMs = progress.last_progress_update ? Date.parse(progress.last_progress_update) : NaN;
  const staleSec = !Number.isNaN(lastUpdateMs) ? Math.floor((nowMs - lastUpdateMs) / 1000) : 0;
  const isStale = Boolean(isActive && staleSec >= STALE_THRESHOLD_SEC);

  const pillMap: Record<string, { tone: "ok" | "running" | "warn" | "error" | "muted" | "info"; label: string }> = {
    queued: { tone: "info", label: "Queued" },
    initialising: { tone: "running", label: "Initialising" },
    running: { tone: "running", label: "Running" },
    cancelling: { tone: "warn", label: "Cancelling (Cooperative)" },
    cancelled: { tone: "muted", label: "Cancelled" },
    completed: { tone: "ok", label: "Completed" },
    failed: { tone: "error", label: "Failed" }
  };
  const pill = pillMap[status] || { tone: "muted", label: status };
  const inCtx = progress.input_context || {};

  return (
    <div data-testid="scan-progress-panel" className="space-y-4">
      {/* Obsidian Command Progress Header */}
      <div className="rounded-2xl bg-[#0B101D] text-white p-5 border border-slate-800 shadow-md space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-bold text-blue-400">SCAN #{progress.scan_id}</span>
              <StatusPill status={pill.tone} label={pill.label} />
              <span className="px-2 py-0.5 rounded bg-white/10 text-slate-200 font-mono text-[10px] uppercase">
                mode: {progress.mode}
              </span>
              {progress.mode !== "passive_live" && (
                <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono text-[10px]">
                  SYNTHETIC / LAB
                </span>
              )}
            </div>
            <h3 className="text-base font-bold text-white">
              {inCtx.organization || inCtx.scope_org || "Demo Bank Ltd"}
              {inCtx.root_domain ? ` · ${inCtx.root_domain}` : ""}
            </h3>
            <p className="text-xs text-slate-300" aria-live="polite">
              {status === "completed"
                ? `Completed ${progress.completed_stages} of ${progress.total_stages} stages cleanly.`
                : status === "cancelling"
                ? "Cancellation requested — waiting for owning worker to acknowledge cleanly at the next stage boundary."
                : currentStageObj
                ? `Stage ${currentStageObj.index}/${progress.total_stages}: ${currentStageObj.name} — ${currentStageObj.description}`
                : progress.error_details || "Monitoring backend execution status."}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isActive && canCancel && status !== "cancelling" && !confirmCancel && (
              <button
                onClick={() => setConfirmCancel(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-rose-200 hover:bg-rose-600/30 text-xs font-semibold"
              >
                <Square className="w-3 h-3" /> Cancel Scan
              </button>
            )}
            {status === "completed" && onOpenResults && (
              <button
                onClick={() => onOpenResults(progress.scan_id)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
              >
                Open 12-Section Results <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
            {status === "completed" && onOpenFindings && (
              <button
                onClick={onOpenFindings}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/15 text-slate-100 text-xs font-semibold"
              >
                View Findings
              </button>
            )}
          </div>
        </div>

        {/* Inline Cancel Confirmation */}
        {confirmCancel && (
          <div role="alertdialog" aria-label="Confirm cooperative scan cancellation" className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/40 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-rose-100">
              Confirm cooperative cancellation of Scan #{progress.scan_id}? Any active probe finishes before the worker halts cleanly.
            </span>
            <div className="flex items-center gap-2">
              <button onClick={() => setConfirmCancel(false)} className="px-2.5 py-1 rounded bg-white/10 hover:bg-white/20 text-slate-200">
                Keep Running
              </button>
              <button disabled={cancellingReq} onClick={handleCancel} className="px-3 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold disabled:opacity-50">
                {cancellingReq ? "Requesting..." : "Confirm Cancel"}
              </button>
            </div>
          </div>
        )}

        {/* Honest Progress Bar + Timing Telemetry */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between text-[11px] font-mono text-slate-300 tabular-nums">
            <span>
              Steps Completed: <b className="text-white">{progress.completed_stages}</b> / {progress.total_stages}
              {progress.progress_percentage !== null && progress.progress_percentage !== undefined
                ? ` (${progress.progress_percentage}%)`
                : " (percentage unavailable)"}
            </span>
            <span className="flex items-center gap-3">
              <span>Elapsed: <b className="text-white">{formatElapsed(progress.started_at, progress.finished_at, nowMs)}</b></span>
              {progress.last_progress_update && (
                <span className="text-slate-400">
                  Last update: {String(progress.last_progress_update).slice(11, 19)} UTC
                </span>
              )}
            </span>
          </div>
          <div
            role="progressbar"
            aria-valuenow={progress.progress_percentage ?? 0}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Overall scan completion"
            className="w-full h-2 rounded-full bg-slate-800 overflow-hidden"
          >
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                status === "failed"
                  ? "bg-rose-500"
                  : status === "cancelled" || status === "cancelling"
                  ? "bg-amber-400"
                  : status === "completed"
                  ? "bg-emerald-500"
                  : "bg-blue-500"
              }`}
              style={{ width: `${progress.progress_percentage ?? 0}%` }}
            />
          </div>
        </div>

        {/* Honest Stale-Update Indicator */}
        {isStale && (
          <div role="status" className="p-2.5 rounded-lg bg-amber-500/15 border border-amber-400/40 text-xs text-amber-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              No recent progress update ({staleSec}s since last backend heartbeat). Slow network or lab probes may still be executing; Drishti has not declared the scan failed.
            </span>
          </div>
        )}

        {error && (
          <div role="alert" className="p-2.5 rounded-lg bg-rose-500/20 border border-rose-400/40 text-xs text-rose-200">
            {error}
          </div>
        )}
      </div>

      {/* Legacy Scan Limitation Disclosure OR Real 14-Stage Step-by-Step Timeline */}
      {stages.length === 0 ? (
        <div className="p-4 rounded-xl bg-white border border-slate-200 text-xs text-slate-700 flex items-start gap-2.5 shadow-sm">
          <Info className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-slate-900">Stage-Level Timeline Unavailable for Legacy Scan</p>
            <p className="text-slate-600 mt-0.5">
              {progress.limitation_note ||
                "This earlier scan completed before per-stage progress telemetry was recorded. All persisted findings, observations, and metrics remain intact."}
            </p>
          </div>
        </div>
      ) : (
        <div className="rounded-2xl bg-white border border-slate-200 shadow-sm overflow-hidden">
          <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-600">
              Backend Execution Timeline ({stages.length} Stages · Mode: {progress.mode})
            </h4>
            <span className="text-[11px] font-mono text-slate-500">Live Backend State</span>
          </div>
          <ol className="divide-y divide-slate-100">
            {stages.map((st) => {
              const sStatus = String(st.status || "pending");
              const icon =
                sStatus === "completed" ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />
                ) : sStatus === "running" ? (
                  <RefreshCw className="w-4 h-4 text-blue-600 animate-spin shrink-0" aria-hidden="true" />
                ) : sStatus === "failed" ? (
                  <XCircle className="w-4 h-4 text-rose-600 shrink-0" aria-hidden="true" />
                ) : sStatus === "skipped" || sStatus === "cancelled" ? (
                  <MinusCircle className="w-4 h-4 text-amber-600 shrink-0" aria-hidden="true" />
                ) : (
                  <Clock className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
                );

              const badgeCls =
                sStatus === "completed"
                  ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                  : sStatus === "running"
                  ? "bg-blue-50 text-blue-800 border-blue-200"
                  : sStatus === "failed"
                  ? "bg-rose-50 text-rose-800 border-rose-200"
                  : sStatus === "skipped" || sStatus === "cancelled"
                  ? "bg-amber-50 text-amber-800 border-amber-200"
                  : "bg-slate-100 text-slate-600 border-slate-200";

              return (
                <li
                  key={st.id}
                  className={`px-5 py-3 flex flex-col sm:flex-row sm:items-start justify-between gap-2 ${
                    sStatus === "running" ? "bg-blue-50/40" : sStatus === "failed" ? "bg-rose-50/40" : ""
                  }`}
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <div className="mt-0.5">{icon}</div>
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-400">
                          {String(st.index).padStart(2, "0")}
                        </span>
                        <span className={`text-xs font-semibold ${sStatus === "pending" ? "text-slate-500" : "text-slate-900"}`}>
                          {st.name}
                        </span>
                        <span className={`px-2 py-0.2 rounded-full text-[10px] font-semibold border capitalize ${badgeCls}`}>
                          {sStatus}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-600">{st.description}</p>
                      {st.summary && <p className="text-[11px] font-medium text-slate-800">{st.summary}</p>}
                      {st.error && <p role="alert" className="text-[11px] font-medium text-rose-700">{st.error}</p>}
                    </div>
                  </div>
                  <div className="flex sm:flex-col items-end gap-1 shrink-0 font-mono text-[11px] text-slate-500 tabular-nums pl-7 sm:pl-0">
                    {st.duration_sec !== null && st.duration_sec !== undefined && <span>{st.duration_sec}s</span>}
                    {st.counts && Object.keys(st.counts).length > 0 && (
                      <div className="flex flex-wrap gap-1 justify-end">
                        {Object.entries(st.counts).map(([ck, cv]: any) => (
                          <span key={ck} className="px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] text-slate-700">
                            {ck.replace(/_/g, " ")}: <b>{String(cv)}</b>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </div>
  );
}
