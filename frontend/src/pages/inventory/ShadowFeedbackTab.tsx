import React, { useEffect, useState } from "react";
import { RefreshCw, CheckCircle2, ShieldAlert, AlertCircle, HelpCircle } from "lucide-react";
import { api } from "../../api/client";
import { ConfidenceBadge, EnvBadge } from "../../components/Badges";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

interface DraftFeedback {
  corrected_label: string;
  reason: string;
  note: string;
}

export function ShadowFeedbackTab({
  assets,
  isHistorical,
  onInspect,
  onRefresh
}: {
  assets: any[];
  isHistorical: boolean;
  onInspect: (t: EvidenceTarget) => void;
  onRefresh: () => void;
}) {
  const [feedbackData, setFeedbackData] = useState<{ items: any[]; total: number }>({ items: [], total: 0 });
  const [modelState, setModelState] = useState<{ active: any; versions: any[]; readiness?: any }>({
    active: null,
    versions: [],
    readiness: null
  });
  const [drafts, setDrafts] = useState<Record<number, DraftFeedback>>({});
  const [filterDecision, setFilterDecision] = useState<string>("");
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [loadingMeta, setLoadingMeta] = useState(false);
  const [busyAssetId, setBusyAssetId] = useState<number | null>(null);
  const [busyReviewId, setBusyReviewId] = useState<number | null>(null);
  const [retraining, setRetraining] = useState(false);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [validationErr, setValidationErr] = useState<Record<number, string>>({});

  const shadowAssets = assets.filter((a) => a.is_shadow || a.analyst_label);

  const loadAttributionMeta = async () => {
    setLoadingMeta(true);
    try {
      const [fb, ms] = await Promise.all([
        api.getFeedback({
          decision: filterDecision || undefined,
          status: filterStatus || undefined,
          limit: 50,
          offset: 0
        }),
        api.getAttributionModels()
      ]);
      setFeedbackData({ items: fb.items || [], total: fb.total || 0 });
      setModelState({
        active: ms.active || null,
        versions: ms.versions || [],
        readiness: ms.readiness || null
      });
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load attribution feedback and model metadata.");
    } finally {
      setLoadingMeta(false);
    }
  };

  useEffect(() => {
    loadAttributionMeta();
  }, [assets, filterDecision, filterStatus]);

  const getDraft = (assetId: number): DraftFeedback =>
    drafts[assetId] || { corrected_label: "", reason: "", note: "" };

  const updateDraft = (assetId: number, patch: Partial<DraftFeedback>) => {
    setDrafts((prev) => ({ ...prev, [assetId]: { ...getDraft(assetId), ...patch } }));
    setValidationErr((prev) => ({ ...prev, [assetId]: "" }));
  };

  const handleFeedback = async (assetId: number, label: "confirmed" | "rejected" | "uncertain") => {
    const draft = getDraft(assetId);
    if (label === "rejected" && !draft.reason.trim() && !draft.note.trim()) {
      setValidationErr((prev) => ({
        ...prev,
        [assetId]: "Please provide a correction reason or analyst note when rejecting an attribution."
      }));
      return;
    }

    setBusyAssetId(assetId);
    setSuccessMsg(null);
    setErrorMsg(null);
    try {
      const res = await api.submitFeedback({
        asset_id: assetId,
        label,
        corrected_label: draft.corrected_label.trim(),
        reason: draft.reason.trim(),
        note: draft.note.trim(),
        reviewer: "analyst",
        status: "pending_review"
      });
      setSuccessMsg(
        `Submitted '${res.label}' feedback for ${res.fqdn} (status: ${res.status}, Audit #${res.audit_log_id}). Approve it below to include in training.`
      );
      setDrafts((prev) => ({ ...prev, [assetId]: { corrected_label: "", reason: "", note: "" } }));
      await loadAttributionMeta();
      onRefresh();
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to submit feedback.");
    } finally {
      setBusyAssetId(null);
    }
  };

  const handleReview = async (feedbackId: number, nextStatus: "approved" | "rejected_review") => {
    setBusyReviewId(feedbackId);
    setSuccessMsg(null);
    setErrorMsg(null);
    try {
      const res = await api.reviewFeedback(feedbackId, nextStatus, "lead-analyst");
      setSuccessMsg(`Feedback #${res.id} (${res.fqdn}) marked '${res.status}' (Audit #${res.audit_log_id}).`);
      await loadAttributionMeta();
      onRefresh();
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to update feedback review status.");
    } finally {
      setBusyReviewId(null);
    }
  };

  const handleRetrain = async () => {
    setRetraining(true);
    setSuccessMsg(null);
    setErrorMsg(null);
    try {
      const res = await api.retrainAttribution({ reviewer: "lead-analyst" });
      if (res.promotion_status === "promoted") {
        setSuccessMsg(
          `Promoted model ${res.version_tag} (dataset ${res.dataset_version}, F1=${res.metrics?.f1 ?? "-"}, ECE=${res.metrics?.ece ?? "-"}, Audit #${res.audit_log_id}).`
        );
      } else {
        setErrorMsg(`Candidate ${res.version_tag} was REJECTED and previous model preserved: ${res.rejection_reason}`);
      }
      await loadAttributionMeta();
      onRefresh();
    } catch (err: any) {
      setErrorMsg(err?.message || "Retraining request failed.");
    } finally {
      setRetraining(false);
    }
  };

  const readiness = modelState.readiness;

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <ShieldAlert className="w-4 h-4 text-blue-600" />
            <span className="font-semibold text-slate-900">Active Attribution Model:</span>
            <span data-testid="active-model-version" className="font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-blue-700 border border-cyan-500/30">
              {modelState.active ? modelState.active.version_tag : "synthetic-baseline"}
            </span>
            {modelState.active && (
              <span className="font-mono text-slate-500">
                F1={modelState.active.metrics?.f1} · ECE={modelState.active.metrics?.ece} · Approved Feedback={modelState.active.feedback_row_count}
              </span>
            )}
          </div>
          <p data-testid="retraining-readiness" className="text-[11px] text-slate-500">
            {loadingMeta
              ? "Loading feedback history and retraining status..."
              : readiness?.message ||
                "Raw feedback is staged as pending_review; only explicitly approved confirmed/rejected labels enter StratifiedGroupKFold retraining."}
          </p>
        </div>
        <button
          disabled={retraining || isHistorical || (readiness !== null && readiness !== undefined && !readiness.ready)}
          onClick={handleRetrain}
          aria-label="Retrain Attribution Model"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-xs font-semibold shrink-0"
          title={isHistorical ? "Switch to Latest Scan to retrain" : readiness?.message || "Retrain using approved feedback"}
        >
          <RefreshCw className={`w-3.5 h-3.5 ${retraining ? "animate-spin" : ""}`} />
          {retraining ? "Retraining..." : "Retrain Attribution Model"}
        </button>
      </div>

      {successMsg && (
        <div role="status" className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" />
          <span>{successMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-rose-200 text-xs text-rose-900 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-700" />
          <span>{errorMsg}</span>
        </div>
      )}

      {shadowAssets.length === 0 ? (
        <div data-testid="empty-shadow-state" className="p-6 rounded-xl bg-white shadow-sm border border-slate-200 text-xs text-slate-500 text-center">
          No shadow or analyst-reviewed assets found in this scan.
        </div>
      ) : (
        shadowAssets.map((a) => {
          const draft = getDraft(a.id);
          const predictedLabel = a.is_shadow ? "owned_shadow" : a.in_inventory ? "owned_inventory" : "unattributed";
          return (
            <div key={a.id} className="p-4 rounded-xl bg-white shadow-sm border border-pink-500/30 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-bold text-rose-700">{a.fqdn}</span>
                  <EnvBadge env={a.env} />
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono">
                    Predicted: {predictedLabel}
                  </span>
                  <span className="text-xs text-slate-500">
                    Confidence: <ConfidenceBadge value={a.attribution_score} />
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    Model: {a.attribution_model_version || "synthetic-baseline"}
                  </span>
                  {a.analyst_label && (
                    <span className="text-xs px-2 py-0.5 rounded font-medium bg-emerald-500/20 text-emerald-700">
                      Analyst: {a.analyst_label}
                    </span>
                  )}
                </div>
                <button
                  onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn, extra: { attribution_top3: a.attribution_expl, model_version: a.attribution_model_version } })}
                  className="text-xs text-blue-600 hover:underline"
                >
                  Inspect Evidence
                </button>
              </div>

              <div className="flex flex-wrap gap-2">
                {(a.attribution_expl || []).map((e: any) => (
                  <span key={e.feature} className="text-xs font-mono px-2 py-1 rounded bg-slate-50 border border-slate-200 text-blue-700">
                    {e.feature} (+{e.contribution})
                  </span>
                ))}
              </div>

              <div className="grid sm:grid-cols-3 gap-2">
                <input
                  type="text"
                  aria-label={`Corrected label for ${a.fqdn}`}
                  disabled={isHistorical || busyAssetId === a.id}
                  value={draft.corrected_label}
                  onChange={(e) => updateDraft(a.id, { corrected_label: e.target.value })}
                  placeholder="Corrected label (e.g., owned_partner, decoy)"
                  className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 text-xs text-slate-800 placeholder-slate-500"
                />
                <input
                  type="text"
                  aria-label={`Correction reason for ${a.fqdn}`}
                  disabled={isHistorical || busyAssetId === a.id}
                  value={draft.reason}
                  onChange={(e) => updateDraft(a.id, { reason: e.target.value })}
                  placeholder="Reason (required on reject)"
                  className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 text-xs text-slate-800 placeholder-slate-500"
                />
                <input
                  type="text"
                  aria-label={`Analyst notes for ${a.fqdn}`}
                  disabled={isHistorical || busyAssetId === a.id}
                  value={draft.note}
                  onChange={(e) => updateDraft(a.id, { note: e.target.value })}
                  placeholder="Analyst notes"
                  className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 text-xs text-slate-800 placeholder-slate-500"
                />
              </div>

              {validationErr[a.id] && (
                <p role="alert" className="text-xs text-amber-800">{validationErr[a.id]}</p>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  disabled={isHistorical || busyAssetId === a.id}
                  onClick={() => handleFeedback(a.id, "confirmed")}
                  className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold"
                >
                  {busyAssetId === a.id ? "Submitting..." : "Confirm Attribution"}
                </button>
                <button
                  disabled={isHistorical || busyAssetId === a.id}
                  onClick={() => handleFeedback(a.id, "rejected")}
                  className="px-3 py-1.5 rounded bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs font-semibold"
                >
                  Reject Attribution
                </button>
                <button
                  disabled={isHistorical || busyAssetId === a.id}
                  onClick={() => handleFeedback(a.id, "uncertain")}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-100 hover:bg-slate-200 disabled:opacity-50 text-xs"
                >
                  <HelpCircle className="w-3.5 h-3.5 text-amber-800" />
                  Mark Uncertain
                </button>
              </div>
            </div>
          );
        })
      )}

      <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-xs font-semibold text-slate-800">
            Feedback History & Training Approval Gate ({feedbackData.total})
          </h4>
          <div className="flex gap-2 text-xs">
            <select
              aria-label="Filter feedback by decision"
              value={filterDecision}
              onChange={(e) => setFilterDecision(e.target.value)}
              className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs"
            >
              <option value="">All Decisions</option>
              <option value="confirmed">Confirmed</option>
              <option value="rejected">Rejected</option>
              <option value="uncertain">Uncertain</option>
            </select>
            <select
              aria-label="Filter feedback by status"
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs"
            >
              <option value="">All Statuses</option>
              <option value="pending_review">Pending Review</option>
              <option value="approved">Approved</option>
              <option value="rejected_review">Excluded</option>
              <option value="superseded">Superseded</option>
            </select>
          </div>
        </div>

        {feedbackData.items.length === 0 ? (
          <p className="text-xs text-slate-500">No feedback records match the current filter.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-2">Asset</th>
                  <th>Original</th>
                  <th>Decision / Correction</th>
                  <th>Status</th>
                  <th>Reason / Note</th>
                  <th>Audit</th>
                  <th>Review Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {feedbackData.items.map((fb) => (
                  <tr key={fb.id}>
                    <td className="py-2 font-mono text-blue-700">{fb.entity_key}</td>
                    <td className="font-mono text-slate-500">
                      {fb.original_prediction || "-"} ({Math.round((fb.original_confidence || 0) * 100)}%)
                    </td>
                    <td>
                      <span className="font-semibold">{fb.label}</span>
                      {fb.corrected_label && <span className="ml-1 font-mono text-amber-800">→ {fb.corrected_label}</span>}
                    </td>
                    <td>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${fb.status === "approved" ? "bg-emerald-500/20 text-emerald-700" : fb.status === "pending_review" ? "bg-amber-500/20 text-amber-800" : "bg-slate-100 text-slate-500"}`}>
                        {fb.status}
                      </span>
                    </td>
                    <td className="text-slate-500">{[fb.reason, fb.note].filter(Boolean).join(" · ") || "-"}</td>
                    <td className="font-mono text-slate-500">#{fb.audit_log_id ?? "-"}</td>
                    <td>
                      {fb.status === "pending_review" && !isHistorical ? (
                        <div className="flex gap-1.5">
                          <button disabled={busyReviewId === fb.id} onClick={() => handleReview(fb.id, "approved")} className="px-2 py-0.5 rounded bg-emerald-600 text-white hover:bg-emerald-500 text-[11px]">Approve</button>
                          <button disabled={busyReviewId === fb.id} onClick={() => handleReview(fb.id, "rejected_review")} className="px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">Exclude</button>
                        </div>
                      ) : (
                        <span className="text-slate-500">{fb.reviewed_by || "-"}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {modelState.versions.length > 0 && (
        <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
          <h4 className="text-xs font-semibold text-slate-800">Attribution Model Version History</h4>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-2">Version</th>
                  <th>Dataset</th>
                  <th>Status</th>
                  <th>F1 / ECE</th>
                  <th>Feedback Rows</th>
                  <th>Audit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {modelState.versions.map((mv) => (
                  <tr key={mv.id}>
                    <td className="py-2 font-mono text-blue-700">
                      {mv.version_tag}{" "}
                      {mv.is_active && <span className="ml-1 px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-700 text-[10px]">ACTIVE</span>}
                    </td>
                    <td className="font-mono text-slate-500">{mv.dataset_version || "-"}</td>
                    <td>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${mv.promotion_status === "promoted" ? "bg-emerald-500/20 text-emerald-700" : "bg-red-500/20 text-rose-800"}`}>
                        {mv.promotion_status}
                      </span>
                      {mv.rejection_reason && <span className="ml-2 text-rose-800">{mv.rejection_reason}</span>}
                    </td>
                    <td className="font-mono">{mv.metrics?.f1 ?? "-"} / {mv.metrics?.ece ?? "-"}</td>
                    <td className="font-mono">{mv.feedback_row_count}</td>
                    <td className="font-mono text-slate-500">#{mv.audit_log_id ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
