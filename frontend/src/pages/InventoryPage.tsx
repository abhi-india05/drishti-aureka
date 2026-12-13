import React, { useEffect, useState } from "react";
import { RefreshCw, CheckCircle2, ShieldAlert, AlertCircle, HelpCircle } from "lucide-react";
import { api } from "../api/client";
import { ConfidenceBadge, EnvBadge } from "../components/Badges";
import { EvidenceTarget } from "../components/EvidenceDrawer";

interface DraftFeedback {
  corrected_label: string;
  reason: string;
  note: string;
}

export function InventoryPage({
  assets,
  apis,
  thirdParties,
  infrastructure = [],
  scanId,
  isHistorical = false,
  initialTab = "assets",
  onInspect,
  onRefresh
}: {
  assets: any[];
  apis: any[];
  thirdParties: any[];
  infrastructure?: any[];
  scanId?: number;
  isHistorical?: boolean;
  initialTab?: "assets" | "shadow" | "apis" | "infra" | "vendors";
  onInspect: (t: EvidenceTarget) => void;
  onRefresh: () => void;
}) {
  const [tab, setTab] = useState<"assets" | "shadow" | "apis" | "infra" | "vendors">(initialTab);
  const [blast, setBlast] = useState<any>(null);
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
  const [apiSortBy, setApiSortBy] = useState<"risk_score" | "auth_type" | "env" | "api_type" | "documented" | "confidence">("risk_score");
  const [apiSortDir, setApiSortDir] = useState<"asc" | "desc">("desc");
  const [apiFilterEnv, setApiFilterEnv] = useState<string>("");
  const [apiFilterAuth, setApiFilterAuth] = useState<string>("");
  const [apiFilterType, setApiFilterType] = useState<string>("");
  const [apiFilterDoc, setApiFilterDoc] = useState<string>("");

  const toggleApiSort = (field: "risk_score" | "auth_type" | "env" | "api_type" | "documented" | "confidence") => {
    if (apiSortBy === field) {
      setApiSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setApiSortBy(field);
      setApiSortDir(field === "risk_score" || field === "confidence" ? "desc" : "asc");
    }
  };

  const apiEnvs = Array.from(new Set(apis.map((a) => a.env).filter(Boolean))).sort();
  const apiAuths = Array.from(new Set(apis.map((a) => a.auth_type).filter(Boolean))).sort();
  const apiTypes = Array.from(new Set(apis.map((a) => a.api_type).filter(Boolean))).sort();

  const visibleApis = [...apis]
    .filter((x) => {
      if (apiFilterEnv && String(x.env).toLowerCase() !== apiFilterEnv.toLowerCase()) return false;
      if (apiFilterAuth && String(x.auth_type).toLowerCase() !== apiFilterAuth.toLowerCase()) return false;
      if (apiFilterType && String(x.api_type).toLowerCase() !== apiFilterType.toLowerCase()) return false;
      if (apiFilterDoc === "documented" && !x.documented) return false;
      if (apiFilterDoc === "undocumented" && x.documented) return false;
      return true;
    })
    .sort((a, b) => {
      let cmp = 0;
      if (apiSortBy === "risk_score") cmp = Number(a.risk_score || 0) - Number(b.risk_score || 0);
      else if (apiSortBy === "confidence") cmp = Number(a.confidence || 0) - Number(b.confidence || 0);
      else if (apiSortBy === "documented") cmp = (a.documented ? 1 : 0) - (b.documented ? 1 : 0);
      else cmp = String(a[apiSortBy] || "").toLowerCase().localeCompare(String(b[apiSortBy] || "").toLowerCase());
      if (cmp !== 0) return apiSortDir === "desc" ? -cmp : cmp;
      // Stable deterministic secondary tie-breaker matching GET /apis: (-risk_score, id)
      const riskTie = Number(b.risk_score || 0) - Number(a.risk_score || 0);
      if (riskTie !== 0) return riskTie;
      return Number(a.id || 0) - Number(b.id || 0);
    });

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
    if (tab === "shadow") {
      loadAttributionMeta();
    }
  }, [tab, assets, filterDecision, filterStatus]);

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
      setSuccessMsg(
        `Feedback #${res.id} (${res.fqdn}) marked '${res.status}' (Audit #${res.audit_log_id}).`
      );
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
        setErrorMsg(
          `Candidate ${res.version_tag} was REJECTED and previous model preserved: ${res.rejection_reason}`
        );
      }
      await loadAttributionMeta();
      onRefresh();
    } catch (err: any) {
      setErrorMsg(err?.message || "Retraining request failed.");
    } finally {
      setRetraining(false);
    }
  };

  const handleBlast = async (vendorId: number, vendorName: string) => {
    const res = await api.getBlastRadius(vendorId, scanId);
    setBlast({ ...res, vendorName });
  };

  const readiness = modelState.readiness;

  return (
    <div className="space-y-4">
      <div className="flex gap-2 border-b border-slate-800 pb-3" role="tablist">
        {[
          ["assets", `All Assets (${assets.length})`],
          ["shadow", `Shadow & Attribution (${shadowAssets.length})`],
          ["apis", `API Inventory (${apis.length})`],
          ["infra", `Infrastructure (${infrastructure.length || assets.length})`],
          ["vendors", `Third-Party Vendors (${thirdParties.length})`]
        ].map(([k, label]) => (
          <button
            key={k}
            role="tab"
            aria-selected={tab === k}
            onClick={() => setTab(k as any)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400 hover:text-slate-200"}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "assets" && (
        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">FQDN</th>
                <th>IP / Cloud</th>
                <th>Environment</th>
                <th>Attribution</th>
                <th>Model</th>
                <th>Banking Journeys</th>
                <th>Ports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {assets.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn, extra: { cert: a.cert_info, infra: a.infra_info, attribution_top3: a.attribution_expl, model_version: a.attribution_model_version } })}
                  className="hover:bg-slate-800/50 cursor-pointer"
                >
                  <td className="p-3 font-mono text-cyan-300">
                    {a.fqdn} {a.is_shadow && <span className="ml-1 px-1.5 py-0.5 text-[10px] rounded bg-pink-500/20 text-pink-300">SHADOW</span>}
                  </td>
                  <td className="font-mono text-slate-300">{a.ip || a.infra_info?.cloud || "CNAME"}</td>
                  <td><EnvBadge env={a.env} /></td>
                  <td><ConfidenceBadge value={a.attribution_score} /></td>
                  <td className="font-mono text-[11px] text-slate-400">{a.attribution_model_version || "synthetic-baseline"}</td>
                  <td className="text-slate-300">{(a.journeys || []).join(", ")}</td>
                  <td className="font-mono text-slate-400">{(a.ports || []).map((p: any) => p.port).join(", ") || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "shadow" && (
        <div className="space-y-4">
          {/* Active Attribution Model, Readiness & Retrain Controls */}
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <ShieldAlert className="w-4 h-4 text-cyan-400" />
                <span className="font-semibold text-slate-100">Active Attribution Model:</span>
                <span data-testid="active-model-version" className="font-mono px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                  {modelState.active ? modelState.active.version_tag : "synthetic-baseline"}
                </span>
                {modelState.active && (
                  <span className="font-mono text-slate-400">
                    F1={modelState.active.metrics?.f1} · ECE={modelState.active.metrics?.ece} · Approved Feedback={modelState.active.feedback_row_count}
                  </span>
                )}
              </div>
              <p data-testid="retraining-readiness" className="text-[11px] text-slate-400">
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
            <div role="status" className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span>{successMsg}</span>
            </div>
          )}

          {errorMsg && (
            <div role="alert" className="p-3 rounded-lg bg-red-950/50 border border-red-500/40 text-xs text-red-200 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
              <span>{errorMsg}</span>
            </div>
          )}

          {shadowAssets.length === 0 ? (
            <div data-testid="empty-shadow-state" className="p-6 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-400 text-center">
              No shadow or analyst-reviewed assets found in this scan.
            </div>
          ) : (
            shadowAssets.map((a) => {
              const draft = getDraft(a.id);
              const predictedLabel = a.is_shadow ? "owned_shadow" : a.in_inventory ? "owned_inventory" : "unattributed";
              return (
                <div key={a.id} className="p-4 rounded-xl bg-slate-900 border border-pink-500/30 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-pink-300">{a.fqdn}</span>
                      <EnvBadge env={a.env} />
                      <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                        Predicted: {predictedLabel}
                      </span>
                      <span className="text-xs text-slate-400">
                        Confidence: <ConfidenceBadge value={a.attribution_score} />
                      </span>
                      <span className="text-[11px] font-mono text-slate-500">
                        Model: {a.attribution_model_version || "synthetic-baseline"}
                      </span>
                      {a.analyst_label && (
                        <span className="text-xs px-2 py-0.5 rounded font-medium bg-emerald-500/20 text-emerald-300">
                          Analyst: {a.analyst_label}
                        </span>
                      )}
                    </div>
                    <button
                      onClick={() => onInspect({ subjectType: "asset", subjectId: a.id, title: a.fqdn, extra: { attribution_top3: a.attribution_expl, model_version: a.attribution_model_version } })}
                      className="text-xs text-cyan-400 hover:underline"
                    >
                      Inspect Evidence
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {(a.attribution_expl || []).map((e: any) => (
                      <span key={e.feature} className="text-xs font-mono px-2 py-1 rounded bg-slate-950 border border-slate-800 text-cyan-300">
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
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500"
                    />
                    <input
                      type="text"
                      aria-label={`Correction reason for ${a.fqdn}`}
                      disabled={isHistorical || busyAssetId === a.id}
                      value={draft.reason}
                      onChange={(e) => updateDraft(a.id, { reason: e.target.value })}
                      placeholder="Reason (required on reject)"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500"
                    />
                    <input
                      type="text"
                      aria-label={`Analyst notes for ${a.fqdn}`}
                      disabled={isHistorical || busyAssetId === a.id}
                      value={draft.note}
                      onChange={(e) => updateDraft(a.id, { note: e.target.value })}
                      placeholder="Analyst notes"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500"
                    />
                  </div>

                  {validationErr[a.id] && (
                    <p role="alert" className="text-xs text-amber-300">
                      {validationErr[a.id]}
                    </p>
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
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-xs"
                    >
                      <HelpCircle className="w-3.5 h-3.5 text-amber-300" />
                      Mark Uncertain
                    </button>
                  </div>
                </div>
              );
            })
          )}

          {/* Persisted Feedback History + Review Gate */}
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-slate-200">
                Feedback History & Training Approval Gate ({feedbackData.total})
              </h4>
              <div className="flex gap-2 text-xs">
                <select
                  aria-label="Filter feedback by decision"
                  value={filterDecision}
                  onChange={(e) => setFilterDecision(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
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
                  className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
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
              <p className="text-xs text-slate-400">No feedback records match the current filter.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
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
                  <tbody className="divide-y divide-slate-800/60">
                    {feedbackData.items.map((fb) => (
                      <tr key={fb.id}>
                        <td className="py-2 font-mono text-cyan-300">{fb.entity_key}</td>
                        <td className="font-mono text-slate-400">
                          {fb.original_prediction || "-"} ({Math.round((fb.original_confidence || 0) * 100)}%)
                        </td>
                        <td>
                          <span className="font-semibold">{fb.label}</span>
                          {fb.corrected_label && (
                            <span className="ml-1 font-mono text-amber-300">→ {fb.corrected_label}</span>
                          )}
                        </td>
                        <td>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${fb.status === "approved" ? "bg-emerald-500/20 text-emerald-300" : fb.status === "pending_review" ? "bg-amber-500/20 text-amber-300" : "bg-slate-800 text-slate-400"}`}>
                            {fb.status}
                          </span>
                        </td>
                        <td className="text-slate-400">{[fb.reason, fb.note].filter(Boolean).join(" · ") || "-"}</td>
                        <td className="font-mono text-slate-400">#{fb.audit_log_id ?? "-"}</td>
                        <td>
                          {fb.status === "pending_review" && !isHistorical ? (
                            <div className="flex gap-1.5">
                              <button
                                disabled={busyReviewId === fb.id}
                                onClick={() => handleReview(fb.id, "approved")}
                                className="px-2 py-0.5 rounded bg-emerald-600/80 hover:bg-emerald-500 text-[11px]"
                              >
                                Approve
                              </button>
                              <button
                                disabled={busyReviewId === fb.id}
                                onClick={() => handleReview(fb.id, "rejected_review")}
                                className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[11px]"
                              >
                                Exclude
                              </button>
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

          {/* Model Version & Promotion History */}
          {modelState.versions.length > 0 && (
            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
              <h4 className="text-xs font-semibold text-slate-200">Attribution Model Version History</h4>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2">Version</th>
                      <th>Dataset</th>
                      <th>Status</th>
                      <th>F1 / ECE</th>
                      <th>Feedback Rows</th>
                      <th>Audit</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {modelState.versions.map((mv) => (
                      <tr key={mv.id}>
                        <td className="py-2 font-mono text-cyan-300">
                          {mv.version_tag} {mv.is_active && <span className="ml-1 px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px]">ACTIVE</span>}
                        </td>
                        <td className="font-mono text-slate-400">{mv.dataset_version || "-"}</td>
                        <td>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${mv.promotion_status === "promoted" ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/20 text-red-300"}`}>
                            {mv.promotion_status}
                          </span>
                          {mv.rejection_reason && <span className="ml-2 text-red-300">{mv.rejection_reason}</span>}
                        </td>
                        <td className="font-mono">{mv.metrics?.f1 ?? "-"} / {mv.metrics?.ece ?? "-"}</td>
                        <td className="font-mono">{mv.feedback_row_count}</td>
                        <td className="font-mono text-slate-400">#{mv.audit_log_id ?? "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "apis" && (
        <div className="space-y-3">
          {/* API Risk Filter & Sort Toolbar (FR-2.6) */}
          <div className="p-3 rounded-xl bg-slate-900 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter APIs by environment"
                value={apiFilterEnv}
                onChange={(e) => setApiFilterEnv(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
              >
                <option value="">All Environments</option>
                {apiEnvs.map((env) => (
                  <option key={env} value={env}>{env}</option>
                ))}
              </select>
              <select
                aria-label="Filter APIs by authentication"
                value={apiFilterAuth}
                onChange={(e) => setApiFilterAuth(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
              >
                <option value="">All Auth Types</option>
                {apiAuths.map((auth) => (
                  <option key={auth} value={auth}>{auth}</option>
                ))}
              </select>
              <select
                aria-label="Filter APIs by type"
                value={apiFilterType}
                onChange={(e) => setApiFilterType(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
              >
                <option value="">All API Types</option>
                {apiTypes.map((tp) => (
                  <option key={tp} value={tp}>{tp}</option>
                ))}
              </select>
              <select
                aria-label="Filter APIs by documentation"
                value={apiFilterDoc}
                onChange={(e) => setApiFilterDoc(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs"
              >
                <option value="">All Docs Status</option>
                <option value="documented">Documented</option>
                <option value="undocumented">Undocumented</option>
              </select>
              {(apiFilterEnv || apiFilterAuth || apiFilterType || apiFilterDoc) && (
                <button
                  onClick={() => {
                    setApiFilterEnv("");
                    setApiFilterAuth("");
                    setApiFilterType("");
                    setApiFilterDoc("");
                  }}
                  className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                >
                  Reset
                </button>
              )}
            </div>
            <span className="text-slate-400 font-mono">
              Showing {visibleApis.length} of {apis.length} APIs · Sorted by {apiSortBy} ({apiSortDir})
            </span>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            {visibleApis.length === 0 ? (
              <div data-testid="empty-apis-state" className="p-6 text-center text-xs text-slate-400">
                No APIs match the selected filters.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="p-3">Asset</th>
                    <th>
                      <button onClick={() => toggleApiSort("env")} className="hover:text-cyan-300 font-semibold">
                        Environment {apiSortBy === "env" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                    <th>
                      <button onClick={() => toggleApiSort("api_type")} className="hover:text-cyan-300 font-semibold">
                        Type {apiSortBy === "api_type" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                    <th>Endpoint URL</th>
                    <th>
                      <button onClick={() => toggleApiSort("auth_type")} className="hover:text-cyan-300 font-semibold">
                        Auth {apiSortBy === "auth_type" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                    <th>
                      <button onClick={() => toggleApiSort("documented")} className="hover:text-cyan-300 font-semibold">
                        Status {apiSortBy === "documented" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                    <th>
                      <button onClick={() => toggleApiSort("risk_score")} className="hover:text-cyan-300 font-semibold">
                        Risk {apiSortBy === "risk_score" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                    <th>
                      <button onClick={() => toggleApiSort("confidence")} className="hover:text-cyan-300 font-semibold">
                        Confidence {apiSortBy === "confidence" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {visibleApis.map((x) => (
                    <tr
                      key={x.id}
                      onClick={() => onInspect({ subjectType: "api", subjectId: x.id, title: `${x.api_type} ${x.base_url}`, extra: { asset: x.asset, env: x.env, auth_type: x.auth_type, risk_score: x.risk_score, endpoints: x.endpoints, docs: x.docs_url } })}
                      className="hover:bg-slate-800/50 cursor-pointer"
                    >
                      <td className="p-3 font-mono text-slate-300">{x.asset || "-"}</td>
                      <td><EnvBadge env={x.env || "Unknown"} /></td>
                      <td className="font-semibold text-amber-300">{x.api_type}</td>
                      <td className="font-mono text-cyan-300">{x.base_url}</td>
                      <td className="font-mono">{x.auth_type}</td>
                      <td>
                        {x.documented ? (
                          <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">Documented</span>
                        ) : (
                          <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-semibold">Undocumented</span>
                        )}
                      </td>
                      <td className="font-mono font-bold text-red-300">{x.risk_score}</td>
                      <td><ConfidenceBadge value={x.confidence} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}


      {tab === "infra" && (
        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          {(infrastructure.length > 0 ? infrastructure : assets).length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-400">No infrastructure records available for this scan.</div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-3">Asset</th>
                  <th>IP</th>
                  <th>ASN / Org</th>
                  <th>Cloud / CDN / WAF</th>
                  <th>DNS Provider</th>
                  <th>Open Ports</th>
                  <th>TLS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(infrastructure.length > 0 ? infrastructure : assets).map((row: any) => {
                  const aid = row.asset_id ?? row.id;
                  const asn = row.asn ?? row.infra_info?.asn ?? "unknown";
                  const asOrg = row.as_org ?? row.infra_info?.as_org ?? "";
                  const cloud = row.cloud ?? row.infra_info?.cloud ?? "none";
                  const cdn = row.cdn_waf ?? row.infra_info?.cdn_waf ?? "none";
                  const dnsProv = row.dns_provider ?? row.infra_info?.dns_provider ?? "unknown";
                  const tls = row.tls ?? row.cert_info ?? {};
                  return (
                    <tr
                      key={aid}
                      onClick={() => onInspect({ subjectType: "asset", subjectId: aid, title: `Infrastructure: ${row.fqdn}`, extra: { ip: row.ip, asn, cloud, cdn_waf: cdn, tls } })}
                      className="hover:bg-slate-800/50 cursor-pointer"
                    >
                      <td className="p-3 font-mono text-cyan-300">{row.fqdn}</td>
                      <td className="font-mono text-slate-300">{row.ip || "CNAME"}</td>
                      <td className="font-mono text-slate-400">{asn}{asOrg ? ` (${asOrg})` : ""}</td>
                      <td className="text-slate-300">{cloud !== "none" ? cloud : cdn}</td>
                      <td className="text-slate-400">{dnsProv}</td>
                      <td className="font-mono text-slate-400">{(row.ports || []).map((p: any) => `${p.port}/${p.service}`).join(", ") || "-"}</td>
                      <td className="font-mono text-slate-400">
                        {tls.present ? `${tls.tls_version || "TLS"} (${tls.days_remaining ?? "?"}d)` : "-"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === "vendors" && (
        <div className="space-y-4">
          {blast && (
            <div className="p-4 rounded-xl bg-purple-950/40 border border-purple-500/40 text-xs space-y-2">
              <div className="flex justify-between">
                <h4 className="font-bold text-purple-200">Blast Radius Analysis: {blast.vendorName}</h4>
                <button onClick={() => setBlast(null)} className="text-slate-400 hover:text-white">Close</button>
              </div>
              <p><b>Affected Banking Journeys:</b> {blast.affected_journeys.join(", ") || "None"}</p>
              <p><b>Affected Assets:</b> {blast.affected_assets.map((a: any) => a.fqdn).join(", ")}</p>
              <p><b>Aggregate External Risk at Stake:</b> <span className="font-mono text-red-300">{blast.total_risk_at_stake}</span></p>
            </div>
          )}

          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-3">Vendor</th>
                  <th>Category</th>
                  <th>Risk Score</th>
                  <th>Dependencies</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {thirdParties.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-800/40">
                    <td className="p-3 font-semibold text-purple-300">{v.name}</td>
                    <td>{v.category}</td>
                    <td className="font-mono font-bold text-amber-300">{v.risk_score} / 100</td>
                    <td className="text-slate-300">
                      {v.dependencies.map((d: any) => (
                        <span
                          key={d.id}
                          onClick={() => onInspect({ subjectType: "dep", subjectId: d.id, title: `${v.name} (${d.kind}) on ${d.asset}` })}
                          className="inline-block mr-1.5 mb-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-800 cursor-pointer hover:border-cyan-500"
                        >
                          {d.asset} [{d.kind}{d.has_sri === false ? " · NO SRI" : ""}]
                        </span>
                      ))}
                    </td>
                    <td>
                      <button
                        onClick={() => handleBlast(v.id, v.name)}
                        className="px-2.5 py-1 rounded bg-purple-600/30 border border-purple-500/40 text-purple-200 hover:bg-purple-600/50"
                      >
                        Blast Radius
                      </button>
                    </td>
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
