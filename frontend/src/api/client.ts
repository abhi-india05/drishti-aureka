const API_BASE = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...opts
  });
  if (!res.ok) {
    let detail = await res.text();
    try {
      const parsed = JSON.parse(detail);
      if (parsed?.detail) detail = String(parsed.detail);
    } catch {
      // keep raw text
    }
    throw new Error(detail || `API error ${res.status}`);
  }
  return res.json();
}

export interface FeedbackSubmitPayload {
  asset_id: number;
  label: "confirmed" | "rejected" | "uncertain";
  corrected_label?: string;
  reason?: string;
  note?: string;
  reviewer?: string;
  status?: "pending_review" | "approved";
  scan_id?: number;
  finding_id?: number;
  observation_id?: number;
}

export const api = {
  listScans: () => req<any[]>("/scans"),
  triggerScan: (mode: string = "lab", fixtureExtraForgotten = false) =>
    req<any>("/scans", {
      method: "POST",
      body: JSON.stringify({ mode, fixture_extra_forgotten: fixtureExtraForgotten })
    }),
  getOverview: (scanId?: number) =>
    req<any>(scanId ? `/overview?scan_id=${scanId}` : "/overview"),
  getAssets: (scanId?: number) =>
    req<any[]>(scanId ? `/assets?scan_id=${scanId}` : "/assets"),
  submitFeedback: (payload: FeedbackSubmitPayload) =>
    req<any>("/feedback", {
      method: "POST",
      body: JSON.stringify(payload)
    }),
  reviewFeedback: (
    feedbackId: number,
    status: "approved" | "rejected_review",
    reviewer: string = "lead-analyst",
    note: string = ""
  ) =>
    req<any>(`/feedback/${feedbackId}/review`, {
      method: "PATCH",
      body: JSON.stringify({ status, reviewer, note })
    }),
  getFeedback: (params?: {
    asset_id?: number;
    decision?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.asset_id !== undefined) qs.set("asset_id", String(params.asset_id));
    if (params?.decision) qs.set("decision", params.decision);
    if (params?.status) qs.set("status", params.status);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number; limit: number; offset: number }>(`/feedback${suffix}`);
  },
  getAssetFeedback: (assetId: number) => req<any>(`/assets/${assetId}/feedback`),
  getAttributionModels: () => req<any>("/models/attribution"),
  retrainAttribution: (payload: { reviewer?: string; min_feedback_samples?: number } = {}) =>
    req<any>("/models/attribution/retrain", {
      method: "POST",
      body: JSON.stringify({ reviewer: payload.reviewer || "analyst", ...(payload.min_feedback_samples ? { min_feedback_samples: payload.min_feedback_samples } : {}) })
    }),
  getApis: (
    scanId?: number,
    opts?: {
      sort_by?: "risk_score" | "auth_type" | "env" | "api_type" | "documented" | "confidence";
      sort_dir?: "asc" | "desc";
      env?: string;
      auth_type?: string;
      api_type?: string;
      documented?: boolean;
    }
  ) => {
    const qs = new URLSearchParams();
    if (scanId !== undefined) qs.set("scan_id", String(scanId));
    if (opts?.sort_by) qs.set("sort_by", opts.sort_by);
    if (opts?.sort_dir) qs.set("sort_dir", opts.sort_dir);
    if (opts?.env) qs.set("env", opts.env);
    if (opts?.auth_type) qs.set("auth_type", opts.auth_type);
    if (opts?.api_type) qs.set("api_type", opts.api_type);
    if (opts?.documented !== undefined) qs.set("documented", String(opts.documented));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<any[]>(`/apis${suffix}`);
  },
  getChanges: (scanId?: number, entityType?: string) => {
    const qs = new URLSearchParams();
    if (scanId !== undefined) qs.set("scan_id", String(scanId));
    if (entityType) qs.set("entity_type", entityType);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<any[]>(`/changes${suffix}`);
  },
  getVulnerabilities: (scanId?: number) =>
    req<any[]>(scanId ? `/vulnerabilities?scan_id=${scanId}` : "/vulnerabilities"),
  getThirdParties: () => req<any[]>("/third-parties"),
  getBlastRadius: (vendorId: number) =>
    req<any>(`/third-parties/${vendorId}/blast-radius`),
  getGraph: (scanId?: number) =>
    req<any>(scanId ? `/graph?scan_id=${scanId}` : "/graph"),
  getEvidence: (subjectType: string, subjectId: number) =>
    req<any[]>(`/evidence/${subjectType}/${subjectId}`),
  getBench: () => req<any>("/bench"),
  getAudit: () => req<any>("/audit")
};
