const API_BASE = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";
const STORAGE_KEY = "drishti_api_token";

export class ApiError extends Error {
  status: number;
  suggestions: string[];
  errorCode?: string;
  constructor(status: number, message: string, suggestions: string[] = [], errorCode?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.suggestions = suggestions;
    this.errorCode = errorCode;
  }
}

export function getStoredApiToken(): string {
  try {
    return (typeof window !== "undefined" && window.localStorage?.getItem(STORAGE_KEY)) || import.meta.env.VITE_API_KEY || "";
  } catch {
    return import.meta.env.VITE_API_KEY || "";
  }
}

export function clearStoredApiToken(): void {
  setStoredApiToken("");
}

export function setStoredApiToken(token: string): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      if (token.trim()) window.localStorage.setItem(STORAGE_KEY, token.trim());
      else window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // ignore storage restriction
  }
}

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const token = getStoredApiToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(opts?.headers as Record<string, string> | undefined)
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers
  });
  if (!res.ok) {
    let detail = await res.text();
    let suggestions: string[] = [];
    let errorCode: string | undefined;
    try {
      const parsed = JSON.parse(detail);
      if (parsed?.detail && typeof parsed.detail === "object") {
        detail = String(parsed.detail.message || JSON.stringify(parsed.detail));
        if (Array.isArray(parsed.detail.suggestions)) {
          suggestions = parsed.detail.suggestions.map(String);
        }
        if (parsed.detail.error_code) errorCode = String(parsed.detail.error_code);
      } else if (parsed?.detail) {
        detail = String(parsed.detail);
      }
      if (!errorCode && parsed?.error_code) errorCode = String(parsed.error_code);
    } catch {
      // keep raw text
    }
    throw new ApiError(res.status, detail || `API error ${res.status}`, suggestions, errorCode);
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
  listScans: (opts?: { status?: string; order?: "asc" | "desc" }) => {
    const qs = new URLSearchParams();
    if (opts?.status) qs.set("status", opts.status);
    if (opts?.order) qs.set("order", opts.order);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<any[]>(`/scans${suffix}`);
  },
  getScan: (scanId: number) => req<any>(`/scans/${scanId}`),
  cancelScan: (scanId: number) =>
    req<any>(`/scans/${scanId}/cancel`, { method: "POST" }),
  triggerScan: (
    mode: string = "lab",
    fixtureExtraForgotten = false,
    wait = true,
    meta?: { organization?: string; root_domain?: string }
  ) =>
    req<any>("/scans", {
      method: "POST",
      body: JSON.stringify({
        mode,
        fixture_extra_forgotten: fixtureExtraForgotten,
        wait,
        ...(meta?.organization ? { organization: meta.organization } : {}),
        ...(meta?.root_domain ? { root_domain: meta.root_domain } : {}),
      })
    }),
  getScanProgress: (scanId: number) => req<any>(`/scans/${scanId}/progress`),
  getAuthMe: () => req<any>("/auth/me"),
  getScopeStatus: () => req<any>("/scope/status"),
  validateScope: (payload: { manifest_yaml?: string; root_domain?: string; mode?: string }) =>
    req<any>("/scope/validate", { method: "POST", body: JSON.stringify(payload) }),
  getOverview: (scanId?: number) =>
    req<any>(scanId !== undefined ? `/overview?scan_id=${scanId}` : "/overview"),
  getAssets: (scanId?: number) =>
    req<any[]>(scanId !== undefined ? `/assets?scan_id=${scanId}` : "/assets"),
  getInfrastructure: (scanId?: number) =>
    req<any[]>(scanId !== undefined ? `/infrastructure?scan_id=${scanId}` : "/infrastructure"),
  getTechnologies: (scanId?: number) =>
    req<any[]>(scanId !== undefined ? `/technologies?scan_id=${scanId}` : "/technologies"),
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
      body: JSON.stringify({
        reviewer: payload.reviewer || "analyst",
        ...(payload.min_feedback_samples ? { min_feedback_samples: payload.min_feedback_samples } : {})
      })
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
    req<any[]>(scanId !== undefined ? `/vulnerabilities?scan_id=${scanId}` : "/vulnerabilities"),
  getThirdParties: (scanId?: number) =>
    req<any[]>(scanId !== undefined ? `/third-parties?scan_id=${scanId}` : "/third-parties"),
  getBlastRadius: (vendorId: number, scanId?: number) =>
    req<any>(
      scanId !== undefined
        ? `/third-parties/${vendorId}/blast-radius?scan_id=${scanId}`
        : `/third-parties/${vendorId}/blast-radius`
    ),
  getGraph: (scanId?: number) =>
    req<any>(scanId !== undefined ? `/graph?scan_id=${scanId}` : "/graph"),
  getEvidence: (subjectType: string, subjectId: number, scanId?: number) =>
    req<any[]>(
      scanId !== undefined
        ? `/evidence/${subjectType}/${subjectId}?scan_id=${scanId}`
        : `/evidence/${subjectType}/${subjectId}`
    ),
  getBoardBrief: (scanId?: number, includeLlm = false) => {
    const qs = new URLSearchParams();
    if (scanId !== undefined) qs.set("scan_id", String(scanId));
    if (includeLlm) qs.set("include_llm", "true");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<any>(`/board-brief${suffix}`);
  },
  getBench: () => req<any>("/bench"),
  compareScans: (scanA: number, scanB: number) =>
    req<any>(`/scans/compare?scan_a=${scanA}&scan_b=${scanB}`),
  listSchedules: () => req<any[]>("/schedules"),
  createSchedule: (payload: { name: string; mode: string; interval_minutes: number; enabled: boolean }) =>
    req<any>("/schedules", { method: "POST", body: JSON.stringify(payload) }),
  updateSchedule: (id: number, payload: { mode?: string; interval_minutes?: number; enabled?: boolean }) =>
    req<any>(`/schedules/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteSchedule: (id: number) => req<any>(`/schedules/${id}`, { method: "DELETE" }),
  triggerSchedule: (id: number, wait = false) =>
    req<any>(`/schedules/${id}/trigger?wait=${wait}`, { method: "POST" }),
  getNotifications: (params?: { is_read?: boolean; severity?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params?.is_read !== undefined) qs.set("is_read", String(params.is_read));
    if (params?.severity) qs.set("severity", params.severity);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number; unread_count: number; limit: number; offset: number }>(`/notifications${suffix}`);
  },
  markNotificationRead: (id: number, isRead = true) =>
    req<any>(`/notifications/${id}/read`, { method: "PATCH", body: JSON.stringify({ is_read: isRead }) }),
  markAllNotificationsRead: () =>
    req<any>("/notifications/read-all", { method: "POST" }),
  retryNotification: (id: number) =>
    req<any>(`/notifications/${id}/retry`, { method: "POST" }),
  getNotificationPreferences: () => req<any[]>("/notifications/preferences"),
  updateNotificationPreference: (
    channel: string,
    payload: { enabled: boolean; min_severity: string; include_entity_types: string[]; target_summary?: string }
  ) =>
    req<any>(`/notifications/preferences/${channel}`, { method: "PUT", body: JSON.stringify(payload) }),
  getRemediations: (params?: { status?: string; assignee?: string; priority?: string }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set("status", params.status);
    if (params?.assignee) qs.set("assignee", params.assignee);
    if (params?.priority) qs.set("priority", params.priority);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number }>(`/remediations${suffix}`);
  },
  getRemediationSummary: () => req<any>("/remediations/summary"),
  upsertRemediation: (
    findingId: number,
    payload: {
      assignee?: string;
      owner_team?: string;
      status?: string;
      priority?: string;
      due_date?: string;
      notes?: string;
      evidence_note?: string;
    }
  ) =>
    req<any>(`/remediations/${findingId}`, { method: "PUT", body: JSON.stringify(payload) }),
  getRemediationHistory: (findingId: number) => req<any[]>(`/remediations/${findingId}/history`),
  getVendorHistory: (vendorId: number) => req<any>(`/third-parties/${vendorId}/history`),
  getLookalikes: (params?: { status?: string; min_similarity?: number }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set("status", params.status);
    if (params?.min_similarity !== undefined) qs.set("min_similarity", String(params.min_similarity));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<any>(`/lookalikes${suffix}`);
  },
  getDnsHygiene: () => req<any>("/lookalikes/dns-hygiene"),
  reviewLookalike: (id: number, status: "benign" | "confirmed_threat" | "monitoring" | "unreviewed", note = "") =>
    req<any>(`/lookalikes/${id}/review`, { method: "PATCH", body: JSON.stringify({ status, note }) }),
  getQuerySchema: () => req<any>("/query/schema"),
  runNlQuery: (question: string, scanId?: number, limit = 50) =>
    req<any>("/query", {
      method: "POST",
      body: JSON.stringify({ question, ...(scanId !== undefined ? { scan_id: scanId } : {}), limit })
    }),
  getThreatIntelOverview: () => req<any>("/threat-intel/overview"),
  getThreatIndicators: (params?: { indicator_type?: string; source_name?: string; status?: string; search?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params?.indicator_type) qs.set("indicator_type", params.indicator_type);
    if (params?.source_name) qs.set("source_name", params.source_name);
    if (params?.status) qs.set("status", params.status);
    if (params?.search) qs.set("search", params.search);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number; limit: number; offset: number }>(`/threat-intel/indicators${suffix}`);
  },
  getThreatKev: (params?: { search?: string; ransomware_only?: boolean }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.ransomware_only) qs.set("ransomware_only", "true");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number }>(`/threat-intel/kev${suffix}`);
  },
  getThreatMatches: (params?: { disposition?: string; match_category?: string; status?: string }) => {
    const qs = new URLSearchParams();
    if (params?.disposition) qs.set("disposition", params.disposition);
    if (params?.match_category) qs.set("match_category", params.match_category);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<{ items: any[]; total: number }>(`/threat-intel/matches${suffix}`);
  },
  reviewThreatMatch: (
    matchId: number,
    payload: { disposition: "confirmed" | "rejected" | "inconclusive" | "needs_investigation"; reason?: string; notes?: string }
  ) =>
    req<any>(`/threat-intel/matches/${matchId}/review`, { method: "PATCH", body: JSON.stringify(payload) }),
  getThreatFeeds: () => req<any[]>("/threat-intel/feeds"),
  getThreatFeedRuns: (sourceKey?: string) =>
    req<any[]>(sourceKey ? `/threat-intel/feeds/runs?source_key=${encodeURIComponent(sourceKey)}` : "/threat-intel/feeds/runs"),
  updateThreatFeed: (sourceKey: string, payload: { enabled?: boolean; sync_interval_minutes?: number }) =>
    req<any>(`/threat-intel/feeds/${encodeURIComponent(sourceKey)}`, { method: "PATCH", body: JSON.stringify(payload) }),
  syncThreatFeeds: (payload: { source_key?: string; correlate?: boolean } = {}) =>
    req<any>("/threat-intel/feeds/sync", { method: "POST", body: JSON.stringify({ correlate: true, ...payload }) }),
  correlateThreatIntel: (scanId?: number) =>
    req<any>(scanId !== undefined ? `/threat-intel/correlate?scan_id=${scanId}` : "/threat-intel/correlate", { method: "POST" }),
  getAssetHistory: (assetId: number) => req<any>(`/assets/${assetId}/history`),
  getSbom: () => req<any>("/sbom"),
  ingestSbom: (payload: { payload: any; asset_id?: number; third_party_id?: number; name_override?: string }) =>
    req<any>("/sbom/ingest", { method: "POST", body: JSON.stringify(payload) }),
  ingestDemoSbom: () => req<any>("/sbom/ingest-demo", { method: "POST" }),
  getSbomBlastRadius: (componentId: number) => req<any>(`/sbom/blast-radius/${componentId}`),
  getIntegrations: () => req<any[]>("/integrations"),
  updateIntegration: (connectorKey: string, payload: { enabled?: boolean; test_mode?: boolean; target_url?: string }) =>
    req<any>(`/integrations/${encodeURIComponent(connectorKey)}`, { method: "PATCH", body: JSON.stringify(payload) }),
  testIntegration: (connectorKey: string, payload: { event_type?: string; entity_key?: string; severity?: string; summary?: string } = {}) =>
    req<any>(`/integrations/${encodeURIComponent(connectorKey)}/test`, { method: "POST", body: JSON.stringify(payload) }),
  getIntegrationDeliveries: (connectorKey?: string) =>
    req<any[]>(connectorKey ? `/integrations/deliveries?connector_key=${encodeURIComponent(connectorKey)}` : "/integrations/deliveries"),
  retryIntegrationDelivery: (logId: number) =>
    req<any>(`/integrations/deliveries/${logId}/retry`, { method: "POST" }),
  getOperationsHealth: () => req<any>("/operations/health"),
  getAudit: () => req<any>("/audit")
};
