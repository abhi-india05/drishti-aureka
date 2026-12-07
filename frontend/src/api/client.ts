const API_BASE = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...opts
  });
  if (!res.ok) {
    throw new Error(`API ${res.status}: ${await res.text()}`);
  }
  return res.json();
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
  submitFeedback: (assetId: number, label: "confirmed" | "rejected") =>
    req<any>("/feedback", {
      method: "POST",
      body: JSON.stringify({ asset_id: assetId, label })
    }),
  getApis: (scanId?: number) =>
    req<any[]>(scanId ? `/apis?scan_id=${scanId}` : "/apis"),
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
