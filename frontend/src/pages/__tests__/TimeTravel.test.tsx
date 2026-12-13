import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "../../App";
import { api } from "../../api/client";

describe("App — Historical Time-Travel Navigation (FR-5.6)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows completed scans chronologically, switches to earlier scan with banner, updates API calls, and returns to latest", async () => {
    vi.spyOn(api, "listScans").mockResolvedValue([
      { id: 3, mode: "lab", status: "completed", started_at: "2026-12-14T02:00:00Z", finished_at: "2026-12-14T02:01:30Z" },
      { id: 2, mode: "lab", status: "failed", started_at: "2026-12-14T01:30:00Z", finished_at: "2026-12-14T01:30:10Z" },
      { id: 1, mode: "lab", status: "completed", started_at: "2026-12-14T01:00:00Z", finished_at: "2026-12-14T01:01:20Z" }
    ]);
    const ovSpy = vi.spyOn(api, "getOverview").mockImplementation(async (sid) => ({
      scan_id: sid ?? 3,
      mode: "lab",
      is_historical: sid === 1,
      historical_data_available: true,
      kpis: { total_risk: sid === 1 ? 400 : 600, risk_delta: 0, assets: sid === 1 ? 11 : 12, shadow_assets: 1, nonprod_exposed: 3, apis: 4, undocumented_apis: 1, actionable_findings: 5, third_parties: 7 },
      cve_funnel: {},
      top_risks: [],
      fix_first: [],
      recent_changes: []
    }));
    const assetSpy = vi.spyOn(api, "getAssets").mockResolvedValue([]);
    vi.spyOn(api, "getInfrastructure").mockResolvedValue([]);
    vi.spyOn(api, "getApis").mockResolvedValue([]);
    vi.spyOn(api, "getVulnerabilities").mockResolvedValue([]);
    const tpSpy = vi.spyOn(api, "getThirdParties").mockResolvedValue([]);
    const graphSpy = vi.spyOn(api, "getGraph").mockResolvedValue({ graph: { nodes: [], edges: [] }, attack_paths: [] });
    vi.spyOn(api, "getBoardBrief").mockResolvedValue({ empty: true, message: "Empty" });
    vi.spyOn(api, "getBench").mockResolvedValue({ metrics: [] });
    vi.spyOn(api, "getAudit").mockResolvedValue({ scope_manifest: "", audit_chain: { valid: true, entries: 1 }, logs: [] });

    render(<App />);

    // Completed scan selector should exclude failed Scan #2
    const select = await screen.findByLabelText(/Select scan for time travel/i);
    expect(select.textContent).toContain("Scan #1");
    expect(select.textContent).toContain("Scan #3");
    expect(select.textContent).not.toContain("Scan #2");

    // Step backward to Scan #1
    fireEvent.click(screen.getByLabelText(/Earlier completed scan/i));

    expect(await screen.findByTestId("historical-mode-banner")).toBeTruthy();
    await waitFor(() => {
      expect(ovSpy).toHaveBeenCalledWith(1);
      expect(assetSpy).toHaveBeenCalledWith(1);
      expect(tpSpy).toHaveBeenCalledWith(1);
      expect(graphSpy).toHaveBeenCalledWith(1);
    });

    // Return to latest
    fireEvent.click(screen.getByText(/Return to Latest Scan/i));
    await waitFor(() => {
      expect(screen.queryByTestId("historical-mode-banner")).toBeNull();
    });
  });
});
