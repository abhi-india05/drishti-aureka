import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { ThreatIntelPage } from "../ThreatIntelPage";
import { api } from "../../api/client";

describe("ThreatIntelPage — Drishti v1.2 Threat Intelligence UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders synthetic fixture disclosure, defanged non-clickable IOCs, separated match scores, analyst review, and feed sync", async () => {
    vi.spyOn(api, "getThreatIntelOverview").mockResolvedValue({
      total_active_indicators: 7,
      expired_indicators: 1,
      total_kev_entries: 4,
      indicators_by_type: { ipv4: 1, domain: 2, url: 1 },
      indicators_by_source: { offline_fixture: 7 },
      matches_summary: { total: 4, active: 4, unreviewed: 4, confirmed: 0, rejected: 0, kev_linked_findings: 1 },
      feeds: [
        { source_key: "offline_fixture", is_synthetic_fixture: true, status: "healthy", freshness_status: "fresh" }
      ],
      contains_synthetic_fixtures: true,
      live_feeds_enabled: false,
      governance_notice: "Passive correlation only."
    });

    vi.spyOn(api, "getThreatIndicators").mockResolvedValue({
      items: [
        {
          id: 1, indicator_type: "url", normalized_value: "http://legacy.demobank.test/admin",
          defanged_value: "hxxp://legacy[.]demobank[.]test/admin", source_name: "offline_fixture",
          is_synthetic_fixture: true, threat_category: "exposed_admin_probe", threat_tags: ["apache"],
          source_confidence: null, source_confidence_available: false, status: "active", freshness_status: "fresh", linked_match_count: 1
        }
      ],
      total: 1, limit: 100, offset: 0
    });

    vi.spyOn(api, "getThreatMatches").mockResolvedValue({
      items: [
        {
          id: 10, match_category: "exact_ip_match", source_name: "offline_fixture", is_synthetic_fixture: true,
          indicator: { id: 1, indicator_type: "ipv4", defanged_value: "172[.]28[.]0[.]11" },
          asset: { id: 2, fqdn: "legacy.demobank.test", env: "Production", criticality: 4 },
          explanation: "Potential threat association requiring investigation.",
          source_confidence: 85, source_confidence_available: true,
          match_quality_score: 97.5, business_relevance_score: 84.0,
          freshness_status: "fresh", status: "active", disposition: "unreviewed", review_history: []
        }
      ],
      total: 1
    });

    const revSpy = vi.spyOn(api, "reviewThreatMatch").mockResolvedValue({
      id: 10, disposition: "confirmed", audit_log_id: 99
    });

    vi.spyOn(api, "getThreatFeeds").mockResolvedValue([
      {
        source_key: "offline_fixture", name: "Curated Offline IOC Fixture", is_synthetic_fixture: true,
        enabled: true, status: "healthy", freshness_status: "fresh", provenance_note: "Synthetic demo fixture.",
        last_success_at: "2026-12-19T10:00:00Z", last_counts: { received: 8, accepted: 8, updated: 0, rejected: 0 }, last_error: ""
      }
    ]);
    vi.spyOn(api, "getThreatFeedRuns").mockResolvedValue([]);
    const syncSpy = vi.spyOn(api, "syncThreatFeeds").mockResolvedValue({
      runs: [{ run: { status: "completed" } }],
      correlation: { total_active_matches: 5 }
    });

    render(<ThreatIntelPage />);

    // 1. Overview & synthetic banner
    expect(await screen.findByTestId("ti-synthetic-banner")).toBeTruthy();

    // 2. IOC Explorer renders defanged value inside <code> (never <a> link!) and shows Unavailable confidence
    fireEvent.click(screen.getByRole("tab", { name: /IOC Explorer/i }));
    const defanged = await screen.findByText("hxxp://legacy[.]demobank[.]test/admin");
    expect(defanged.tagName).toBe("CODE");
    expect(defanged.closest("a")).toBeNull();
    expect(screen.getByText("Unavailable")).toBeTruthy();

    // 3. Threat Matches separates Source Confidence / Match Quality / Business Relevance & records analyst review
    fireEvent.click(screen.getByRole("tab", { name: /Threat Matches/i }));
    expect(await screen.findByText("85/100")).toBeTruthy();
    expect(screen.getByText("97.5/100")).toBeTruthy();
    expect(screen.getByText("84/100")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(revSpy).toHaveBeenCalledWith(10, expect.objectContaining({ disposition: "confirmed" })));

    // 4. Feed Management manual sync
    fireEvent.click(screen.getByRole("tab", { name: /Feed Management/i }));
    fireEvent.click(await screen.findByLabelText(/Sync feed offline_fixture/i));
    await waitFor(() => expect(syncSpy).toHaveBeenCalled());
  });
});
