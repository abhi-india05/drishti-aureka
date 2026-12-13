import React from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { BoardBriefPage } from "../BoardBriefPage";

const SAMPLE_BRIEF = {
  empty: false,
  title: "Demo Bank Ltd — External Attack Surface & Supply Chain Board Brief",
  generated_at: "2026-12-14T02:00:00+00:00",
  llm_used: false,
  scan: { id: 11, mode: "lab", status: "completed", is_historical: false },
  executive_summary: "Scan #11 observed 11 assets with aggregate risk 1210.2.",
  risk_summary: {
    total_risk: 1210.2,
    risk_delta: 0,
    severity_counts: { Critical: 3, High: 5, Medium: 2, Low: 0 },
    actionable_findings: 10,
    suppressed_findings: 9,
    assets: 11,
    shadow_assets: 1,
    nonprod_exposed: 3,
    apis: 4,
    undocumented_apis: 1,
    third_parties: 7
  },
  notable_changes: [],
  third_party_risks: {
    top_vendors: [{ id: 1, name: "VendorAnalyticsCDN", category: "Analytics & CDN", risk_score: 84.0, affected_assets: 2, missing_sri_count: 2 }],
    top_attack_paths: [{ pattern: "AP-1", title: "Script Supply Chain Compromise", score: 80.8 }]
  },
  affected_journeys: [{ journey: "Retail NetBanking", asset_count: 1, finding_count: 4, critical_high_count: 3, risk_sum: 290.5 }],
  top_remediations: [{ action: "Upgrade Apache on legacy.demobank.test", risk_removed: 240.0, risk_share_pct: 19.8, finding_count: 3, frameworks: ["RBI", "CERT-In"] }],
  regulatory_summary: { frameworks: [{ framework: "RBI", finding_associations: 6, critical_high_associations: 4 }] },
  evidence_and_confidence_caveat: { average_finding_confidence: 0.91, evidence_records_up_to_scan: 304, audit_chain_valid: true, audit_entries: 942, note: "Evidence-backed external view." },
  regulatory_disclaimer: "Regulatory mappings are indicative thematic associations, not legal advice, compliance certification, or a determination of regulatory compliance. Verify applicable requirements against authoritative source documents.",
  synthetic_data_disclosure: "Synthetic Data Disclosure: Scan #11 ran in 'lab' mode against demobank.test."
};

describe("BoardBriefPage — One-Page Printable Executive Brief (FR-6.7)", () => {
  it("renders empty, loading, and error states cleanly", () => {
    const { rerender } = render(<BoardBriefPage brief={null} loading={true} />);
    expect(screen.getByTestId("board-brief-loading")).toBeTruthy();

    rerender(<BoardBriefPage brief={null} error="Network offline" />);
    expect(screen.getByTestId("board-brief-error").textContent).toContain("Network offline");

    rerender(<BoardBriefPage brief={{ empty: true, message: "No scans yet." }} />);
    expect(screen.getByTestId("board-brief-empty")).toBeTruthy();
  });

  it("renders complete persisted brief with disclaimers, print classes, and triggers window.print()", () => {
    const printSpy = vi.spyOn(window, "print").mockImplementation(() => {});
    render(<BoardBriefPage brief={SAMPLE_BRIEF} />);

    expect(screen.getByTestId("board-brief-sheet").className).toContain("print-sheet");
    expect(screen.getByText(/Demo Bank Ltd — External Attack Surface/i)).toBeTruthy();
    expect(screen.getByText(/Deterministic Template \(Offline\)/i)).toBeTruthy();
    expect(screen.getByText(/Retail NetBanking/i)).toBeTruthy();
    expect(screen.getByText(/VendorAnalyticsCDN/i)).toBeTruthy();
    expect(screen.getByTestId("brief-regulatory-disclaimer").textContent).toContain("not legal advice");
    expect(screen.getByTestId("brief-synthetic-disclosure").textContent).toContain("Synthetic Data Disclosure");

    fireEvent.click(screen.getByRole("button", { name: /Print \/ Save One-Page PDF/i }));
    expect(printSpy).toHaveBeenCalledTimes(1);
    printSpy.mockRestore();
  });
});
