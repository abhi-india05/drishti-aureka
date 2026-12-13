import React from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { OverviewPage } from "../OverviewPage";
import { VulnerabilitiesPage } from "../VulnerabilitiesPage";

const DISCLAIMER =
  "Regulatory mappings are indicative thematic associations, not legal advice, compliance certification, or a determination of regulatory compliance. Verify applicable requirements against authoritative source documents.";

describe("Regulatory Lens UI (I-8)", () => {
  it("renders Regulatory Lens summary card, themes, rationale, and mandatory disclaimer on OverviewPage", () => {
    const data = {
      scan_id: 5,
      mode: "lab",
      kpis: { total_risk: 500, risk_delta: 0, assets: 11, shadow_assets: 1, nonprod_exposed: 3, apis: 4, undocumented_apis: 1, actionable_findings: 4, third_parties: 7 },
      cve_funnel: {},
      top_risks: [],
      fix_first: [],
      recent_changes: [],
      regulatory_summary: {
        config_version: "1.1.0",
        disclaimer: DISCLAIMER,
        unmapped_actionable_findings: 1,
        themes: [
          {
            framework: "PCI DSS",
            document: "PCI DSS",
            theme: "Payment-Page Script Integrity",
            finding_count: 2,
            critical_high_count: 2,
            affected_assets: 1,
            reason: "External scripts without SRI increase unauthorized script-tampering risk."
          }
        ]
      }
    };

    render(<OverviewPage data={data} onInspect={vi.fn()} />);
    expect(screen.getByTestId("regulatory-lens-card")).toBeTruthy();
    expect(screen.getByText(/Payment-Page Script Integrity/i)).toBeTruthy();
    expect(screen.getByTestId("regulatory-disclaimer").textContent).toContain("not legal advice");
  });

  it("renders regulatory theme pills and unmapped state cleanly on VulnerabilitiesPage", () => {
    const vulns = [
      {
        id: 1, kind: "missing_sri", asset: "netbanking.demobank.test", technology: "-",
        cve_id: null, title: "Missing SRI", verdict: "Applicable", severity: "High",
        risk_score: 70, confidence: 0.95, rationale: "Script lacks integrity",
        compliance_tags: [{ framework: "PCI DSS", document: "PCI DSS", theme: "Payment-Page Script Integrity", reason: "Script integrity theme" }]
      },
      {
        id: 2, kind: "custom_unmapped", asset: "www.demobank.test", technology: "-",
        cve_id: null, title: "Unmapped finding", verdict: "Applicable", severity: "Low",
        risk_score: 12, confidence: 0.8, rationale: "Custom check",
        compliance_tags: []
      }
    ];

    render(<VulnerabilitiesPage vulns={vulns} onInspect={vi.fn()} />);
    expect(screen.getByText(/PCI DSS: Payment-Page Script Integrity/i)).toBeTruthy();
    expect(screen.getByText("Unmapped")).toBeTruthy();
    expect(screen.getByTestId("vulns-regulatory-disclaimer").textContent).toContain("not legal advice");
  });
});
