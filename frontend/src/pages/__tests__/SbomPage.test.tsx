import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { SbomPage } from "../SbomPage";
import { api } from "../../api/client";

describe("SbomPage — Software Composition & Supply-Chain Blast Radius (Phase 3)", () => {
  beforeEach(() => { vi.restoreAllMocks(); });

  it("loads SBOM inventory, highlights transitive/typosquat/license risks, and drills into blast radius", async () => {
    vi.spyOn(api, "getSbom").mockResolvedValue({
      documents: [{ id: 1, name: "demobank-netbanking-web", sbom_format: "cyclonedx", is_synthetic_fixture: true }],
      components: [
        { id: 11, name: "lodash", version: "4.17.15", ecosystem: "npm", purl: "pkg:npm/lodash@4.17.15", dependency_depth: "transitive", parent_purl: "pkg:npm/analytics-widget-sdk@1.2.0", asset_fqdn: "netbanking.demobank.test", vendor_name: "VendorAnalyticsCDN", license_id: "MIT", license_policy_risk: "none", is_typosquat_suspect: false, vuln_ids: ["GHSA-p6mc-m468-83gw"], risk_score: 62.0 },
        { id: 12, name: "reqeusts", version: "2.31.0", ecosystem: "pypi", purl: "pkg:pypi/reqeusts@2.31.0", dependency_depth: "direct", parent_purl: null, asset_fqdn: "netbanking.demobank.test", vendor_name: "VendorAnalyticsCDN", license_id: "UNKNOWN", license_policy_risk: "unknown_license", is_typosquat_suspect: true, typosquat_target: "requests", vuln_ids: [], risk_score: 84.0 }
      ],
      summary: { total_documents: 1, total_components: 2, direct_components: 1, transitive_components: 1, vulnerable_components: 1, typosquat_suspects: 1, license_policy_flags: 1, contains_synthetic_fixtures: true }
    });
    const blastSpy = vi.spyOn(api, "getSbomBlastRadius").mockResolvedValue({
      component: { id: 11, name: "lodash", version: "4.17.15" },
      dependency_chain: { depth: "transitive", parent_purl: "pkg:npm/analytics-widget-sdk@1.2.0" },
      affected_asset: { fqdn: "netbanking.demobank.test", env: "Production" },
      associated_vendor: { name: "VendorAnalyticsCDN" },
      business_impact_summary: "Package lodash@4.17.15 (transitive) affects netbanking.demobank.test via vendor VendorAnalyticsCDN.",
      recommendations: ["Upgrade lodash to remediate GHSA-p6mc-m468-83gw."]
    });

    render(<SbomPage />);
    expect(await screen.findByTestId("sbom-synthetic-banner")).toBeTruthy();
    expect(screen.getByText("lodash@4.17.15")).toBeTruthy();
    expect(screen.getByText(/Typosquat \(~requests\)/i)).toBeTruthy();

    fireEvent.click(screen.getAllByRole("button", { name: "Blast Radius" })[0]);
    await waitFor(() => expect(blastSpy).toHaveBeenCalledWith(11));
    expect(await screen.findByTestId("sbom-blast-radius")).toBeTruthy();
  });
});
