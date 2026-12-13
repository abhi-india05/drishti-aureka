import React from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { VulnerabilitiesPage } from "../VulnerabilitiesPage";

const SAMPLE_VULNS = [
  {
    id: 1,
    kind: "cve",
    asset: "netbanking.demobank.test",
    technology: "jquery 3.4.1",
    cve_id: "CVE-2020-11022",
    osv_id: "GHSA-gxr4-xjj5-5px2",
    osv_aliases: ["CVE-2020-11022"],
    fingerprint_method: "sha256_hash",
    source_url: "http://vendor-cdn.demobank.test:8001/cdn/jquery-3.4.1.min.js",
    title: "CVE-2020-11022 on netbanking.demobank.test (jquery 3.4.1)",
    verdict: "Applicable",
    cvss: 6.1,
    epss: 0.31,
    kev: false,
    severity: "High",
    risk_score: 64.0,
    confidence: 0.92,
    rationale: "Detected jquery 3.4.1 within vulnerable range"
  },
  {
    id: 2,
    kind: "js_vuln",
    asset: "www.demobank.test",
    technology: "lodash 4.17.15",
    cve_id: null,
    osv_id: "GHSA-p6mc-m468-83gw",
    osv_aliases: ["CVE-2020-8203"],
    fingerprint_method: "url_pattern",
    source_url: "https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js",
    title: "GHSA-p6mc-m468-83gw on www.demobank.test (lodash 4.17.15)",
    verdict: "Applicable",
    cvss: null,
    epss: null,
    kev: false,
    severity: "High",
    risk_score: 58.0,
    confidence: 0.88,
    rationale: "Lodash 4.17.15 prototype pollution"
  }
];

describe("VulnerabilitiesPage — JS OSV Advisory & Provenance Display (FR-4.7)", () => {
  it("displays OSV advisory ID, fingerprint method, source URL, supports JS/OSV filter, and inspects evidence", () => {
    const onInspect = vi.fn();
    render(<VulnerabilitiesPage vulns={SAMPLE_VULNS} onInspect={onInspect} />);

    expect(screen.getByText(/OSV: GHSA-gxr4-xjj5-5px2/i)).toBeTruthy();
    expect(screen.getByText("GHSA-p6mc-m468-83gw")).toBeTruthy();
    expect(screen.getByText("sha256_hash")).toBeTruthy();
    expect(screen.getByText("url_pattern")).toBeTruthy();
    expect(screen.getByText(/lodash@4\.17\.15\/lodash\.min\.js/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /JS \/ OSV Libraries/i }));
    expect(screen.getAllByRole("row").length).toBe(3); // header + 2 JS/OSV rows

    fireEvent.click(screen.getByText("GHSA-p6mc-m468-83gw"));
    expect(onInspect).toHaveBeenCalledTimes(1);
    expect(onInspect.mock.calls[0][0].extra.osv_id).toBe("GHSA-p6mc-m468-83gw");
  });
});
