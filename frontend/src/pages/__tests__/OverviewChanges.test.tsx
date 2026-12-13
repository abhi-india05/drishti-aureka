import React from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { OverviewPage } from "../OverviewPage";

describe("OverviewPage — Technology Version Change Feed (FR-3.5)", () => {
  it("renders old->new version, direction badge, CVE delta, and opens tech evidence drawer", () => {
    const onInspect = vi.fn();
    const overviewData = {
      scan_id: 3,
      mode: "lab",
      kpis: { total_risk: 120, risk_delta: -40, assets: 11, shadow_assets: 1, nonprod_exposed: 3, apis: 4, undocumented_apis: 1, actionable_findings: 5, third_parties: 7 },
      cve_funnel: { raw_candidates: 16, after_version_filter: 14, after_backport_check: 10, final_actionable: 7 },
      top_risks: [],
      fix_first: [],
      recent_changes: [
        {
          id: 9,
          entity_type: "technology",
          entity_key: "legacy.demobank.test:http_server",
          event_type: "CHANGED",
          risk_delta: -85.0,
          significance: "High",
          diff: {
            tech_id: 4,
            old_version: "2.4.49",
            new_version: "2.4.58",
            direction: "upgrade",
            cves_added: [],
            cves_removed: ["CVE-2021-41773"]
          }
        }
      ]
    };

    render(<OverviewPage data={overviewData} onInspect={onInspect} />);
    expect(screen.getByText(/legacy\.demobank\.test:http_server/i)).toBeTruthy();
    expect(screen.getByText(/2\.4\.49 → 2\.4\.58/i)).toBeTruthy();
    expect(screen.getByText(/upgrade/i)).toBeTruthy();
    expect(screen.getByText(/-1 CVE \(CVE-2021-41773\)/i)).toBeTruthy();

    fireEvent.click(screen.getByText(/2\.4\.49 → 2\.4\.58/i));
    expect(onInspect).toHaveBeenCalledTimes(1);
    expect(onInspect.mock.calls[0][0].subjectType).toBe("tech");
    expect(onInspect.mock.calls[0][0].subjectId).toBe(4);
  });
});
