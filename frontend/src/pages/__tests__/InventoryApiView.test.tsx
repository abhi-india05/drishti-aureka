import React from "react";
import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { InventoryPage } from "../InventoryPage";

const SAMPLE_APIS = [
  { id: 1, asset: "api.demobank.test", env: "Production", api_type: "REST", base_url: "http://api.demobank.test/v2/accounts", auth_type: "bearer", documented: true, risk_score: 38.0, confidence: 0.95, endpoints: ["/v2/accounts"] },
  { id: 2, asset: "api.demobank.test", env: "Production", api_type: "GraphQL", base_url: "http://api.demobank.test/graphql", auth_type: "none", documented: true, risk_score: 74.0, confidence: 0.95, endpoints: ["Query.customer"] },
  { id: 3, asset: "uat-api.demobank.test", env: "UAT", api_type: "REST", base_url: "http://uat-api.demobank.test/internal/export", auth_type: "none", documented: false, risk_score: 94.0, confidence: 0.90, endpoints: ["/internal/export"] }
];

describe("InventoryPage — Sortable API Risk View (FR-2.6)", () => {
  it("renders Asset & Environment columns, sorts deterministically by risk/auth/env, filters, and opens evidence drawer", () => {
    const onInspect = vi.fn();
    render(
      <InventoryPage
        assets={[]}
        apis={SAMPLE_APIS}
        thirdParties={[]}
        initialTab="apis"
        onInspect={onInspect}
        onRefresh={vi.fn()}
      />
    );

    // Default sort: risk_score desc -> id 3 (94) first
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows[0].textContent).toContain("uat-api.demobank.test");
    expect(rows[0].textContent).toContain("UAT");

    // Sort by Auth asc -> bearer (id 1) comes first
    fireEvent.click(screen.getByRole("button", { name: /^Auth/i }));
    const authRows = screen.getAllByRole("row").slice(1);
    expect(authRows[0].textContent).toContain("bearer");

    // Filter by Environment = UAT -> only 1 row visible
    fireEvent.change(screen.getByLabelText(/Filter APIs by environment/i), { target: { value: "UAT" } });
    const filteredRows = screen.getAllByRole("row").slice(1);
    expect(filteredRows.length).toBe(1);
    expect(filteredRows[0].textContent).toContain("internal/export");

    // Clicking row triggers EvidenceDrawer
    fireEvent.click(filteredRows[0]);
    expect(onInspect).toHaveBeenCalledTimes(1);
    expect(onInspect.mock.calls[0][0].subjectType).toBe("api");
    expect(onInspect.mock.calls[0][0].subjectId).toBe(3);
  });
});
