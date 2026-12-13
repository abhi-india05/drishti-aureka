import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { InventoryPage } from "../InventoryPage";
import { api } from "../../api/client";

const SHADOW_ASSET = {
  id: 3,
  fqdn: "kyc-partner.demobank.test",
  ip: "172.28.0.10",
  env: "Production",
  is_shadow: true,
  in_inventory: false,
  attribution_score: 0.96,
  attribution_model_version: "synthetic-baseline",
  attribution_expl: [{ feature: "cert_org_match", value: 1, contribution: 1.42 }],
  journeys: ["Digital eKYC Onboarding"],
  ports: [{ port: 443 }]
};

describe("InventoryPage — Analyst Attribution Feedback & Retraining", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state when no shadow assets exist", async () => {
    vi.spyOn(api, "getFeedback").mockResolvedValue({ items: [], total: 0, limit: 50, offset: 0 });
    vi.spyOn(api, "getAttributionModels").mockResolvedValue({
      active: null,
      versions: [],
      readiness: { ready: false, message: "Retraining unavailable: need 2 approved records." }
    });

    render(
      <InventoryPage assets={[]} apis={[]} thirdParties={[]} initialTab="shadow" onInspect={vi.fn()} onRefresh={vi.fn()} />
    );
    expect(await screen.findByTestId("empty-shadow-state")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Retrain Attribution Model/i })).toHaveProperty("disabled", true);
  });

  it("validates reject requires reason/note, submits confirm with correction, and renders feedback history & retraining status", async () => {
    const submitSpy = vi.spyOn(api, "submitFeedback").mockResolvedValue({
      id: 11,
      fqdn: "kyc-partner.demobank.test",
      label: "confirmed",
      status: "pending_review",
      audit_log_id: 210
    });
    vi.spyOn(api, "getFeedback").mockResolvedValue({
      items: [
        {
          id: 11,
          entity_key: "kyc-partner.demobank.test",
          original_prediction: "owned_shadow",
          original_confidence: 0.96,
          label: "confirmed",
          corrected_label: "owned_partner_kyc",
          status: "pending_review",
          reason: "IT CMDB confirmed",
          note: "Partner portal",
          audit_log_id: 210
        }
      ],
      total: 1,
      limit: 50,
      offset: 0
    });
    vi.spyOn(api, "getAttributionModels").mockResolvedValue({
      active: { version_tag: "attr-v1", metrics: { f1: 0.93, ece: 0.07 }, feedback_row_count: 2 },
      versions: [
        { id: 1, version_tag: "attr-v1", dataset_version: "ds-abc", promotion_status: "promoted", is_active: true, metrics: { f1: 0.93, ece: 0.07 }, feedback_row_count: 2, audit_log_id: 215 }
      ],
      readiness: { ready: true, message: "Ready to retrain with 2 approved feedback record(s)." }
    });
    const retrainSpy = vi.spyOn(api, "retrainAttribution").mockResolvedValue({
      version_tag: "attr-v2",
      dataset_version: "ds-def",
      promotion_status: "promoted",
      metrics: { f1: 0.94, ece: 0.06 },
      audit_log_id: 220
    });

    render(
      <InventoryPage assets={[SHADOW_ASSET]} apis={[]} thirdParties={[]} initialTab="shadow" onInspect={vi.fn()} onRefresh={vi.fn()} />
    );

    // Reject without reason/note triggers inline validation
    fireEvent.click(await screen.findByText("Reject Attribution"));
    expect(await screen.findByText(/Please provide a correction reason or analyst note/i)).toBeTruthy();

    // Fill corrected label, reason & note, then Confirm
    fireEvent.change(screen.getByLabelText(/Corrected label for kyc-partner/i), { target: { value: "owned_partner_kyc" } });
    fireEvent.change(screen.getByLabelText(/Correction reason for kyc-partner/i), { target: { value: "IT CMDB confirmed" } });
    fireEvent.change(screen.getByLabelText(/Analyst notes for kyc-partner/i), { target: { value: "Partner portal" } });
    fireEvent.click(screen.getByText("Confirm Attribution"));

    await waitFor(() => expect(submitSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Audit #210/i)).toBeTruthy();
    expect(screen.getByTestId("active-model-version").textContent).toBe("attr-v1");

    // Trigger retrain
    fireEvent.click(screen.getByRole("button", { name: /Retrain Attribution Model/i }));
    await waitFor(() => expect(retrainSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Promoted model attr-v2/i)).toBeTruthy();
  });

  it("displays error banner when API request fails", async () => {
    vi.spyOn(api, "getFeedback").mockRejectedValue(new Error("Backend unavailable"));
    vi.spyOn(api, "getAttributionModels").mockResolvedValue({ active: null, versions: [], readiness: null });

    render(
      <InventoryPage assets={[SHADOW_ASSET]} apis={[]} thirdParties={[]} initialTab="shadow" onInspect={vi.fn()} onRefresh={vi.fn()} />
    );
    expect(await screen.findByText(/Backend unavailable/i)).toBeTruthy();
  });
});
