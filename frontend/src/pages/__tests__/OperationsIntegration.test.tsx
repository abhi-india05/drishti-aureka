import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { OperationsPage } from "../OperationsPage";
import { NlQueryBar } from "../../components/NlQueryBar";
import { ApiError, api } from "../../api/client";

describe("Drishti v1.1 WP11 — Operations & NL Query Integration", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("supports PUT notification preference update, DELETE schedule, and honest stub notice", async () => {
    vi.spyOn(api, "getNotifications").mockResolvedValue({ items: [], total: 0, unread_count: 0, limit: 50, offset: 0 });
    vi.spyOn(api, "getNotificationPreferences").mockResolvedValue([
      { channel: "in_app", enabled: true, min_severity: "Medium", include_entity_types: [], target_summary: "Local inbox", external_delivery_implemented: true },
      { channel: "webhook_stub", enabled: false, min_severity: "High", include_entity_types: [], target_summary: "Webhook stub", external_delivery_implemented: false }
    ]);
    const prefSpy = vi.spyOn(api, "updateNotificationPreference").mockResolvedValue({
      channel: "webhook_stub", enabled: true, min_severity: "High", external_delivery_implemented: false
    });
    vi.spyOn(api, "listSchedules").mockResolvedValue([
      { id: 7, name: "Hourly Lab", mode: "lab", interval_minutes: 60, enabled: true }
    ]);
    const delSpy = vi.spyOn(api, "deleteSchedule").mockResolvedValue({ deleted: true, id: 7 });

    render(<OperationsPage scans={[{ id: 1, mode: "lab", status: "completed" }]} />);
    fireEvent.click(await screen.findByLabelText(/Toggle webhook_stub channel/i));
    await waitFor(() => expect(prefSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/external delivery adapter is a stub/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Schedules & Scan Compare/i }));
    fireEvent.click(await screen.findByLabelText(/Delete schedule Hourly Lab/i));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith(7));
  });

  it("renders NL scan comparison output and surfaces structured 422 suggestions", async () => {
    vi.spyOn(api, "runNlQuery").mockResolvedValueOnce({
      question: "Compare scan 1 and scan 2", query_mode: "compare", parser_mode: "deterministic_keyword_dsl", scan_id: 2,
      parsed_query: { entity: "scan_comparison", filters: [] }, explanation: "Compared completed Scan #1 vs Scan #2",
      comparison: { scan_a: { id: 1, total_risk: 100 }, scan_b: { id: 2, total_risk: 150 }, risk_delta: 50, assets_added: ["uat-forgotten.demobank.test"], assets_removed: [], findings_added: ["New UAT"], findings_resolved: [], technology_changes: [] },
      items: []
    });

    render(<NlQueryBar />);
    fireEvent.change(screen.getByLabelText(/Ask Drishti in plain English/i), { target: { value: "Compare scan 1 and scan 2" } });
    fireEvent.click(screen.getByRole("button", { name: /Explore/i }));
    expect(await screen.findByTestId("nl-query-comparison")).toBeTruthy();

    vi.spyOn(api, "runNlQuery").mockRejectedValueOnce(new ApiError(422, "Unsupported question.", ["Show shadow assets", "Compare scan 1 and scan 2"], "unsupported_question"));
    fireEvent.change(screen.getByLabelText(/Ask Drishti in plain English/i), { target: { value: "Weather today?" } });
    fireEvent.click(screen.getByRole("button", { name: /Explore/i }));
    expect(await screen.findByText(/Suggestions: Show shadow assets/i)).toBeTruthy();
  });
});
