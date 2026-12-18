import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { OperationsPage } from "../OperationsPage";
import { api } from "../../api/client";

describe("OperationsPage — Alerts, Remediations, Lookalikes & Monitoring", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders alerts inbox, marks read, switches to remediation workflow distinguishing analyst vs system verified risk, and renders lookalikes", async () => {
    vi.spyOn(api, "getNotifications").mockResolvedValue({
      items: [
        {
          id: 1, priority: "P1", severity: "Critical", title: "[Critical] NEW asset: uat-forgotten.demobank.test",
          summary: "New exposed UAT asset", is_read: false, channel: "in_app", delivery_status: "recorded_local",
          retry_count: 0, max_retries: 3, last_error: ""
        }
      ],
      total: 1,
      unread_count: 1,
      limit: 50,
      offset: 0
    });
    vi.spyOn(api, "getNotificationPreferences").mockResolvedValue([
      { channel: "in_app", enabled: true, min_severity: "Medium", target_summary: "Local inbox", external_delivery_implemented: true },
      { channel: "webhook_stub", enabled: false, min_severity: "High", target_summary: "Webhook stub", external_delivery_implemented: false }
    ]);
    const markSpy = vi.spyOn(api, "markNotificationRead").mockResolvedValue({ id: 1, is_read: true });
    vi.spyOn(api, "getRemediations").mockResolvedValue({
      items: [
        {
          finding_id: 5, finding_title: "CVE-2021-41773 on legacy.demobank.test", asset: "legacy.demobank.test",
          finding_risk_score: 88.5, status: "analyst_marked_fixed", assignee: "alice", owner_team: "Infra",
          due_date: null, evidence_note: "Ticket CHG-1", reopened_count: 0
        }
      ],
      total: 1
    });
    vi.spyOn(api, "getRemediationSummary").mockResolvedValue({
      counts_by_status: { open: 1, in_progress: 0, analyst_marked_fixed: 1, verified_fixed: 2, reopened: 0, accepted_risk: 0 },
      overdue_count: 0,
      open_risk_score: 50.0,
      analyst_claimed_fixed_risk: 88.5,
      system_verified_risk_removed: 140.0
    });
    vi.spyOn(api, "getDnsHygiene").mockResolvedValue({
      dangling_dns_and_spf: [{ finding_id: 9, kind: "dangling_cname", asset: "promo.demobank.test", title: "Dangling CNAME", risk_score: 65.0 }],
      lookalikes: [{ id: 1, candidate_fqdn: "dem0bank.test", permutation_type: "homoglyph", similarity_score: 0.92, ct_observed: true, dns_resolved_ip: "198.51.100.88", confidence: 0.91, status: "unreviewed" }],
      lookalike_total: 1,
      safety_note: "Offline fixture only."
    });

    render(<OperationsPage scans={[{ id: 1, mode: "lab", status: "completed" }]} />);

    expect(await screen.findByText(/uat-forgotten\.demobank\.test/i)).toBeTruthy();
    fireEvent.click(screen.getByText("Mark Read"));
    await waitFor(() => expect(markSpy).toHaveBeenCalledWith(1, true));

    // Switch to Remediation tab
    fireEvent.click(screen.getByRole("tab", { name: /Remediation Workflow/i }));
    expect(await screen.findByTestId("remediation-summary")).toBeTruthy();
    expect(screen.getByText(/Analyst Claimed Fixed/i)).toBeTruthy();
    expect(screen.getByText(/System Scan-Verified Risk Removed/i)).toBeTruthy();

    // Switch to Lookalikes & DNS Hygiene tab
    fireEvent.click(screen.getByRole("tab", { name: /Lookalikes & DNS Hygiene/i }));
    expect(await screen.findByText("dem0bank.test")).toBeTruthy();
    expect(screen.getByText(/promo\.demobank\.test/i)).toBeTruthy();
  });
});
