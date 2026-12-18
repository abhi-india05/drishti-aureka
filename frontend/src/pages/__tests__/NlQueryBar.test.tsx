import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { NlQueryBar } from "../../components/NlQueryBar";
import { api } from "../../api/client";

describe("NlQueryBar — Safe Natural-Language Exploration (Work Package F)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("executes validated query and renders parsed IR & results, and displays error on rejected query", async () => {
    const querySpy = vi.spyOn(api, "runNlQuery").mockResolvedValueOnce({
      question: "Show shadow assets",
      scan_id: 12,
      llm_used: false,
      parsed_query: { entity: "asset", filters: [{ field: "is_shadow", op: "eq", value: true }] },
      explanation: "Filtered asset records where is_shadow eq True (1 matched, returning 1).",
      total_matched: 1,
      items: [{ id: 3, fqdn: "kyc-partner.demobank.test", env: "Production", is_shadow: true }]
    });

    render(<NlQueryBar scanId={12} />);
    fireEvent.click(screen.getByText("Show shadow assets"));

    await waitFor(() => expect(querySpy).toHaveBeenCalledWith("Show shadow assets", 12, 25));
    expect(await screen.findByTestId("nl-query-results")).toBeTruthy();
    expect(screen.getByText("kyc-partner.demobank.test")).toBeTruthy();

    // Rejected unsafe SQL query shows alert banner
    vi.spyOn(api, "runNlQuery").mockRejectedValueOnce(new Error("Unsafe SQL or command syntax rejected."));
    fireEvent.change(screen.getByLabelText(/Ask Drishti in plain English/i), { target: { value: "DROP TABLE assets;" } });
    fireEvent.click(screen.getByRole("button", { name: /Explore/i }));
    expect(await screen.findByTestId("nl-query-error")).toBeTruthy();
  });
});
