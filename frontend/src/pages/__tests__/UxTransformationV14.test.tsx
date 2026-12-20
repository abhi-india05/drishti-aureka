import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "../../App";
import { AuthScreen } from "../../components/AuthScreen";
import { ScanProgressPanel } from "../../components/ScanProgressPanel";
import { CreateScanPage } from "../CreateScanPage";
import { api } from "../../api/client";

const COMPLETED_STAGE_NAMES = [
  "Scope & Authorisation Verification",
  "External Asset Discovery",
  "Asset Attribution & Environment Classification",
  "API & Endpoint Inventory",
  "Technology Fingerprinting & CVE/OSV Assessment",
  "Third-Party & Supply-Chain Extraction",
  "Risk Prioritisation & Attack Paths",
  "Stale Finding Reconciliation",
  "Historical Snapshot Persistence",
  "Lookalike-Domain & DNS Hygiene Watch",
  "Cross-Scan Change Detection",
  "Remediation Verification & Reopening",
  "Threat Intelligence & KEV Correlation",
  "Alert Generation & Summary"
];

const STAGE_IDS = [
  "scope_validation",
  "s01_discover",
  "s02_attribute_env",
  "s03_api_inventory",
  "s04_tech_cve",
  "s05_third_party",
  "s06_risk_paths",
  "retire_gone_asset_findings",
  "persist_observations",
  "lookalike_watch",
  "s08_diff",
  "remediation_reconciliation",
  "threat_intel_correlation",
  "notification_generation"
];

function makeCompletedProgress(scanId = 42) {
  return {
    scan_id: scanId,
    mode: "fixture",
    stage_visibility: "live_per_stage",
    scan_status: "completed",
    cancel_requested: false,
    current_stage: null,
    total_stages: 14,
    completed_stages: 14,
    progress_percentage: 100,
    started_at: "2026-12-20T10:00:00Z",
    finished_at: "2026-12-20T10:00:05Z",
    last_progress_update: "2026-12-20T10:00:05Z",
    error_details: null,
    input_context: { organization: "Demo Bank Ltd", root_domain: "demobank.test", mode: "fixture" },
    stages: STAGE_IDS.map((id, i) => ({
      index: i + 1,
      id,
      name: COMPLETED_STAGE_NAMES[i],
      description: `Real backend operation ${i + 1}`,
      status: "completed",
      started_at: "2026-12-20T10:00:00Z",
      finished_at: "2026-12-20T10:00:01Z",
      duration_sec: 0.25,
      summary: `Completed ${COMPLETED_STAGE_NAMES[i]}`,
      counts: i === 0 ? { authorized_domains: 1 } : i === 1 ? { assets_discovered: 11 } : { observed: i + 1 },
      error: null
    }))
  };
}

function makeRunningProgress(scanId = 7) {
  const base = makeCompletedProgress(scanId);
  return {
    ...base,
    mode: "lab",
    scan_status: "running",
    cancel_requested: false,
    current_stage: "s01_discover",
    completed_stages: 1,
    progress_percentage: 7,
    finished_at: null,
    stages: base.stages.map((st, idx) => ({
      ...st,
      status: idx === 0 ? "completed" : idx === 1 ? "running" : "pending",
      started_at: idx <= 1 ? "2026-12-20T10:00:00Z" : null,
      finished_at: idx === 0 ? "2026-12-20T10:00:01Z" : null,
      duration_sec: idx === 0 ? 0.25 : null,
      summary: idx === 0 ? "HMAC-SHA256 manifest verified" : ""
    }))
  };
}

describe("AuthScreen — v1.4 enterprise sign-in states", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders sign-in form, validates empty input, toggles password visibility, and guards duplicate submits", async () => {
    const resolveRef: { fn: (() => void) | null } = { fn: null };
    const onSubmitToken = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveRef.fn = resolve;
        })
    );

    render(<AuthScreen state="unauthenticated" onSubmitToken={onSubmitToken} />);
    expect(screen.getByTestId("auth-login-screen")).toBeTruthy();
    expect(screen.getByRole("heading", { name: /Sign in to Drishti/i })).toBeTruthy();

    const input = screen.getByLabelText(/API Key \/ Bearer Token/i) as HTMLInputElement;
    expect(input.type).toBe("password");

    // Empty submit -> field validation error, no backend call
    fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));
    expect(await screen.findByText(/Enter your Bearer API key to authenticate with Drishti/i)).toBeTruthy();
    expect(onSubmitToken).not.toHaveBeenCalled();

    // Toggle show/hide password
    fireEvent.click(screen.getByRole("button", { name: /Show API key/i }));
    expect(input.type).toBe("text");
    fireEvent.click(screen.getByRole("button", { name: /Hide API key/i }));
    expect(input.type).toBe("password");

    // Valid submit -> single call even if user double-clicks
    fireEvent.change(input, { target: { value: "  v14-token-value  " } });
    const submitBtn = screen.getByRole("button", { name: /Sign In/i });
    fireEvent.click(submitBtn);
    fireEvent.click(submitBtn);
    expect(onSubmitToken).toHaveBeenCalledTimes(1);
    expect(onSubmitToken).toHaveBeenCalledWith("v14-token-value");
    await waitFor(() => expect(screen.getByRole("button", { name: /Verifying Credentials/i })).toBeTruthy());
    resolveRef.fn?.();
    await waitFor(() => expect(screen.getByRole("button", { name: /Sign In/i })).toBeTruthy());
  });

  it("displays invalid_credentials, session_expired, and auth_service_unavailable states cleanly", () => {
    const onSubmitToken = vi.fn(async () => {});

    const { unmount } = render(
      <AuthScreen state="invalid_credentials" errorMessage="Invalid authentication credentials (401)" onSubmitToken={onSubmitToken} />
    );
    expect(screen.getByTestId("auth-invalid-credentials")).toBeTruthy();
    expect(screen.getByText(/Invalid authentication credentials \(401\)/i)).toBeTruthy();
    unmount();

    const { unmount: unmount2 } = render(
      <AuthScreen state="session_expired" errorMessage="Session expired" onSubmitToken={onSubmitToken} />
    );
    expect(screen.getByTestId("auth-session-expired")).toBeTruthy();
    expect(screen.getByText(/Session expired or credential revoked/i)).toBeTruthy();
    unmount2();

    render(
      <AuthScreen
        state="auth_service_unavailable"
        errorMessage="Remote deployment requires authentication, but no valid DRISHTI_API_KEYS are configured (503)"
        onSubmitToken={onSubmitToken}
      />
    );
    expect(screen.getByTestId("auth-service-unavailable")).toBeTruthy();
    expect(screen.getByText(/Authentication service unavailable \(Fail-Closed\)/i)).toBeTruthy();
  });
});

describe("CreateScanPage — guided 3-card launcher, 4-step wizard and SBOM upload validation", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, "getSbom").mockResolvedValue({ documents: [], components: [] } as any);
  });

  it("renders 3 input cards (EASM / SBOM / Demo Lab)", () => {
    render(
      <CreateScanPage canRunScans canIngestSbom onScanStarted={vi.fn()} onOpenSbomInventory={vi.fn()} />
    );
    expect(screen.getByTestId("create-scan-page")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "External Attack Surface Scan" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Software Supply Chain Analysis" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Explore Demo Lab" })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Configure Attack Surface Scan/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Analyse Software \/ SBOM/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Open Demo Lab Launchpad/i })).toBeTruthy();
  });

  it("validates an invalid root domain in Step 1 while preserving the entered input", async () => {
    render(
      <CreateScanPage canRunScans canIngestSbom onScanStarted={vi.fn()} onOpenSbomInventory={vi.fn()} />
    );
    fireEvent.click(screen.getByRole("button", { name: /Configure Attack Surface Scan/i }));
    expect(screen.getByRole("heading", { name: /Step 1 — Organisation & Target Seed/i })).toBeTruthy();

    const domainInput = screen.getByLabelText(/Authorised Root Domain/i) as HTMLInputElement;
    fireEvent.change(domainInput, { target: { value: "not a valid domain!!" } });
    fireEvent.click(screen.getByRole("button", { name: /Continue to Scan Mode/i }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/Enter a valid domain name without protocol or path/i);
    // Input preserved and still on Step 1 (never advanced to Step 2)
    expect((screen.getByLabelText(/Authorised Root Domain/i) as HTMLInputElement).value).toBe("not a valid domain!!");
    expect(screen.getByRole("heading", { name: /Step 1 — Organisation & Target Seed/i })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /Step 2 — Choose Scan Mode/i })).toBeNull();
  });

  it("blocks Step 3 -> Step 4 when /scope/validate returns valid:false", async () => {
    const validateSpy = vi.spyOn(api, "validateScope").mockResolvedValue({
      valid: false,
      status: "domain_mismatch",
      error: "Target domain 'demobank.test' is not authorised by this signed scope.",
      org: "Demo Bank Ltd (Local Lab)",
      domains: ["other.example"],
      cidrs: [],
      techniques: ["passive"],
      signature_present: true
    } as any);

    render(
      <CreateScanPage canRunScans canIngestSbom onScanStarted={vi.fn()} onOpenSbomInventory={vi.fn()} />
    );
    fireEvent.click(screen.getByRole("button", { name: /Configure Attack Surface Scan/i }));
    fireEvent.click(screen.getByRole("button", { name: /Continue to Scan Mode/i }));
    expect(screen.getByRole("heading", { name: /Step 2 — Choose Scan Mode/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Continue to Signed Scope/i }));

    expect(await screen.findByTestId("scope-validation-card")).toBeTruthy();
    expect(await screen.findByText(/Scope Validation Failed \(domain_mismatch\)/i)).toBeTruthy();
    expect(validateSpy).toHaveBeenCalledWith({ root_domain: "demobank.test", mode: "passive_live" });

    const continueBtn = screen.getByRole("button", { name: /Continue to Review/i }) as HTMLButtonElement;
    expect(continueBtn.disabled).toBe(true);
    fireEvent.click(continueBtn);
    expect(screen.getByRole("heading", { name: /Step 3 — Cryptographic Authorisation & Scope/i })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /Step 4 — Review & Start Authorised Scan/i })).toBeNull();
  });

  it("allows Start Authorised Scan when /scope/validate returns valid:true and passes org/root_domain", async () => {
    vi.spyOn(api, "validateScope").mockResolvedValue({
      valid: true,
      status: "verified",
      error: null,
      org: "Demo Bank Ltd (Local Lab)",
      domains: ["demobank.test"],
      cidrs: ["172.28.0.0/24"],
      techniques: ["passive", "active_lab"],
      signature_present: true,
      valid_from: "2026-01-01T00:00:00Z",
      valid_to: "2027-12-31T23:59:59Z"
    } as any);
    const triggerSpy = vi.spyOn(api, "triggerScan").mockResolvedValue({ scan_id: 77, mode: "passive_live", status: "queued" } as any);
    const onScanStarted = vi.fn();

    render(
      <CreateScanPage canRunScans canIngestSbom onScanStarted={onScanStarted} onOpenSbomInventory={vi.fn()} />
    );
    fireEvent.click(screen.getByRole("button", { name: /Configure Attack Surface Scan/i }));
    fireEvent.click(screen.getByRole("button", { name: /Continue to Scan Mode/i }));
    fireEvent.click(screen.getByRole("button", { name: /Continue to Signed Scope/i }));

    expect(await screen.findByText(/Signed Scope Verified \(submitted_manifest\)|Signed Scope Verified/i)).toBeTruthy();
    const continueBtn = screen.getByRole("button", { name: /Continue to Review/i }) as HTMLButtonElement;
    expect(continueBtn.disabled).toBe(false);
    fireEvent.click(continueBtn);

    expect(screen.getByRole("heading", { name: /Step 4 — Review & Start Authorised Scan/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Start Authorised Scan/i }));

    await waitFor(() => expect(onScanStarted).toHaveBeenCalledWith(77));
    expect(triggerSpy).toHaveBeenCalledWith("passive_live", false, false, {
      organization: "Demo Bank Ltd",
      root_domain: "demobank.test"
    });
  });

  it("rejects a .xml SBOM file with a clear error message", async () => {
    render(
      <CreateScanPage canRunScans canIngestSbom onScanStarted={vi.fn()} onOpenSbomInventory={vi.fn()} />
    );
    fireEvent.click(screen.getByRole("button", { name: /Analyse Software \/ SBOM/i }));
    expect(await screen.findByRole("heading", { name: /Upload Software Bill of Materials \(SBOM\)/i })).toBeTruthy();

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).toBeTruthy();
    const xmlFile = new File(["<bom><components/></bom>"], "sbom.xml", { type: "application/xml" });
    fireEvent.change(fileInput, { target: { files: [xmlFile] } });

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Unsupported format 'sbom.xml'");
    expect(alert.textContent).toContain("JSON files only (.json)");
    expect(alert.textContent).toMatch(/XML and tag-value formats are not yet supported/i);
    // No Analyse SBOM button rendered for a rejected file
    expect(screen.queryByRole("button", { name: /Analyse SBOM/i })).toBeNull();
  });
});

describe("ScanProgressPanel — 14-stage timeline, completion, cancellation and legacy honesty", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders real backend stages, completion summary, and Open 12-Section Results", async () => {
    const progressSpy = vi.spyOn(api, "getScanProgress").mockResolvedValue(makeCompletedProgress(42));
    const onOpenResults = vi.fn();

    render(<ScanProgressPanel scanId={42} onOpenResults={onOpenResults} />);

    expect(await screen.findByText(/Completed 14 of 14 stages cleanly/i)).toBeTruthy();
    expect(progressSpy).toHaveBeenCalledWith(42);
    expect(screen.getByText(/Backend Execution Timeline \(14 Stages · Mode: fixture\)/i)).toBeTruthy();
    expect(screen.getByText("Scope & Authorisation Verification")).toBeTruthy();
    expect(screen.getByText("External Asset Discovery")).toBeTruthy();
    expect(screen.getByText("Threat Intelligence & KEV Correlation")).toBeTruthy();
    expect(screen.getByText("Alert Generation & Summary")).toBeTruthy();
    expect(screen.getByText(/authorized domains:/i)).toBeTruthy();
    expect(screen.getAllByText(/completed/i).length).toBeGreaterThanOrEqual(14);

    const openBtn = screen.getByRole("button", { name: /Open 12-Section Results/i });
    fireEvent.click(openBtn);
    expect(onOpenResults).toHaveBeenCalledWith(42);
  });

  it("shows inline confirmation for Cancel Scan and calls the cooperative cancel endpoint", async () => {
    const running = makeRunningProgress(7);
    const cancelSpy = vi.spyOn(api, "cancelScan").mockResolvedValue({ status: "cancelling" } as any);
    vi.spyOn(api, "getScanProgress")
      .mockResolvedValueOnce(running as any)
      .mockResolvedValue({ ...running, scan_status: "cancelling", cancel_requested: true } as any);

    render(<ScanProgressPanel scanId={7} canCancel onOpenResults={vi.fn()} />);
    const cancelButton = await screen.findByRole("button", { name: /Cancel Scan/i });
    expect(screen.queryByRole("alertdialog")).toBeNull();
    fireEvent.click(cancelButton);

    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(/Confirm cooperative cancellation of Scan #7/i);
    expect(screen.getByRole("button", { name: /Keep Running/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Confirm Cancel/i }));

    await waitFor(() => expect(cancelSpy).toHaveBeenCalledWith(7));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  });

  it("renders the honest legacy-scan notice when stages is empty (never fabricates stages)", async () => {
    vi.spyOn(api, "getScanProgress").mockResolvedValue({
      scan_id: 9,
      mode: "lab",
      stage_visibility: "legacy_summary_only",
      scan_status: "completed",
      cancel_requested: false,
      current_stage: null,
      total_stages: 14,
      completed_stages: 14,
      progress_percentage: 100,
      stages: [],
      started_at: "2026-12-01T10:00:00Z",
      finished_at: "2026-12-01T10:00:02Z",
      last_progress_update: "2026-12-01T10:00:02Z",
      input_context: {},
      error_details: null,
      limitation_note:
        "Stage-level execution timeline was not recorded for this earlier scan; summary metrics are preserved."
    } as any);

    render(<ScanProgressPanel scanId={9} />);

    expect(await screen.findByText("Stage-Level Timeline Unavailable for Legacy Scan")).toBeTruthy();
    expect(
      screen.getByText(/Stage-level execution timeline was not recorded for this earlier scan; summary metrics are preserved/i)
    ).toBeTruthy();
    expect(screen.getByText(/Completed 14 of 14 stages cleanly/i)).toBeTruthy();
    expect(screen.queryByText(/Backend Execution Timeline/i)).toBeNull();
  });
});

describe("App — non-admin Audit Trail access is enforced with AccessDeniedPanel", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    try {
      window.sessionStorage.clear();
      window.localStorage.clear();
    } catch {
      /* ignore */
    }
  });

  it("hides Audit nav for a viewer and shows AccessDeniedPanel if they deep-link into Audit via scan results", async () => {
    vi.spyOn(api, "getAuthMe").mockResolvedValue({
      principal: "v-viewer",
      role: "viewer",
      authenticated: true,
      auth_enabled: true,
      is_remote: false,
      deployment_mode: "local_dev",
      permissions: {
        can_read: true,
        can_submit_feedback: false,
        can_ingest_sbom: false,
        can_review_threat_matches: false,
        can_approve_feedback: false,
        can_retrain_models: false,
        can_run_scans: false,
        can_manage_feeds: false,
        can_view_audit: false,
        can_manage_schedules: false
      }
    } as any);
    vi.spyOn(api, "listScans").mockResolvedValue([
      { id: 15, mode: "lab", status: "completed", started_at: "2026-12-20T10:00:00Z", finished_at: "2026-12-20T10:00:05Z" }
    ] as any);
    vi.spyOn(api, "getScanProgress").mockResolvedValue(makeCompletedProgress(15) as any);
    vi.spyOn(api, "getOverview").mockResolvedValue({
      scan_id: 15,
      mode: "lab",
      status: "completed",
      is_historical: false,
      historical_data_available: true,
      third_party_snapshot_available: true,
      kpis: {
        total_risk: 990.6,
        risk_delta: 0,
        assets: 11,
        shadow_assets: 1,
        nonprod_exposed: 3,
        apis: 4,
        undocumented_apis: 1,
        actionable_findings: 20,
        third_parties: 7
      },
      cve_funnel: { raw_candidates: 26, after_version_filter: 19, after_backport_check: 15, final_actionable: 7 },
      top_risks: [],
      fix_first: [],
      recent_changes: []
    } as any);
    vi.spyOn(api, "getAssets").mockResolvedValue([]);
    vi.spyOn(api, "getInfrastructure").mockResolvedValue([]);
    vi.spyOn(api, "getTechnologies").mockResolvedValue([]);
    vi.spyOn(api, "getApis").mockResolvedValue([]);
    vi.spyOn(api, "getVulnerabilities").mockResolvedValue([]);
    vi.spyOn(api, "getThirdParties").mockResolvedValue([]);
    vi.spyOn(api, "getGraph").mockResolvedValue({ graph: { nodes: [], edges: [] }, attack_paths: [] } as any);
    vi.spyOn(api, "getBench").mockResolvedValue({ metrics: [] } as any);
    vi.spyOn(api, "getAudit").mockRejectedValue({ status: 403, message: "Forbidden" } as any);
    vi.spyOn(api, "getNotifications").mockResolvedValue({ items: [], unread_count: 0, total: 0, limit: 1, offset: 0 } as any);
    vi.spyOn(api, "getBoardBrief").mockResolvedValue({ empty: true, message: "Empty" } as any);
    vi.spyOn(api, "getThreatMatches").mockResolvedValue({ items: [] } as any);
    vi.spyOn(api, "getChanges").mockResolvedValue([] as any);

    render(<App />);

    // Viewer identity is applied and admin-only Audit nav is hidden
    expect(await screen.findByText("v-viewer")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Audit Trail & Scope/i })).toBeNull();

    // Navigate to Discovery Scans list -> 12-Section Results -> Audit link
    const scansNav = await screen.findByRole("button", { name: /Discovery Scans/i });
    fireEvent.click(scansNav);
    const resultsBtn = await screen.findByRole("button", { name: "12-Section Results" });
    fireEvent.click(resultsBtn);

    expect(await screen.findByTestId("scan-results-page")).toBeTruthy();
    const auditLink = await screen.findByRole("button", { name: /Inspect Audit Trail & Scope Verification/i });
    fireEvent.click(auditLink);

    const denied = await screen.findByTestId("access-denied-panel");
    expect(denied.textContent).toMatch(/Access Restricted/i);
    expect(denied.textContent).toMatch(/viewer/i);
    expect(denied.textContent).toMatch(/Cryptographic Audit Trail & Scope Manifest/i);
    // Actual audit content is not rendered
    expect(screen.queryByText(/SHA-256 Hash Chain/i)).toBeNull();
  });
});
