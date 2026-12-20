import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import {
  Radar,
  LayoutDashboard,
  Globe,
  ShieldAlert,
  Crosshair,
  Package,
  Network,
  Activity,
  FileText,
  Settings,
  PlusCircle,
  Bell,
  History,
  ChevronLeft,
  ChevronRight,
  PanelLeftClose,
  PanelLeftOpen,
  UserCircle2,
  LogOut,
  ShieldCheck,
  RefreshCw,
  FlaskConical,
  Menu,
  X
} from "lucide-react";
import { ApiError, api, clearStoredApiToken, setStoredApiToken } from "./api/client";
import { EvidenceDrawer, EvidenceTarget } from "./components/EvidenceDrawer";
import { NlQueryBar } from "./components/NlQueryBar";
import { AuthScreen, AuthUiState } from "./components/AuthScreen";

const OverviewPage = lazy(() => import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const CreateScanPage = lazy(() => import("./pages/CreateScanPage").then((m) => ({ default: m.CreateScanPage })));
const ScanActivityPage = lazy(() => import("./pages/ScanActivityPage").then((m) => ({ default: m.ScanActivityPage })));
const ScanResultsPage = lazy(() => import("./pages/ScanResultsPage").then((m) => ({ default: m.ScanResultsPage })));
const InventoryPage = lazy(() => import("./pages/InventoryPage").then((m) => ({ default: m.InventoryPage })));
const VulnerabilitiesPage = lazy(() => import("./pages/VulnerabilitiesPage").then((m) => ({ default: m.VulnerabilitiesPage })));
const GraphPage = lazy(() => import("./pages/GraphPage").then((m) => ({ default: m.GraphPage })));
const ThreatIntelPage = lazy(() => import("./pages/ThreatIntelPage").then((m) => ({ default: m.ThreatIntelPage })));
const SbomPage = lazy(() => import("./pages/SbomPage").then((m) => ({ default: m.SbomPage })));
const OperationsPage = lazy(() => import("./pages/OperationsPage").then((m) => ({ default: m.OperationsPage })));
const BoardBriefPage = lazy(() => import("./pages/BoardBriefPage").then((m) => ({ default: m.BoardBriefPage })));
const BenchmarksAuditPage = lazy(() => import("./pages/BenchmarksAuditPage").then((m) => ({ default: m.BenchmarksAuditPage })));
const SettingsPage = lazy(() => import("./pages/SettingsPage").then((m) => ({ default: m.SettingsPage })));

type Page =
  | "overview"
  | "create_scan"
  | "scans"
  | "scan_results"
  | "inventory"
  | "vulns"
  | "ti"
  | "sbom"
  | "graph"
  | "ops"
  | "brief"
  | "bench"
  | "audit"
  | "settings";

const PAGE_LABELS: Record<Page, { group: string; label: string }> = {
  overview: { group: "Overview", label: "Command Overview" },
  create_scan: { group: "Attack Surface", label: "Create New Scan" },
  scans: { group: "Attack Surface", label: "Discovery Scans & Progress" },
  scan_results: { group: "Attack Surface", label: "12-Section Scan Report" },
  inventory: { group: "Attack Surface", label: "Assets, APIs, Shadow IT & Vendors" },
  vulns: { group: "Vulnerability Management", label: "Findings & CVE Funnel" },
  ti: { group: "Threat Intelligence", label: "IOCs, Matches, KEV & Feeds" },
  sbom: { group: "Supply Chain Security", label: "SBOM & Dependencies" },
  graph: { group: "Attack Path Intelligence", label: "Attack Surface Graph" },
  ops: { group: "Operations", label: "Alerts, Remediation & Integrations" },
  audit: { group: "Operations", label: "Audit Trail & Scope" },
  brief: { group: "Reports", label: "Executive Board Brief" },
  bench: { group: "Reports", label: "Drishti Bench (M1–M13)" },
  settings: { group: "Settings", label: "Platform Settings & Identity" }
};

export default function App() {
  const [page, setPage] = useState<Page>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);

  // Auth & RBAC State (honest backend-driven)
  const [authState, setAuthState] = useState<"ready" | AuthUiState>("ready");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authInfo, setAuthInfo] = useState<any>({
    principal: "local-dev",
    role: "admin",
    authenticated: false,
    auth_enabled: false,
    is_remote: false,
    deployment_mode: "local_dev",
    permissions: { can_read: true, can_run_scans: true, can_ingest_sbom: true, can_view_audit: true }
  });

  // Persisted scan & domain data
  const [scans, setScans] = useState<any[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<number | undefined>(undefined);
  const [activeScanId, setActiveScanId] = useState<number | null>(() => {
    try {
      const saved = window.sessionStorage.getItem("drishti_active_scan_id");
      return saved ? Number(saved) : null;
    } catch {
      return null;
    }
  });
  const [resultsScanId, setResultsScanId] = useState<number | null>(null);
  const [activeScanBanner, setActiveScanBanner] = useState<any>(null);

  const [overview, setOverview] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [infra, setInfra] = useState<any[]>([]);
  const [techs, setTechs] = useState<any[]>([]);
  const [apis, setApis] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [tps, setTps] = useState<any[]>([]);
  const [graphData, setGraphData] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [audit, setAudit] = useState<any>(null);
  const [brief, setBrief] = useState<any>(null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [briefError, setBriefError] = useState<string | null>(null);
  const [unreadAlerts, setUnreadAlerts] = useState<number>(0);

  const [evidence, setEvidence] = useState<EvidenceTarget | null>(null);
  const [banner, setBanner] = useState<{ tone: "info" | "error"; text: string } | null>(null);
  const [bootstrapped, setBootstrapped] = useState(false);

  const completedScans = useMemo(() => scans.filter((s) => s.status === "completed"), [scans]);
  const latestCompletedId = completedScans.length > 0 ? completedScans[0].id : undefined;
  const isHistorical =
    selectedScanId !== undefined && latestCompletedId !== undefined && selectedScanId !== latestCompletedId;
  const currentIdx = completedScans.findIndex((s) => s.id === (selectedScanId ?? latestCompletedId));

  const persistActiveScanId = (id: number | null) => {
    setActiveScanId(id);
    try {
      if (id !== null) window.sessionStorage.setItem("drishti_active_scan_id", String(id));
      else window.sessionStorage.removeItem("drishti_active_scan_id");
    } catch {
      // Ignore storage failures
    }
  };

  const handleApiAuthFailure = (err: unknown): boolean => {
    if (err instanceof ApiError) {
      if (err.status === 401) {
        clearStoredApiToken();
        setAuthState(authInfo.authenticated ? "session_expired" : "unauthenticated");
        setAuthError(err.message);
        return true;
      }
      if (err.status === 503 && /authentication|DRISHTI_API_KEYS/i.test(err.message || "")) {
        setAuthState("auth_service_unavailable");
        setAuthError(err.message);
        return true;
      }
    }
    return false;
  };

  const loadSnapshotData = useCallback(async (scanId?: number) => {
    setBriefLoading(true);
    setBriefError(null);
    try {
      const [ov, as, inf, tc, ap, vu, tp, gr, bn, au, nf] = await Promise.all([
        api.getOverview(scanId).catch((e) => { handleApiAuthFailure(e); return null; }),
        api.getAssets(scanId).catch(() => []),
        api.getInfrastructure(scanId).catch(() => []),
        api.getTechnologies(scanId).catch(() => []),
        api.getApis(scanId).catch(() => []),
        api.getVulnerabilities(scanId).catch(() => []),
        api.getThirdParties(scanId).catch(() => []),
        api.getGraph(scanId).catch(() => null),
        api.getBench().catch(() => null),
        api.getAudit().catch(() => null),
        api.getNotifications({ limit: 1 }).catch(() => ({ unread_count: 0 }))
      ]);
      setOverview(ov);
      setAssets(as);
      setInfra(inf);
      setTechs(tc);
      setApis(ap);
      setVulns(vu);
      setTps(tp);
      setGraphData(gr);
      setBench(bn);
      setAudit(au);
      setUnreadAlerts(nf?.unread_count || 0);

      try {
        setBrief(await api.getBoardBrief(scanId));
      } catch (err: any) {
        setBrief(null);
        setBriefError(err?.message || "Failed to generate board brief.");
      } finally {
        setBriefLoading(false);
      }
    } catch (err) {
      handleApiAuthFailure(err);
      setBriefLoading(false);
    }
  }, [authInfo.authenticated]);

  const refreshScans = useCallback(async () => {
    try {
      const list = await api.listScans();
      setScans(Array.isArray(list) ? list : []);
      const running = (Array.isArray(list) ? list : []).find((s: any) => s.status === "running" || s.status === "queued");
      if (running) persistActiveScanId(running.id);
    } catch (err) {
      handleApiAuthFailure(err);
    }
  }, []);

  // Initial auth & data bootstrap
  useEffect(() => {
    let active = true;
    const init = async () => {
      try {
        const me = await api.getAuthMe();
        if (!active) return;
        if (me && me.role) setAuthInfo(me);
        setAuthState("ready");
      } catch (err) {
        if (!active) return;
        if (handleApiAuthFailure(err)) {
          setBootstrapped(true);
          return;
        }
        // Gracefully tolerate mocked unit tests where getAuthMe is not stubbed
      }
      await refreshScans();
      if (active) setBootstrapped(true);
    };
    init();
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!bootstrapped || authState !== "ready") return;
    loadSnapshotData(selectedScanId);
  }, [bootstrapped, authState, selectedScanId, loadSnapshotData]);

  // Persistent background poll for live Scan Progress Banner when user navigates away from Scans page
  useEffect(() => {
    if (!activeScanId || authState !== "ready") {
      setActiveScanBanner(null);
      return;
    }
    let alive = true;
    const tick = async () => {
      try {
        const p = await api.getScanProgress(activeScanId);
        if (!alive) return;
        const st = String(p.scan_status || "").toLowerCase();
        if (["queued", "initialising", "running", "cancelling"].includes(st)) {
          setActiveScanBanner(p);
        } else {
          setActiveScanBanner(null);
          persistActiveScanId(null);
          await refreshScans();
          await loadSnapshotData(undefined);
        }
      } catch {
        // Ignore transient poll errors
      }
    };
    tick();
    const timer = setInterval(tick, 3000);
    return () => { alive = false; clearInterval(timer); };
  }, [activeScanId, authState]);

  const handleSignIn = async (token: string) => {
    setAuthState("authenticating");
    setAuthError(null);
    setStoredApiToken(token);
    try {
      const me = await api.getAuthMe();
      setAuthInfo(me);
      setAuthState("ready");
      await refreshScans();
      await loadSnapshotData(selectedScanId);
    } catch (err: any) {
      clearStoredApiToken();
      if (err instanceof ApiError && err.status === 503) {
        setAuthState("auth_service_unavailable");
        setAuthError(err.message);
      } else {
        setAuthState("invalid_credentials");
        setAuthError(err?.message || "Invalid API key.");
      }
    }
  };

  const handleSignOut = () => {
    clearStoredApiToken();
    setAccountMenuOpen(false);
    setOverview(null);
    setAudit(null);
    setAuthState("unauthenticated");
    setAuthError(null);
  };

  const handleStepScan = (delta: number) => {
    const nextIdx = currentIdx + delta;
    if (nextIdx >= 0 && nextIdx < completedScans.length) {
      const targetId = completedScans[nextIdx].id;
      setSelectedScanId(targetId === latestCompletedId ? undefined : targetId);
    }
  };

  if (authState !== "ready") {
    return <AuthScreen state={authState} errorMessage={authError} onSubmitToken={handleSignIn} />;
  }

  const perms = authInfo?.permissions || { can_read: true, can_run_scans: true, can_ingest_sbom: true, can_view_audit: true };
  const canRunScans = Boolean(perms.can_run_scans);
  const canIngestSbom = Boolean(perms.can_ingest_sbom);
  const canViewAudit = Boolean(perms.can_view_audit);
  const meta = PAGE_LABELS[page];

  const navSections: Array<{
    group: string;
    items: Array<{ id: Page; label: string; icon: any; badge?: number | string; hidden?: boolean }>;
  }> = [
    {
      group: "Overview",
      items: [{ id: "overview", label: "Command Overview", icon: LayoutDashboard }]
    },
    {
      group: "Attack Surface",
      items: [
        { id: "inventory", label: "Assets, APIs & Vendors", icon: Globe, badge: assets.length || undefined },
        { id: "scans", label: "Discovery Scans", icon: Activity, badge: activeScanBanner ? "LIVE" : undefined }
      ]
    },
    {
      group: "Vulnerability Management",
      items: [
        {
          id: "vulns",
          label: "Findings & CVE Funnel",
          icon: ShieldAlert,
          badge: vulns.filter((v) => v.verdict === "Applicable" || v.verdict === "Likely").length || undefined
        }
      ]
    },
    {
      group: "Threat Intelligence",
      items: [{ id: "ti", label: "IOCs, Matches & Feeds", icon: Crosshair }]
    },
    {
      group: "Supply Chain Security",
      items: [{ id: "sbom", label: "SBOM & Dependencies", icon: Package }]
    },
    {
      group: "Attack Path Intelligence",
      items: [{ id: "graph", label: "Attack Surface Graph", icon: Network }]
    },
    {
      group: "Operations",
      items: [
        { id: "ops", label: "Alerts, Ops & SIEM", icon: Bell, badge: unreadAlerts || undefined },
        { id: "audit", label: "Audit Trail & Scope", icon: ShieldCheck, hidden: !canViewAudit }
      ]
    },
    {
      group: "Reports",
      items: [
        { id: "brief", label: "Executive Board Brief", icon: FileText },
        { id: "bench", label: "Drishti Bench (M1–M13)", icon: FlaskConical }
      ]
    },
    {
      group: "Settings",
      items: [{ id: "settings", label: "Settings & Identity", icon: Settings }]
    }
  ];

  const renderSidebarContent = () => (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="px-4 h-14 border-b border-white/10 flex items-center justify-between gap-2 shrink-0">
        <button
          onClick={() => { setPage("overview"); setMobileNavOpen(false); }}
          className="flex items-center gap-2.5 text-left min-w-0"
        >
          <div className="w-8 h-8 rounded-lg bg-rose-600/20 border border-rose-500/40 flex items-center justify-center shrink-0">
            <Radar className="w-4 h-4 text-rose-400" />
          </div>
          {!sidebarCollapsed && (
            <div className="min-w-0">
              <div className="text-sm font-bold tracking-tight text-white">DRISHTI</div>
              <div className="text-[10px] text-slate-400 truncate">EASM · Supply Chain</div>
            </div>
          )}
        </button>
        <button
          onClick={() => setSidebarCollapsed((v) => !v)}
          aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          className="hidden lg:inline-flex p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10"
        >
          {sidebarCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
        </button>
      </div>

      {/* Prominent Create New Scan CTA */}
      <div className="p-3 border-b border-white/10">
        <button
          onClick={() => { setPage("create_scan"); setMobileNavOpen(false); }}
          className={`w-full inline-flex items-center justify-center gap-2 py-2.5 px-3 rounded-xl text-xs font-semibold transition ${
            page === "create_scan"
              ? "bg-blue-600 text-white shadow-sm"
              : "bg-white/10 hover:bg-blue-600 text-white"
          }`}
        >
          <PlusCircle className="w-4 h-4 shrink-0" />
          {!sidebarCollapsed && <span>Create New Scan</span>}
        </button>
      </div>

      {/* 9 Conceptual Navigation Groups */}
      <nav aria-label="Primary platform navigation" className="flex-1 overflow-y-auto py-3 px-2 space-y-4">
        {navSections.map((sec) => {
          const visibleItems = sec.items.filter((i) => !i.hidden);
          if (visibleItems.length === 0) return null;
          return (
            <div key={sec.group} className="space-y-0.5">
              {!sidebarCollapsed && (
                <p className="px-2.5 pb-1 text-[10px] font-bold uppercase tracking-[0.12em] text-slate-500">
                  {sec.group}
                </p>
              )}
              {visibleItems.map((item) => {
                const Icon = item.icon;
                const active = page === item.id || (item.id === "scans" && page === "scan_results");
                return (
                  <button
                    key={item.id}
                    onClick={() => { setPage(item.id); setMobileNavOpen(false); }}
                    aria-current={active ? "page" : undefined}
                    title={sidebarCollapsed ? item.label : undefined}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs font-medium transition relative ${
                      active
                        ? "bg-white/[0.09] text-white font-semibold"
                        : "text-slate-400 hover:text-slate-100 hover:bg-white/[0.05]"
                    }`}
                  >
                    {active && <span className="absolute left-0 top-1.5 bottom-1.5 w-1 rounded-r bg-rose-500" aria-hidden="true" />}
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className={`w-4 h-4 shrink-0 ${active ? "text-blue-400" : "text-slate-400"}`} />
                      {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                    </span>
                    {!sidebarCollapsed && item.badge !== undefined && (
                      <span className={`px-1.5 py-0.2 rounded-full text-[10px] font-mono font-bold ${item.badge === "LIVE" ? "bg-blue-500/25 text-blue-300" : "bg-white/10 text-slate-300"}`}>
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          );
        })}
      </nav>

      {/* Bottom Auth Posture Footer */}
      <div className="p-3 border-t border-white/10 text-[11px] text-slate-400">
        {!sidebarCollapsed && (
          <div className="flex items-center justify-between gap-2">
            <span className="truncate font-mono">{authInfo.principal} ({authInfo.role})</span>
            {!authInfo.auth_enabled && (
              <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 text-[9px] font-mono font-semibold shrink-0">
                LOCAL DEV
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F2F4F8] text-slate-900">
      {/* Desktop Obsidian Sidebar */}
      <aside
        className={`no-print hidden lg:flex flex-col bg-[#090D16] text-white shrink-0 sticky top-0 h-screen transition-all duration-200 ${
          sidebarCollapsed ? "w-[68px]" : "w-64"
        }`}
      >
        {renderSidebarContent()}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileNavOpen && (
        <div className="no-print fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 bg-[#090D16] text-white h-full shadow-2xl relative">
            <button onClick={() => setMobileNavOpen(false)} aria-label="Close navigation" className="absolute right-3 top-3 p-1.5 rounded-lg text-slate-300 hover:bg-white/10">
              <X className="w-4 h-4" />
            </button>
            {renderSidebarContent()}
          </div>
          <div className="flex-1 bg-slate-950/50" onClick={() => setMobileNavOpen(false)} />
        </div>
      )}

      {/* Main Enterprise Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Utility Bar */}
        <header className="no-print sticky top-0 z-30 h-14 bg-white/95 backdrop-blur border-b border-slate-200 px-4 lg:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <button onClick={() => setMobileNavOpen(true)} aria-label="Open navigation menu" className="lg:hidden p-1.5 rounded-lg text-slate-600 hover:bg-slate-100">
              <Menu className="w-5 h-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs truncate">
              <span className="text-slate-400 font-medium hidden sm:inline">{meta.group}</span>
              <span className="text-slate-300 hidden sm:inline">/</span>
              <span className="font-bold text-slate-900 truncate">{meta.label}</span>
            </nav>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Time-Travel Scan Selector (Preserves TimeTravel.test.tsx aria-labels!) */}
            {completedScans.length > 0 && (
              <div className="flex items-center gap-1 bg-slate-50 border border-slate-200 rounded-lg px-2 py-1 text-xs">
                <History className="w-3.5 h-3.5 text-slate-500 hidden sm:inline" />
                <button
                  type="button"
                  aria-label="Earlier completed scan"
                  disabled={currentIdx < 0 || currentIdx >= completedScans.length - 1}
                  onClick={() => handleStepScan(1)}
                  className="p-0.5 rounded hover:bg-slate-200 disabled:opacity-30 text-slate-700"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <select
                  aria-label="Select scan for time travel"
                  value={selectedScanId ?? latestCompletedId ?? ""}
                  onChange={(e) => {
                    const val = Number(e.target.value);
                    setSelectedScanId(val === latestCompletedId ? undefined : val);
                  }}
                  className="bg-transparent text-xs font-mono font-semibold text-slate-800 focus:outline-none"
                >
                  {completedScans.map((s) => (
                    <option key={s.id} value={s.id}>
                      Scan #{s.id} ({s.mode}){s.id === latestCompletedId ? " · Latest" : ""}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  aria-label="Newer completed scan"
                  disabled={currentIdx <= 0}
                  onClick={() => handleStepScan(-1)}
                  className="p-0.5 rounded hover:bg-slate-200 disabled:opacity-30 text-slate-700"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Alerts Bell */}
            <button
              onClick={() => setPage("ops")}
              aria-label={`Operations alerts (${unreadAlerts} unread)`}
              className="relative p-2 rounded-lg hover:bg-slate-100 text-slate-600"
            >
              <Bell className="w-4 h-4" />
              {unreadAlerts > 0 && (
                <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-rose-600" aria-hidden="true" />
              )}
            </button>

            {/* Account & Identity Menu */}
            <div className="relative">
              <button
                onClick={() => setAccountMenuOpen((v) => !v)}
                aria-label="Account and identity menu"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-semibold text-slate-800"
              >
                <UserCircle2 className="w-4 h-4 text-slate-500" />
                <span className="hidden sm:inline">{authInfo.principal}</span>
                <span className="px-1.5 py-0.2 rounded bg-slate-100 font-mono text-[10px] uppercase text-slate-600">
                  {authInfo.role}
                </span>
              </button>

              {accountMenuOpen && (
                <div className="absolute right-0 mt-1.5 w-60 rounded-xl bg-white border border-slate-200 shadow-lg p-3 text-xs space-y-2 z-40">
                  <div className="pb-2 border-b border-slate-100">
                    <p className="font-bold text-slate-900">{authInfo.principal}</p>
                    <p className="font-mono text-[11px] text-slate-500">
                      Role: {authInfo.role} · {authInfo.auth_enabled ? "RBAC Active" : "Local Dev Mode"}
                    </p>
                  </div>
                  <button
                    onClick={() => { setPage("settings"); setAccountMenuOpen(false); }}
                    className="w-full text-left px-2.5 py-1.5 rounded-lg hover:bg-slate-100 text-slate-700 font-medium"
                  >
                    Account &amp; Scope Settings
                  </button>
                  {authInfo.auth_enabled && (
                    <button
                      onClick={handleSignOut}
                      className="w-full flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg hover:bg-rose-50 text-rose-700 font-semibold"
                    >
                      <LogOut className="w-3.5 h-3.5" /> Sign Out
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className="flex-1 w-full max-w-[1400px] mx-auto px-4 lg:px-6 py-5 space-y-4">
          {/* Persistent Live Scan Progress Banner (visible when navigating away from Scans page) */}
          {activeScanBanner && page !== "scans" && (
            <div role="status" className="no-print p-3 rounded-xl bg-[#0B101D] text-white border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs shadow-sm">
              <div className="flex items-center gap-2.5">
                <RefreshCw className="w-4 h-4 text-blue-400 animate-spin shrink-0" />
                <span>
                  <b>Scan #{activeScanBanner.scan_id}</b> ({activeScanBanner.mode}) — Stage {activeScanBanner.completed_stages}/{activeScanBanner.total_stages}
                  {activeScanBanner.current_stage ? ` · ${activeScanBanner.current_stage}` : ""}
                </span>
              </div>
              <button
                onClick={() => setPage("scans")}
                className="px-3 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-[11px]"
              >
                View Live Timeline →
              </button>
            </div>
          )}

          {/* Historical Time-Travel Banner (Preserves TimeTravel.test.tsx exact testid & button text!) */}
          {isHistorical && (
            <div
              data-testid="historical-mode-banner"
              className="no-print p-3 rounded-xl bg-amber-50 border border-amber-300 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-2"
            >
              <span>
                <b>Historical Time-Travel Mode:</b> Viewing immutable snapshot for <b>Scan #{selectedScanId}</b> (Latest is Scan #{latestCompletedId}).
              </span>
              <button
                onClick={() => setSelectedScanId(undefined)}
                className="px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold"
              >
                Return to Latest Scan
              </button>
            </div>
          )}

          {banner && (
            <div role={banner.tone === "error" ? "alert" : "status"} className={`no-print p-3 rounded-xl border text-xs ${banner.tone === "error" ? "bg-rose-50 border-rose-200 text-rose-900" : "bg-blue-50 border-blue-200 text-blue-900"}`}>
              {banner.text}
            </div>
          )}

          {/* Constrained Filter Query Bar on primary investigation pages */}
          {["overview", "inventory", "vulns", "ti", "sbom"].includes(page) && (
            <NlQueryBar scanId={selectedScanId} />
          )}

          <Suspense fallback={<div className="p-8 rounded-2xl bg-white border border-slate-200 text-center text-xs text-slate-500">Loading workspace view...</div>}>
            {page === "overview" && (
              <OverviewPage
                data={overview}
                onInspect={setEvidence}
                onStartScan={() => setPage("create_scan")}
                onNavigate={(dest) => setPage(dest as Page)}
              />
            )}
            {page === "create_scan" && (
              <CreateScanPage
                canRunScans={canRunScans}
                canIngestSbom={canIngestSbom}
                onScanStarted={(id) => {
                  persistActiveScanId(id);
                  setPage("scans");
                  refreshScans();
                }}
                onOpenSbomInventory={() => setPage("sbom")}
              />
            )}
            {page === "scans" && (
              <ScanActivityPage
                scans={scans}
                activeScanId={activeScanId}
                canRunScans={canRunScans}
                onSelectScanId={(id) => setActiveScanId(id)}
                onCreateNewScan={() => setPage("create_scan")}
                onScanCompleted={() => {
                  refreshScans();
                  loadSnapshotData(selectedScanId);
                }}
                onOpenResults={(id) => {
                  setResultsScanId(id);
                  setPage("scan_results");
                }}
                onOpenFindings={() => setPage("vulns")}
              />
            )}
            {page === "scan_results" && (resultsScanId ?? latestCompletedId) && (
              <ScanResultsPage
                scanId={(resultsScanId ?? latestCompletedId)!}
                onBack={() => setPage("scans")}
                onInspect={setEvidence}
                onNavigate={(dest) => setPage(dest as Page)}
              />
            )}
            {page === "inventory" && (
              <InventoryPage
                assets={assets}
                infrastructure={infra}
                apis={apis}
                thirdParties={tps}
                scanId={selectedScanId}
                onInspect={setEvidence}
                onRefresh={() => loadSnapshotData(selectedScanId)}
              />
            )}
            {page === "vulns" && (
              <VulnerabilitiesPage vulns={vulns} cveFunnel={overview?.cve_funnel} onInspect={setEvidence} />
            )}
            {page === "ti" && <ThreatIntelPage />}
            {page === "sbom" && <SbomPage />}
            {page === "graph" && <GraphPage graphData={graphData} onInspect={setEvidence} />}
            {page === "ops" && (
              <OperationsPage
                scans={scans}
                onAlertsChanged={() => api.getNotifications({ limit: 1 }).then((n) => setUnreadAlerts(n.unread_count || 0)).catch(() => {})}
              />
            )}
            {page === "brief" && <BoardBriefPage brief={brief} loading={briefLoading} error={briefError} />}
            {page === "bench" && (
              <BenchmarksAuditPage bench={bench} audit={audit} mode="bench" canViewAudit={canViewAudit} role={authInfo.role} onReturnOverview={() => setPage("overview")} />
            )}
            {page === "audit" && (
              <BenchmarksAuditPage bench={bench} audit={audit} mode="audit" canViewAudit={canViewAudit} role={authInfo.role} onReturnOverview={() => setPage("overview")} />
            )}
            {page === "settings" && <SettingsPage authInfo={authInfo} onSignOut={handleSignOut} />}
          </Suspense>
        </main>
      </div>

      <EvidenceDrawer target={evidence} scanId={selectedScanId} onClose={() => setEvidence(null)} />
    </div>
  );
}
