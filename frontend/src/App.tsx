import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import { Radar, Play, RefreshCw, PlusCircle, History, ChevronLeft, ChevronRight, RotateCcw, KeyRound, Bell } from "lucide-react";
import { NlQueryBar } from "./components/NlQueryBar";
import { ApiError, api, getStoredApiToken, setStoredApiToken } from "./api/client";
import { EvidenceDrawer, EvidenceTarget } from "./components/EvidenceDrawer";
import { OverviewPage } from "./pages/OverviewPage";

const InventoryPage = lazy(() => import("./pages/InventoryPage").then((m) => ({ default: m.InventoryPage })));
const VulnerabilitiesPage = lazy(() => import("./pages/VulnerabilitiesPage").then((m) => ({ default: m.VulnerabilitiesPage })));
const GraphPage = lazy(() => import("./pages/GraphPage").then((m) => ({ default: m.GraphPage })));
const BenchmarksAuditPage = lazy(() => import("./pages/BenchmarksAuditPage").then((m) => ({ default: m.BenchmarksAuditPage })));
const BoardBriefPage = lazy(() => import("./pages/BoardBriefPage").then((m) => ({ default: m.BoardBriefPage })));
const OperationsPage = lazy(() => import("./pages/OperationsPage").then((m) => ({ default: m.OperationsPage })));
const ThreatIntelPage = lazy(() => import("./pages/ThreatIntelPage").then((m) => ({ default: m.ThreatIntelPage })));
const SbomPage = lazy(() => import("./pages/SbomPage").then((m) => ({ default: m.SbomPage })));

type Page = "overview" | "inventory" | "vulns" | "graph" | "bench" | "brief" | "ops" | "ti" | "sbom";

export default function App() {
  const [page, setPage] = useState<Page>("overview");
  const [scans, setScans] = useState<any[]>([]);
  const [selectedScan, setSelectedScan] = useState<number | undefined>(undefined);
  const [overview, setOverview] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [infrastructure, setInfrastructure] = useState<any[]>([]);
  const [apis, setApis] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [thirdParties, setThirdParties] = useState<any[]>([]);
  const [graphData, setGraphData] = useState<any>(null);
  const [boardBrief, setBoardBrief] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [audit, setAudit] = useState<any>(null);
  const [drawer, setDrawer] = useState<EvidenceTarget | null>(null);
  const [scanning, setScanning] = useState(false);
  const [loadingBrief, setLoadingBrief] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState(() => getStoredApiToken());
  const [unreadAlerts, setUnreadAlerts] = useState(0);

  const completedScansAsc = useMemo(() => {
    return scans
      .filter((s) => s.status === "completed")
      .slice()
      .sort((a, b) => Number(a.id) - Number(b.id));
  }, [scans]);

  const latestCompleted = completedScansAsc.length > 0 ? completedScansAsc[completedScansAsc.length - 1] : null;
  const activeScanMeta = useMemo(() => {
    if (selectedScan === undefined) return latestCompleted;
    return completedScansAsc.find((s) => s.id === selectedScan) || null;
  }, [selectedScan, completedScansAsc, latestCompleted]);

  const isHistorical = selectedScan !== undefined && latestCompleted !== null && selectedScan !== latestCompleted.id;
  const currentIdx = activeScanMeta ? completedScansAsc.findIndex((s) => s.id === activeScanMeta.id) : -1;
  const canStepPrev = currentIdx > 0;
  const canStepNext = currentIdx >= 0 && currentIdx < completedScansAsc.length - 1;

  const loadAll = useCallback(async (scanId?: number) => {
    setLoadError(null);
    setAuthRequired(false);
    setLoadingBrief(true);
    try {
      const [sc, ov, as, inf, ap, vu, tp, gr, bb, bn, au] = await Promise.all([
        api.listScans(),
        api.getOverview(scanId),
        api.getAssets(scanId),
        api.getInfrastructure(scanId),
        api.getApis(scanId),
        api.getVulnerabilities(scanId),
        api.getThirdParties(scanId),
        api.getGraph(scanId),
        api.getBoardBrief(scanId),
        api.getBench(),
        api.getAudit().catch((e) => (e instanceof ApiError && e.status === 403 ? null : Promise.reject(e)))
      ]);
      setScans(sc);
      setOverview(ov);
      setAssets(as);
      setInfrastructure(inf);
      setApis(ap);
      setVulns(vu);
      setThirdParties(tp);
      setGraphData(gr);
      setBoardBrief(bb);
      setBench(bn);
      setAudit(au);
      api.getNotifications({ limit: 1 }).then((n) => setUnreadAlerts(n.unread_count || 0)).catch(() => {});
    } catch (e: any) {
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        setAuthRequired(true);
      }
      setLoadError(e?.message || "Failed to fetch Drishti API");
    } finally {
      setLoadingBrief(false);
    }
  }, []);

  useEffect(() => {
    loadAll(selectedScan);
  }, [selectedScan, loadAll]);

  const runScan = async (mode: string, extraForgotten = false) => {
    setScanning(true);
    setLoadError(null);
    try {
      await api.triggerScan(mode, extraForgotten);
      setSelectedScan(undefined);
      await loadAll(undefined);
    } catch (e: any) {
      setLoadError(e?.message || "Failed to trigger scan");
    } finally {
      setScanning(false);
    }
  };

  const stepToScan = (idx: number) => {
    const target = completedScansAsc[idx];
    if (!target) return;
    if (latestCompleted && target.id === latestCompleted.id) {
      setSelectedScan(undefined);
    } else {
      setSelectedScan(target.id);
    }
  };

  const handleSaveToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setStoredApiToken(tokenInput);
    await loadAll(selectedScan);
  };

  return (
    <div className="min-h-screen flex flex-col">
      <header className="no-print border-b border-slate-800 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Radar className="w-6 h-6 text-cyan-400" />
            <div>
              <h1 className="font-bold text-base tracking-tight">Drishti EASM</h1>
              <p className="text-[11px] text-slate-400">External Attack Surface & Supply Chain Intelligence</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {completedScansAsc.length > 0 && (
              <div className="inline-flex items-center gap-1 bg-slate-900 border border-slate-700 rounded-lg px-1.5 py-1">
                <History className="w-3.5 h-3.5 text-cyan-400 ml-1" />
                <button
                  aria-label="Earlier completed scan"
                  disabled={!canStepPrev}
                  onClick={() => stepToScan(currentIdx - 1)}
                  className="p-1 rounded hover:bg-slate-800 disabled:opacity-30 text-slate-300"
                  title="Earlier scan"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <select
                  aria-label="Select scan for time travel"
                  value={selectedScan ?? ""}
                  onChange={(e) => {
                    const val = e.target.value ? Number(e.target.value) : undefined;
                    if (val !== undefined && latestCompleted && val === latestCompleted.id) {
                      setSelectedScan(undefined);
                    } else {
                      setSelectedScan(val);
                    }
                  }}
                  className="bg-transparent text-xs text-slate-200 focus:outline-none px-1"
                >
                  <option value="" className="bg-slate-900">
                    Latest: Scan #{latestCompleted?.id} ({latestCompleted?.mode})
                  </option>
                  {completedScansAsc.map((s) => (
                    <option key={s.id} value={s.id} className="bg-slate-900">
                      Scan #{s.id} ({s.mode}) · {(s.finished_at || s.started_at || "").slice(0, 19).replace("T", " ")}
                    </option>
                  ))}
                </select>
                <button
                  aria-label="Later completed scan"
                  disabled={!canStepNext}
                  onClick={() => stepToScan(currentIdx + 1)}
                  className="p-1 rounded hover:bg-slate-800 disabled:opacity-30 text-slate-300"
                  title="Later scan"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
                {isHistorical && (
                  <button
                    onClick={() => setSelectedScan(undefined)}
                    className="inline-flex items-center gap-1 ml-1 px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 hover:bg-amber-500/30 text-[11px] font-medium"
                  >
                    <RotateCcw className="w-3 h-3" /> Latest
                  </button>
                )}
              </div>
            )}

            <button
              onClick={() => setPage("ops")}
              aria-label="Open security alerts"
              className="relative inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200"
            >
              <Bell className="w-3.5 h-3.5 text-cyan-400" />
              {unreadAlerts > 0 && (
                <span data-testid="unread-alert-badge" className="px-1.5 py-0.2 rounded-full bg-red-600 text-white text-[10px] font-bold">
                  {unreadAlerts}
                </span>
              )}
            </button>

            <button
              disabled={scanning}
              onClick={() => runScan("lab")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold"
            >
              {scanning ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
              Run Lab Scan
            </button>

            <button
              disabled={scanning}
              onClick={() => runScan("fixture", true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs"
              title="Runs an offline fixture rescan introducing uat-forgotten.demobank.test to demonstrate Scan 1 vs Scan 2 diffing"
            >
              <PlusCircle className="w-3.5 h-3.5 text-amber-400" />
              Demo Diff (+UAT)
            </button>
          </div>
        </div>

        {isHistorical && activeScanMeta && (
          <div data-testid="historical-mode-banner" className="bg-amber-950/60 border-t border-amber-500/40 px-4 py-1.5">
            <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200">
              <span>
                <b>Historical Time-Travel Mode:</b> Viewing immutable snapshot for <b>Scan #{activeScanMeta.id}</b> ({activeScanMeta.mode} · {activeScanMeta.finished_at || activeScanMeta.started_at}). Live feedback & retraining mutations are locked.
              </span>
              <button
                onClick={() => setSelectedScan(undefined)}
                className="underline font-semibold text-amber-100 hover:text-white"
              >
                Return to Latest Scan (#{latestCompleted?.id})
              </button>
            </div>
          </div>
        )}

        <nav className="max-w-7xl mx-auto px-4 flex gap-1 overflow-x-auto">
          {[
            ["overview", "1. Overview & Fix-First"],
            ["inventory", "2. Assets, Shadow, APIs & Vendors"],
            ["vulns", "3. Vulnerabilities & CVE Funnel"],
            ["graph", "4. Attack Surface Graph"],
            ["bench", "5. Drishti Bench & Audit"],
            ["brief", "6. Board Brief"],
            ["ops", unreadAlerts > 0 ? `7. Ops & Alerts (${unreadAlerts})` : "7. Ops & Alerts"],
            ["ti", "8. Threat Intel"],
            ["sbom", "9. SBOM & Supply Chain"]
          ].map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setPage(k as Page)}
              className={`px-3.5 py-2 text-xs font-medium border-b-2 transition shrink-0 ${page === k ? "border-cyan-400 text-cyan-300" : "border-transparent text-slate-400 hover:text-slate-200"}`}
            >
              {lbl}
            </button>
          ))}
        </nav>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 py-6 flex-1">
        {authRequired && (
          <form onSubmit={handleSaveToken} className="no-print mb-4 p-4 rounded-xl bg-slate-900 border border-amber-500/40 flex flex-wrap items-center gap-3 text-xs">
            <KeyRound className="w-4 h-4 text-amber-400 shrink-0" />
            <span className="text-amber-200 font-medium">API Authentication Enabled — enter your Bearer/API key:</span>
            <input
              type="password"
              aria-label="Drishti API key"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Enter API key"
              className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-200 flex-1 min-w-[200px]"
            />
            <button type="submit" className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold">
              Connect
            </button>
          </form>
        )}
        {loadError && (
          <div role="alert" className="no-print mb-4 p-3 rounded-lg bg-red-950/40 border border-red-500/40 text-xs text-red-200">
            {loadError}
          </div>
        )}
        {page !== "brief" && <NlQueryBar scanId={selectedScan} />}
        {page === "overview" && <OverviewPage data={overview} onInspect={setDrawer} />}
        <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading view...</div>}>
          {page === "inventory" && (
            <InventoryPage
              assets={assets}
              apis={apis}
              thirdParties={thirdParties}
              infrastructure={infrastructure}
              scanId={selectedScan}
              isHistorical={isHistorical}
              onInspect={setDrawer}
              onRefresh={() => loadAll(selectedScan)}
            />
          )}
          {page === "vulns" && <VulnerabilitiesPage vulns={vulns} onInspect={setDrawer} />}
          {page === "graph" && <GraphPage graphData={graphData} onInspect={setDrawer} />}
          {page === "bench" && <BenchmarksAuditPage bench={bench} audit={audit} />}
          {page === "brief" && <BoardBriefPage brief={boardBrief} loading={loadingBrief} error={loadError} />}
          {page === "ops" && <OperationsPage scans={scans} onAlertsChanged={() => api.getNotifications({ limit: 1 }).then((n) => setUnreadAlerts(n.unread_count || 0)).catch(() => {})} />}
          {page === "ti" && <ThreatIntelPage />}
          {page === "sbom" && <SbomPage />}
        </Suspense>
      </main>

      <EvidenceDrawer target={drawer} scanId={selectedScan} onClose={() => setDrawer(null)} />
    </div>
  );
}
