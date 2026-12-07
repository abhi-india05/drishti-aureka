import React, { useCallback, useEffect, useState } from "react";
import { Radar, Play, RefreshCw, PlusCircle } from "lucide-react";
import { api } from "./api/client";
import { EvidenceDrawer, EvidenceTarget } from "./components/EvidenceDrawer";
import { OverviewPage } from "./pages/OverviewPage";
import { InventoryPage } from "./pages/InventoryPage";
import { VulnerabilitiesPage } from "./pages/VulnerabilitiesPage";
import { GraphPage } from "./pages/GraphPage";
import { BenchmarksAuditPage } from "./pages/BenchmarksAuditPage";

type Page = "overview" | "inventory" | "vulns" | "graph" | "bench";

export default function App() {
  const [page, setPage] = useState<Page>("overview");
  const [scans, setScans] = useState<any[]>([]);
  const [selectedScan, setSelectedScan] = useState<number | undefined>(undefined);
  const [overview, setOverview] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [apis, setApis] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [thirdParties, setThirdParties] = useState<any[]>([]);
  const [graphData, setGraphData] = useState<any>(null);
  const [bench, setBench] = useState<any>(null);
  const [audit, setAudit] = useState<any>(null);
  const [drawer, setDrawer] = useState<EvidenceTarget | null>(null);
  const [scanning, setScanning] = useState(false);

  const loadAll = useCallback(async (scanId?: number) => {
    try {
      const [sc, ov, as, ap, vu, tp, gr, bn, au] = await Promise.all([
        api.listScans(),
        api.getOverview(scanId),
        api.getAssets(scanId),
        api.getApis(scanId),
        api.getVulnerabilities(scanId),
        api.getThirdParties(),
        api.getGraph(scanId),
        api.getBench(),
        api.getAudit()
      ]);
      setScans(sc);
      setOverview(ov);
      setAssets(as);
      setApis(ap);
      setVulns(vu);
      setThirdParties(tp);
      setGraphData(gr);
      setBench(bn);
      setAudit(au);
    } catch (e) {
      console.error("Failed to fetch Drishti API:", e);
    }
  }, []);

  useEffect(() => {
    loadAll(selectedScan);
  }, [selectedScan, loadAll]);

  const runScan = async (mode: string, extraForgotten = false) => {
    setScanning(true);
    try {
      await api.triggerScan(mode, extraForgotten);
      setSelectedScan(undefined);
      await loadAll(undefined);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-slate-800 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Radar className="w-6 h-6 text-cyan-400" />
            <div>
              <h1 className="font-bold text-base tracking-tight">Drishti EASM</h1>
              <p className="text-[11px] text-slate-400">External Attack Surface & Supply Chain Intelligence</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {scans.length > 0 && (
              <select
                value={selectedScan ?? ""}
                onChange={(e) => setSelectedScan(e.target.value ? Number(e.target.value) : undefined)}
                className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">Latest Scan (#{scans[0]?.id})</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Time-Travel: Scan #{s.id} ({s.mode})
                  </option>
                ))}
              </select>
            )}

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

        <nav className="max-w-7xl mx-auto px-4 flex gap-1 overflow-x-auto">
          {[
            ["overview", "1. Overview & Fix-First"],
            ["inventory", "2. Assets, Shadow, APIs & Vendors"],
            ["vulns", "3. Vulnerabilities & CVE Funnel"],
            ["graph", "4. Attack Surface Graph"],
            ["bench", "5. Drishti Bench & Audit"]
          ].map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setPage(k as Page)}
              className={`px-3.5 py-2 text-xs font-medium border-b-2 transition ${page === k ? "border-cyan-400 text-cyan-300" : "border-transparent text-slate-400 hover:text-slate-200"}`}
            >
              {lbl}
            </button>
          ))}
        </nav>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 py-6 flex-1">
        {page === "overview" && <OverviewPage data={overview} onInspect={setDrawer} />}
        {page === "inventory" && (
          <InventoryPage
            assets={assets}
            apis={apis}
            thirdParties={thirdParties}
            onInspect={setDrawer}
            onRefresh={() => loadAll(selectedScan)}
          />
        )}
        {page === "vulns" && <VulnerabilitiesPage vulns={vulns} onInspect={setDrawer} />}
        {page === "graph" && <GraphPage graphData={graphData} onInspect={setDrawer} />}
        {page === "bench" && <BenchmarksAuditPage bench={bench} audit={audit} />}
      </main>

      <EvidenceDrawer target={drawer} onClose={() => setDrawer(null)} />
    </div>
  );
}
