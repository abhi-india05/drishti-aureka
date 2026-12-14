import React, { useState } from "react";
import { EvidenceTarget } from "../components/EvidenceDrawer";
import { AssetsTab } from "./inventory/AssetsTab";
import { ShadowFeedbackTab } from "./inventory/ShadowFeedbackTab";
import { ApisTab } from "./inventory/ApisTab";
import { InfrastructureTab } from "./inventory/InfrastructureTab";
import { VendorsTab } from "./inventory/VendorsTab";

export function InventoryPage({
  assets,
  apis,
  thirdParties,
  infrastructure = [],
  scanId,
  isHistorical = false,
  initialTab = "assets",
  onInspect,
  onRefresh
}: {
  assets: any[];
  apis: any[];
  thirdParties: any[];
  infrastructure?: any[];
  scanId?: number;
  isHistorical?: boolean;
  initialTab?: "assets" | "shadow" | "apis" | "infra" | "vendors";
  onInspect: (t: EvidenceTarget) => void;
  onRefresh: () => void;
}) {
  const [tab, setTab] = useState<"assets" | "shadow" | "apis" | "infra" | "vendors">(initialTab);
  const shadowCount = assets.filter((a) => a.is_shadow || a.analyst_label).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3" role="tablist">
        {[
          ["assets", `All Assets (${assets.length})`],
          ["shadow", `Shadow & Attribution (${shadowCount})`],
          ["apis", `API Inventory (${apis.length})`],
          ["infra", `Infrastructure (${infrastructure.length || assets.length})`],
          ["vendors", `Third-Party Vendors (${thirdParties.length})`]
        ].map(([k, label]) => (
          <button
            key={k}
            role="tab"
            aria-selected={tab === k}
            onClick={() => setTab(k as any)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400 hover:text-slate-200"}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "assets" && <AssetsTab assets={assets} onInspect={onInspect} />}
      {tab === "shadow" && (
        <ShadowFeedbackTab assets={assets} isHistorical={isHistorical} onInspect={onInspect} onRefresh={onRefresh} />
      )}
      {tab === "apis" && <ApisTab apis={apis} onInspect={onInspect} />}
      {tab === "infra" && (
        <InfrastructureTab infrastructure={infrastructure} assets={assets} onInspect={onInspect} />
      )}
      {tab === "vendors" && <VendorsTab thirdParties={thirdParties} scanId={scanId} onInspect={onInspect} />}
    </div>
  );
}
