import React, { useEffect, useRef } from "react";
import cytoscape from "cytoscape";
import { EvidenceTarget } from "./EvidenceDrawer";

const NODE_COLORS: Record<string, string> = {
  Organisation: "#38bdf8",
  Asset: "#6366f1",
  ShadowAsset: "#ec4899",
  Technology: "#14b8a6",
  CVE: "#ef4444",
  Finding: "#f97316",
  ThirdParty: "#a855f7",
  API: "#eab308",
  Journey: "#22c55e"
};

export function GraphCanvas({
  elements,
  hiddenTypes,
  onSelectNode
}: {
  elements: { nodes: any[]; edges: any[] };
  hiddenTypes: Set<string>;
  onSelectNode: (t: EvidenceTarget) => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!containerRef.current) return;
    const visibleNodes = elements.nodes.filter((n) => !hiddenTypes.has(n.data.type));
    const visibleIds = new Set(visibleNodes.map((n) => n.data.id));
    const visibleEdges = elements.edges.filter(
      (e) => visibleIds.has(e.data.source) && visibleIds.has(e.data.target)
    );

    const cy = cytoscape({
      container: containerRef.current,
      elements: [...visibleNodes, ...visibleEdges],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": (ele: any) => NODE_COLORS[ele.data("type")] || "#64748b",
            color: "#e2e8f0",
            "font-size": "10px",
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: (ele: any) => Math.max(22, Math.min(44, 22 + (ele.data("risk") || 0) * 0.22)),
            height: (ele: any) => Math.max(22, Math.min(44, 22 + (ele.data("risk") || 0) * 0.22)),
            "border-width": 2,
            "border-color": "#0f172a"
          }
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#334155",
            "target-arrow-color": "#334155",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(relation)",
            "font-size": "8px",
            color: "#94a3b8"
          }
        },
        {
          selector: "edge[?is_attack_path]",
          style: {
            width: 3,
            "line-color": "#ef4444",
            "target-arrow-color": "#ef4444",
            color: "#fca5a5"
          }
        }
      ],
      layout: { name: "cose", animate: false, padding: 30 }
    });

    cy.on("tap", "node", (evt) => {
      const d = evt.target.data();
      if (d.subject_type && d.subject_id) {
        onSelectNode({
          subjectType: d.subject_type,
          subjectId: d.subject_id,
          title: `${d.type}: ${d.label}`,
          extra: { risk: d.risk, confidence: d.confidence, env: d.env }
        });
      }
    });

    return () => cy.destroy();
  }, [elements, hiddenTypes, onSelectNode]);

  return <div ref={containerRef} className="w-full h-[560px] rounded-xl bg-[#090D16] tactical-grid border border-slate-800/80" />;
}
