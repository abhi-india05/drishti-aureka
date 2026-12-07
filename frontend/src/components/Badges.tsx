import React from "react";

export function SeverityBadge({ severity, score }: { severity: string; score?: number }) {
  const colors: Record<string, string> = {
    Critical: "bg-red-500/20 text-red-300 border-red-500/40",
    High: "bg-orange-500/20 text-orange-300 border-orange-500/40",
    Medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
    Low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
    Suppressed: "bg-slate-700/40 text-slate-400 border-slate-600/40"
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border ${colors[severity] || colors.Medium}`}>
      {severity}
      {score !== undefined && <span className="opacity-80">({score})</span>}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const colors: Record<string, string> = {
    Applicable: "bg-red-500/20 text-red-300 border-red-500/40",
    Likely: "bg-amber-500/20 text-amber-300 border-amber-500/40",
    Unlikely: "bg-slate-700/50 text-slate-300 border-slate-600",
    "Not applicable": "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
  };
  return (
    <span className={`px-2 py-0.5 text-xs font-semibold rounded border ${colors[verdict] || "bg-slate-800 text-slate-300"}`}>
      {verdict}
    </span>
  );
}

export function ConfidenceBadge({ value }: { value: number }) {
  const pct = Math.round((value || 0) * 100);
  const tone = pct >= 85 ? "text-emerald-300" : pct >= 60 ? "text-amber-300" : "text-slate-400";
  return <span className={`font-mono text-xs font-semibold ${tone}`}>{pct}%</span>;
}

export function EnvBadge({ env }: { env: string }) {
  const isProd = env === "Production";
  return (
    <span className={`px-2 py-0.5 text-xs rounded font-medium ${isProd ? "bg-indigo-500/20 text-indigo-300" : "bg-fuchsia-500/20 text-fuchsia-300"}`}>
      {env}
    </span>
  );
}
