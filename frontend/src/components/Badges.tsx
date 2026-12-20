import React from "react";

export function SeverityBadge({ severity, score }: { severity: string; score?: number }) {
  const styles: Record<string, string> = {
    Critical: "bg-rose-50 text-rose-800 border-rose-300",
    High: "bg-orange-50 text-orange-800 border-orange-300",
    Medium: "bg-amber-50 text-amber-800 border-amber-300",
    Low: "bg-slate-100 text-slate-700 border-slate-300"
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-semibold border tabular-nums ${styles[severity] || styles.Low}`}>
      <span>{severity}</span>
      {score !== undefined && <span className="font-mono font-bold">{score}</span>}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const styles: Record<string, string> = {
    Applicable: "bg-rose-50 text-rose-800 border-rose-200",
    Likely: "bg-amber-50 text-amber-800 border-amber-200",
    "Needs check": "bg-blue-50 text-blue-800 border-blue-200",
    Unlikely: "bg-slate-100 text-slate-600 border-slate-200",
    "Not applicable": "bg-emerald-50 text-emerald-800 border-emerald-200"
  };
  return (
    <span className={`inline-flex px-2 py-0.5 rounded-md text-[11px] font-semibold border ${styles[verdict] || styles.Unlikely}`}>
      {verdict}
    </span>
  );
}

export function EnvBadge({ env }: { env: string }) {
  const styles: Record<string, string> = {
    Production: "bg-blue-50 text-blue-800 border-blue-200",
    UAT: "bg-purple-50 text-purple-800 border-purple-200",
    QA: "bg-amber-50 text-amber-800 border-amber-200",
    Development: "bg-rose-50 text-rose-800 border-rose-200",
    Testing: "bg-orange-50 text-orange-800 border-orange-200",
    Sandbox: "bg-indigo-50 text-indigo-800 border-indigo-200"
  };
  return (
    <span className={`inline-flex px-2 py-0.5 rounded-md text-[11px] font-semibold border ${styles[env] || "bg-slate-100 text-slate-600 border-slate-200"}`}>
      {env}
    </span>
  );
}

export function ConfidenceBadge({ value }: { value: number }) {
  const pct = Math.round((value || 0) * 100);
  const cls = pct >= 85 ? "text-emerald-700" : pct >= 60 ? "text-amber-700" : "text-slate-600";
  return <span className={`font-mono text-xs font-semibold tabular-nums ${cls}`}>{pct}%</span>;
}
