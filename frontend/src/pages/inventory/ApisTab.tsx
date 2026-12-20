import React, { useState } from "react";
import { ConfidenceBadge, EnvBadge } from "../../components/Badges";
import { EvidenceTarget } from "../../components/EvidenceDrawer";

type SortField = "risk_score" | "auth_type" | "env" | "api_type" | "documented" | "confidence";

export function ApisTab({
  apis,
  onInspect
}: {
  apis: any[];
  onInspect: (t: EvidenceTarget) => void;
}) {
  const [apiSortBy, setApiSortBy] = useState<SortField>("risk_score");
  const [apiSortDir, setApiSortDir] = useState<"asc" | "desc">("desc");
  const [apiFilterEnv, setApiFilterEnv] = useState<string>("");
  const [apiFilterAuth, setApiFilterAuth] = useState<string>("");
  const [apiFilterType, setApiFilterType] = useState<string>("");
  const [apiFilterDoc, setApiFilterDoc] = useState<string>("");

  const toggleApiSort = (field: SortField) => {
    if (apiSortBy === field) {
      setApiSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setApiSortBy(field);
      setApiSortDir(field === "risk_score" || field === "confidence" ? "desc" : "asc");
    }
  };

  const apiEnvs = Array.from(new Set(apis.map((a) => a.env).filter(Boolean))).sort();
  const apiAuths = Array.from(new Set(apis.map((a) => a.auth_type).filter(Boolean))).sort();
  const apiTypes = Array.from(new Set(apis.map((a) => a.api_type).filter(Boolean))).sort();

  const visibleApis = [...apis]
    .filter((x) => {
      if (apiFilterEnv && String(x.env).toLowerCase() !== apiFilterEnv.toLowerCase()) return false;
      if (apiFilterAuth && String(x.auth_type).toLowerCase() !== apiFilterAuth.toLowerCase()) return false;
      if (apiFilterType && String(x.api_type).toLowerCase() !== apiFilterType.toLowerCase()) return false;
      if (apiFilterDoc === "documented" && !x.documented) return false;
      if (apiFilterDoc === "undocumented" && x.documented) return false;
      return true;
    })
    .sort((a, b) => {
      let cmp = 0;
      if (apiSortBy === "risk_score") cmp = Number(a.risk_score || 0) - Number(b.risk_score || 0);
      else if (apiSortBy === "confidence") cmp = Number(a.confidence || 0) - Number(b.confidence || 0);
      else if (apiSortBy === "documented") cmp = (a.documented ? 1 : 0) - (b.documented ? 1 : 0);
      else cmp = String(a[apiSortBy] || "").toLowerCase().localeCompare(String(b[apiSortBy] || "").toLowerCase());
      if (cmp !== 0) return apiSortDir === "desc" ? -cmp : cmp;
      const riskTie = Number(b.risk_score || 0) - Number(a.risk_score || 0);
      if (riskTie !== 0) return riskTie;
      return Number(a.id || 0) - Number(b.id || 0);
    });

  return (
    <div className="space-y-3">
      <div className="p-3 rounded-xl bg-white shadow-sm border border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <select aria-label="Filter APIs by environment" value={apiFilterEnv} onChange={(e) => setApiFilterEnv(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
            <option value="">All Environments</option>
            {apiEnvs.map((env) => (<option key={env} value={env}>{env}</option>))}
          </select>
          <select aria-label="Filter APIs by authentication" value={apiFilterAuth} onChange={(e) => setApiFilterAuth(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
            <option value="">All Auth Types</option>
            {apiAuths.map((auth) => (<option key={auth} value={auth}>{auth}</option>))}
          </select>
          <select aria-label="Filter APIs by type" value={apiFilterType} onChange={(e) => setApiFilterType(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
            <option value="">All API Types</option>
            {apiTypes.map((tp) => (<option key={tp} value={tp}>{tp}</option>))}
          </select>
          <select aria-label="Filter APIs by documentation" value={apiFilterDoc} onChange={(e) => setApiFilterDoc(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
            <option value="">All Docs Status</option>
            <option value="documented">Documented</option>
            <option value="undocumented">Undocumented</option>
          </select>
          {(apiFilterEnv || apiFilterAuth || apiFilterType || apiFilterDoc) && (
            <button onClick={() => { setApiFilterEnv(""); setApiFilterAuth(""); setApiFilterType(""); setApiFilterDoc(""); }} className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700">
              Reset
            </button>
          )}
        </div>
        <span className="text-slate-500 font-mono">
          Showing {visibleApis.length} of {apis.length} APIs · Sorted by {apiSortBy} ({apiSortDir})
        </span>
      </div>

      <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
        {visibleApis.length === 0 ? (
          <div data-testid="empty-apis-state" className="p-6 text-center text-xs text-slate-500">
            No APIs match the selected filters.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500 border-b border-slate-200">
              <tr>
                <th className="p-3">Asset</th>
                <th><button onClick={() => toggleApiSort("env")} className="hover:text-blue-700 font-semibold">Environment {apiSortBy === "env" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
                <th><button onClick={() => toggleApiSort("api_type")} className="hover:text-blue-700 font-semibold">Type {apiSortBy === "api_type" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
                <th>Endpoint URL</th>
                <th><button onClick={() => toggleApiSort("auth_type")} className="hover:text-blue-700 font-semibold">Auth {apiSortBy === "auth_type" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
                <th><button onClick={() => toggleApiSort("documented")} className="hover:text-blue-700 font-semibold">Status {apiSortBy === "documented" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
                <th><button onClick={() => toggleApiSort("risk_score")} className="hover:text-blue-700 font-semibold">Risk {apiSortBy === "risk_score" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
                <th><button onClick={() => toggleApiSort("confidence")} className="hover:text-blue-700 font-semibold">Confidence {apiSortBy === "confidence" ? (apiSortDir === "asc" ? "▲" : "▼") : ""}</button></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {visibleApis.map((x) => (
                <tr
                  key={x.id}
                  onClick={() => onInspect({ subjectType: "api", subjectId: x.id, title: `${x.api_type} ${x.base_url}`, extra: { asset: x.asset, env: x.env, auth_type: x.auth_type, risk_score: x.risk_score, endpoints: x.endpoints, docs: x.docs_url } })}
                  className="hover:bg-slate-50 cursor-pointer"
                >
                  <td className="p-3 font-mono text-slate-700">{x.asset || "-"}</td>
                  <td><EnvBadge env={x.env || "Unknown"} /></td>
                  <td className="font-semibold text-amber-800">{x.api_type}</td>
                  <td className="font-mono text-blue-700">{x.base_url}</td>
                  <td className="font-mono">{x.auth_type}</td>
                  <td>
                    {x.documented ? (
                      <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-700">Documented</span>
                    ) : (
                      <span className="px-2 py-0.5 rounded bg-red-500/20 text-rose-800 font-semibold">Undocumented</span>
                    )}
                  </td>
                  <td className="font-mono font-bold text-rose-800">{x.risk_score}</td>
                  <td><ConfidenceBadge value={x.confidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
