import React, { useState } from "react";
import { Search, Sparkles, AlertCircle, X } from "lucide-react";
import { ApiError, api } from "../api/client";

const PRESETS = [
  "Show shadow assets",
  "Show undocumented APIs with no auth",
  "Show critical findings with risk > 60",
  "Identify dependencies associated with known vulnerabilities",
  "Find threat indicators matching a vendor"
];

export function NlQueryBar({ scanId }: { scanId?: number }) {
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [suggestions, setSuggestions] = useState<string[]>([]);

  const execute = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setSuggestions([]);
    try {
      const res = await api.runNlQuery(trimmed, scanId, 25);
      setResult(res);
    } catch (err: any) {
      setResult(null);
      setError(err?.message || "Query rejected or failed.");
      if (err instanceof ApiError && Array.isArray(err.suggestions)) {
        setSuggestions(err.suggestions);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    execute(question);
  };

  const isCompare = result?.query_mode === "compare" && result?.comparison;
  const columns =
    !isCompare && result && Array.isArray(result.items) && result.items.length > 0
      ? Object.keys(result.items[0]).filter((k) => !["evidence", "diff", "signals", "heuristic_breakdown"].includes(k)).slice(0, 6)
      : [];

  return (
    <section aria-label="Deterministic constrained filter exploration" className="no-print mb-5 p-3.5 rounded-xl bg-white border border-slate-200 shadow-sm space-y-2.5">
      <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="Ask Drishti in plain English"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Constrained Filter Query (Allowlisted DSL — never raw SQL): e.g. Show shadow assets, Compare scan 1 and scan 2..."
            className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-900 placeholder-slate-400 focus:bg-white focus:border-blue-500 focus:outline-none"
          />
        </div>
        <button type="submit" disabled={loading || !question.trim()} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#090D16] hover:bg-slate-800 text-white disabled:opacity-50 text-xs font-semibold">
          <Sparkles className="w-3.5 h-3.5 text-blue-400" />
          {loading ? "Exploring..." : "Explore"}
        </button>
        {(result || error) && (
          <button type="button" aria-label="Clear query results" onClick={() => { setResult(null); setError(null); setSuggestions([]); }} className="p-2 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-500">
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </form>

      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className="text-slate-500 font-medium">Examples:</span>
        {PRESETS.map((p) => (
          <button key={p} type="button" onClick={() => { setQuestion(p); execute(p); }} className="px-2 py-0.5 rounded-md bg-slate-50 border border-slate-200 text-slate-700 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-800">
            {p}
          </button>
        ))}
      </div>

      {error && (
        <div role="alert" data-testid="nl-query-error" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-900 space-y-1">
          <div className="flex items-center gap-2 font-medium">
            <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
            <span>{error}</span>
          </div>
          {suggestions.length > 0 && <div className="pl-6 text-[11px] text-rose-800">Suggestions: {suggestions.join(" · ")}</div>}
        </div>
      )}

      {result && (
        <div data-testid="nl-query-results" className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-slate-900 font-semibold">{result.explanation}</span>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-white border border-slate-200 text-slate-600">
              DSL: {result.parser_mode || "deterministic_keyword_dsl"} · entity={result.parsed_query?.entity} · filters={result.parsed_query?.filters?.length ?? 0} · scan=#{result.scan_id ?? "latest"}
            </span>
          </div>

          {isCompare ? (
            <div data-testid="nl-query-comparison" className="p-3 rounded-lg bg-white border border-slate-200 space-y-1 font-mono text-[11px] text-slate-800">
              <div>Scan #{result.comparison.scan_a.id} (risk {result.comparison.scan_a.total_risk}) → Scan #{result.comparison.scan_b.id} (risk {result.comparison.scan_b.total_risk}) · Delta: <b className="text-rose-700">{result.comparison.risk_delta >= 0 ? `+${result.comparison.risk_delta}` : result.comparison.risk_delta}</b></div>
              <div>Assets Added: {(result.comparison.assets_added || []).join(", ") || "None"} | Removed: {(result.comparison.assets_removed || []).join(", ") || "None"}</div>
              <div>Findings Added: {(result.comparison.findings_added || []).length} | Resolved: {(result.comparison.findings_resolved || []).length} | Tech Changes: {(result.comparison.technology_changes || []).length}</div>
            </div>
          ) : result.items.length === 0 ? (
            <p className="text-slate-500">No matching records for this query.</p>
          ) : (
            <div className="overflow-x-auto max-h-56 bg-white rounded-lg border border-slate-200">
              <table className="w-full text-left text-[11px]">
                <thead className="text-slate-500 bg-slate-50 border-b border-slate-200">
                  <tr>{columns.map((c) => (<th key={c} className="py-2 px-3 font-mono font-semibold">{c}</th>))}</tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {result.items.map((row: any, idx: number) => (
                    <tr key={row.id ?? idx} className="hover:bg-slate-50">
                      {columns.map((c) => (
                        <td key={c} className="py-2 px-3 font-mono text-slate-800 truncate max-w-[220px]">
                          {typeof row[c] === "boolean" ? String(row[c]) : row[c] ?? "-"}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
