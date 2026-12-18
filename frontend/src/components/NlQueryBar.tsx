import React, { useState } from "react";
import { Search, Sparkles, AlertCircle, X } from "lucide-react";
import { api } from "../api/client";

const PRESETS = [
  "Show shadow assets",
  "Show undocumented APIs with no auth",
  "Show critical findings with risk > 60",
  "Show unreviewed lookalike domains",
  "Show third-party vendors with risk >= 70"
];

export function NlQueryBar({ scanId }: { scanId?: number }) {
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  const execute = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.runNlQuery(trimmed, scanId, 25);
      setResult(res);
    } catch (err: any) {
      setResult(null);
      setError(err?.message || "Query rejected or failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    execute(question);
  };

  const columns =
    result && Array.isArray(result.items) && result.items.length > 0
      ? Object.keys(result.items[0]).filter((k) => !["evidence", "diff", "signals"].includes(k)).slice(0, 6)
      : [];

  return (
    <section aria-label="Safe natural-language exploration" className="no-print mb-5 p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-2.5">
      <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-cyan-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="Ask Drishti in plain English"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask Drishti (validated allowlist query — never raw SQL): e.g. Show shadow assets..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <button
          type="submit"
          disabled={loading || !question.trim()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold"
        >
          <Sparkles className="w-3.5 h-3.5" />
          {loading ? "Exploring..." : "Explore"}
        </button>
        {(result || error) && (
          <button
            type="button"
            aria-label="Clear query results"
            onClick={() => { setResult(null); setError(null); }}
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </form>

      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className="text-slate-500">Examples:</span>
        {PRESETS.map((p) => (
          <button
            key={p}
            type="button"
            onClick={() => { setQuestion(p); execute(p); }}
            className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:border-cyan-500/50 hover:text-cyan-200"
          >
            {p}
          </button>
        ))}
      </div>

      {error && (
        <div role="alert" data-testid="nl-query-error" className="p-2.5 rounded-lg bg-red-950/40 border border-red-500/40 text-xs text-red-200 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div data-testid="nl-query-results" className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-cyan-300 font-medium">{result.explanation}</span>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400">
              IR: entity={result.parsed_query?.entity} · filters={result.parsed_query?.filters?.length ?? 0} · scan=#{result.scan_id ?? "latest"}
            </span>
          </div>
          {result.items.length === 0 ? (
            <p className="text-slate-400">No matching records for this query.</p>
          ) : (
            <div className="overflow-x-auto max-h-56">
              <table className="w-full text-left text-[11px]">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    {columns.map((c) => (
                      <th key={c} className="py-1.5 pr-3 font-mono">{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {result.items.map((row: any, idx: number) => (
                    <tr key={row.id ?? idx}>
                      {columns.map((c) => (
                        <td key={c} className="py-1.5 pr-3 font-mono text-slate-200 truncate max-w-[220px]">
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
