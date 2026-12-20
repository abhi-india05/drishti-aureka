import React, { useEffect, useState } from "react";
import { Shield, Search, Link2, Database, RefreshCw, AlertCircle, CheckCircle2, Info } from "lucide-react";
import { api } from "../api/client";

type TiTab = "overview" | "indicators" | "matches" | "feeds";

export function ThreatIntelPage() {
  const [tab, setTab] = useState<TiTab>("overview");
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: "info" | "success"; text: string } | null>(null);

  const [overview, setOverview] = useState<any>(null);
  const [indData, setIndData] = useState<{ items: any[]; total: number }>({ items: [], total: 0 });
  const [indTypeFilter, setIndTypeFilter] = useState("");
  const [indStatusFilter, setIndStatusFilter] = useState("");
  const [indSearch, setIndSearch] = useState("");

  const [matchData, setMatchData] = useState<{ items: any[]; total: number }>({ items: [], total: 0 });
  const [matchDispFilter, setMatchDispFilter] = useState("");
  const [matchCatFilter, setMatchCatFilter] = useState("");
  const [reviewDrafts, setReviewDrafts] = useState<Record<number, { reason: string; notes: string }>>({});

  const [feeds, setFeeds] = useState<any[]>([]);
  const [runs, setRuns] = useState<any[]>([]);

  const loadTab = async (active: TiTab) => {
    setLoading(true);
    setError(null);
    try {
      if (active === "overview") {
        setOverview(await api.getThreatIntelOverview());
      } else if (active === "indicators") {
        setIndData(
          await api.getThreatIndicators({
            indicator_type: indTypeFilter || undefined,
            status: indStatusFilter || undefined,
            search: indSearch.trim() || undefined,
            limit: 100
          })
        );
      } else if (active === "matches") {
        setMatchData(
          await api.getThreatMatches({
            disposition: matchDispFilter || undefined,
            match_category: matchCatFilter || undefined
          })
        );
      } else if (active === "feeds") {
        const [f, r] = await Promise.all([api.getThreatFeeds(), api.getThreatFeedRuns()]);
        setFeeds(f || []);
        setRuns(r || []);
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load threat intelligence data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTab(tab);
  }, [tab, indTypeFilter, indStatusFilter, matchDispFilter, matchCatFilter]);

  const handleSync = async (sourceKey?: string) => {
    setSyncing(true);
    setError(null);
    try {
      const res = await api.syncThreatFeeds({ source_key: sourceKey, correlate: true });
      const runCount = Array.isArray(res?.runs) ? res.runs.length : 0;
      const failedCount = (res?.runs || []).filter((x: any) => x?.run?.status === "failed").length;
      const activeMatches = res?.correlation?.total_active_matches ?? 0;
      setNotice({
        tone: failedCount > 0 ? "info" : "success",
        text: `Synced ${runCount} feed source(s) (${failedCount} failed). Active correlated matches: ${activeMatches}.`
      });
      await loadTab(tab);
    } catch (err: any) {
      setError(err?.message || "Threat feed sync failed.");
    } finally {
      setSyncing(false);
    }
  };

  const handleToggleFeed = async (feed: any) => {
    setError(null);
    try {
      const updated = await api.updateThreatFeed(feed.source_key, { enabled: !feed.enabled });
      setNotice({
        tone: "info",
        text: `Feed '${updated.source_key}' ${updated.enabled ? "enabled" : "disabled"}.`
      });
      await loadTab("feeds");
    } catch (err: any) {
      setError(err?.message || "Failed to update feed configuration.");
    }
  };

  const handleReviewMatch = async (
    matchId: number,
    disposition: "confirmed" | "rejected" | "inconclusive" | "needs_investigation"
  ) => {
    const draft = reviewDrafts[matchId] || { reason: "", notes: "" };
    setError(null);
    try {
      const updated = await api.reviewThreatMatch(matchId, {
        disposition,
        reason: draft.reason.trim(),
        notes: draft.notes.trim()
      });
      setNotice({
        tone: "success",
        text: `Threat match #${updated.id} disposition set to '${updated.disposition}' (Audit #${updated.audit_log_id ?? "-"}). Underlying indicator preserved.`
      });
      await loadTab("matches");
    } catch (err: any) {
      setError(err?.message || "Failed to record match review.");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap gap-2" role="tablist">
          {[
            ["overview", "Overview", Shield],
            ["indicators", "IOC Explorer", Search],
            ["matches", "Threat Matches", Link2],
            ["feeds", "Feed Management", Database]
          ].map(([k, lbl, Icon]: any) => (
            <button
              key={k}
              role="tab"
              aria-selected={tab === k}
              onClick={() => { setTab(k); setNotice(null); }}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-blue-50 text-blue-700 border border-blue-300" : "bg-white shadow-sm text-slate-500 hover:text-slate-800"}`}
            >
              <Icon className="w-3.5 h-3.5" />
              {lbl}
            </button>
          ))}
        </div>

        <button
          disabled={syncing}
          onClick={() => handleSync(undefined)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#090D16] text-white hover:bg-slate-800 disabled:opacity-50 text-xs font-semibold"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncing ? "animate-spin" : ""}`} />
          {syncing ? "Syncing Feeds..." : "Sync Enabled Feeds & Correlate"}
        </button>
      </div>

      {notice && (
        <div role="status" className={`p-3 rounded-lg text-xs border flex items-center gap-2 ${notice.tone === "success" ? "bg-emerald-50 border-emerald-200 text-emerald-900" : "bg-amber-50 border-amber-200 text-amber-900"}`}>
          {notice.tone === "success" ? <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" /> : <Info className="w-4 h-4 shrink-0 text-amber-600" />}
          <span>{notice.text}</span>
        </div>
      )}
      {error && (
        <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-700" />
          <span>{error}</span>
        </div>
      )}
      {loading && <p className="text-xs text-slate-500">Loading threat intelligence...</p>}

      {/* 1. OVERVIEW */}
      {tab === "overview" && overview && (
        <div className="space-y-4 text-xs">
          {overview.contains_synthetic_fixtures && (
            <div data-testid="ti-synthetic-banner" className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-900">
              <b>Curated Offline Fixture Data Active:</b> Indicators and/or KEV entries marked <span className="font-mono">SYNTHETIC FIXTURE</span> are deterministic offline demonstration datasets and do not represent live external threat telemetry.
            </div>
          )}

          <div className="grid sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">Active Indicators</p>
              <p className="text-xl font-bold font-mono text-blue-700">{overview.total_active_indicators}</p>
            </div>
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">Expired Indicators</p>
              <p className="text-xl font-bold font-mono text-slate-500">{overview.expired_indicators}</p>
            </div>
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">KEV Entries / Linked</p>
              <p className="text-xl font-bold font-mono text-rose-700">
                {overview.total_kev_entries} / {overview.matches_summary?.kev_linked_findings ?? 0}
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">Unreviewed Matches</p>
              <p className="text-xl font-bold font-mono text-amber-800">{overview.matches_summary?.unreviewed ?? 0}</p>
            </div>
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">Confirmed Matches</p>
              <p className="text-xl font-bold font-mono text-emerald-700">{overview.matches_summary?.confirmed ?? 0}</p>
            </div>
            <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200">
              <p className="text-slate-500 text-[11px]">Live External Feeds</p>
              <p className="text-sm font-bold font-mono mt-1 text-slate-800">{overview.live_feeds_enabled ? "ENABLED" : "OFFLINE-FIRST"}</p>
            </div>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
              <h4 className="font-semibold text-slate-800">Active Indicators by Type & Source</h4>
              <div className="flex flex-wrap gap-2">
                {Object.entries(overview.indicators_by_type || {}).length === 0 ? (
                  <span className="text-slate-500">No active indicators ingested yet. Click &quot;Sync Enabled Feeds &amp; Correlate&quot;.</span>
                ) : (
                  Object.entries(overview.indicators_by_type).map(([k, v]: any) => (
                    <span key={k} className="px-2 py-1 rounded bg-slate-50 border border-slate-200 font-mono text-blue-700">
                      {k}: {v}
                    </span>
                  ))
                )}
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                {Object.entries(overview.indicators_by_source || {}).map(([k, v]: any) => (
                  <span key={k} className="px-2 py-0.5 rounded bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700">
                    source={k} ({v})
                  </span>
                ))}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
              <h4 className="font-semibold text-slate-800">Feed Health & Freshness</h4>
              <div className="space-y-1.5">
                {(overview.feeds || []).map((f: any) => (
                  <div key={f.source_key} className="flex items-center justify-between p-2 rounded bg-slate-50 border border-slate-200 font-mono text-[11px]">
                    <span>
                      {f.source_key}{" "}
                      {f.is_synthetic_fixture && <span className="px-1 py-0.2 rounded bg-amber-500/20 text-amber-800 text-[9px]">FIXTURE</span>}
                    </span>
                    <span className={f.status === "healthy" ? "text-emerald-700" : f.status === "error" ? "text-rose-800" : "text-slate-500"}>
                      {f.status} · {f.freshness_status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded p-2.5">
            {overview.governance_notice}
          </p>
        </div>
      )}

      {/* 2. IOC EXPLORER (DEFANGED, NEVER CLICKABLE!) */}
      {tab === "indicators" && (
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              aria-label="Search indicators"
              value={indSearch}
              onChange={(e) => setIndSearch(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") loadTab("indicators"); }}
              placeholder="Search normalized value or threat category..."
              className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 flex-1 min-w-[220px]"
            />
            <select aria-label="Filter indicators by type" value={indTypeFilter} onChange={(e) => setIndTypeFilter(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
              <option value="">All Types</option>
              <option value="ipv4">IPv4</option>
              <option value="ipv6">IPv6</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="sha256">SHA-256</option>
              <option value="sha1">SHA-1</option>
              <option value="md5">MD5</option>
            </select>
            <select aria-label="Filter indicators by status" value={indStatusFilter} onChange={(e) => setIndStatusFilter(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
              <option value="">All Statuses</option>
              <option value="active">Active</option>
              <option value="expired">Expired</option>
            </select>
            <button onClick={() => loadTab("indicators")} className="px-3 py-1.5 rounded bg-slate-100 hover:bg-slate-200">Search</button>
          </div>

          <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
            {indData.items.length === 0 ? (
              <div data-testid="empty-indicators-state" className="p-6 text-center text-slate-500">
                No threat indicators found. Sync an enabled feed to ingest normalized indicators.
              </div>
            ) : (
              <table className="w-full text-left">
                <thead className="text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="p-3">Type</th>
                    <th>Indicator (Defanged — Non-Clickable)</th>
                    <th>Source & Provenance</th>
                    <th>Category & Tags</th>
                    <th>Source Confidence</th>
                    <th>Status / Freshness</th>
                    <th>Matches</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {indData.items.map((ind) => (
                    <tr key={ind.id}>
                      <td className="p-3 font-mono uppercase text-blue-700">{ind.indicator_type}</td>
                      <td className="font-mono text-rose-700 max-w-xs break-all">
                        <code className="px-2 py-0.5 rounded bg-[#090D16] text-rose-300">{ind.defanged_value}</code>
                      </td>
                      <td>
                        <div className="font-mono text-slate-800">{ind.source_name}</div>
                        {ind.is_synthetic_fixture && (
                          <span className="inline-block px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-800 text-[10px] font-mono">
                            SYNTHETIC FIXTURE
                          </span>
                        )}
                      </td>
                      <td>
                        <div className="text-slate-800">{ind.threat_category}</div>
                        <div className="text-[10px] font-mono text-slate-500">{(ind.threat_tags || []).join(", ")}</div>
                      </td>
                      <td className="font-mono">
                        {ind.source_confidence_available ? `${ind.source_confidence}/100` : <span className="text-slate-500">Unavailable</span>}
                      </td>
                      <td className="font-mono text-[11px]">
                        <span className={ind.status === "expired" ? "text-slate-500" : "text-emerald-700"}>{ind.status}</span>
                        <div className="text-[10px] text-slate-500">{ind.freshness_status}</div>
                      </td>
                      <td className="font-mono">{ind.linked_match_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* 3. THREAT MATCHES & ANALYST REVIEW */}
      {tab === "matches" && (
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Filter matches by disposition" value={matchDispFilter} onChange={(e) => setMatchDispFilter(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
              <option value="">All Dispositions</option>
              <option value="unreviewed">Unreviewed</option>
              <option value="confirmed">Confirmed</option>
              <option value="rejected">Rejected</option>
              <option value="inconclusive">Inconclusive</option>
              <option value="needs_investigation">Needs Investigation</option>
            </select>
            <select aria-label="Filter matches by category" value={matchCatFilter} onChange={(e) => setMatchCatFilter(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
              <option value="">All Match Categories</option>
              <option value="exact_ip_match">Exact IP Match</option>
              <option value="exact_domain_match">Exact Domain Match</option>
              <option value="normalized_domain_match">Normalized Domain Match</option>
              <option value="exact_url_match">Exact URL Match</option>
              <option value="cve_kev_match">CVE / KEV Match</option>
              <option value="vendor_associated_context">Vendor-Associated Context</option>
              <option value="technology_associated_context">Technology-Associated Context</option>
            </select>
            <span className="text-slate-500 font-mono ml-auto">{matchData.total} match(es)</span>
          </div>

          {matchData.items.length === 0 ? (
            <div data-testid="empty-matches-state" className="p-6 rounded-xl bg-white shadow-sm border border-slate-200 text-center text-slate-500">
              No threat intelligence matches found. Run a scan and sync enabled threat feeds to correlate observations.
            </div>
          ) : (
            matchData.items.map((m) => {
              const draft = reviewDrafts[m.id] || { reason: m.review_reason || "", notes: m.review_notes || "" };
              const setD = (patch: Partial<typeof draft>) =>
                setReviewDrafts((prev) => ({ ...prev, [m.id]: { ...draft, ...patch } }));
              return (
                <div key={m.id} data-testid={`threat-match-${m.id}`} className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-800 font-mono text-[10px]">
                        {m.match_category}
                      </span>
                      <span className="font-mono text-slate-700">Source: {m.source_name}</span>
                      {m.is_synthetic_fixture && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-800 font-mono text-[10px]">SYNTHETIC FIXTURE</span>
                      )}
                      <span className="font-mono text-slate-500">Freshness: {m.freshness_status}</span>
                    </div>
                    <span className={`px-2 py-0.5 rounded font-mono text-[10px] uppercase ${m.disposition === "confirmed" ? "bg-emerald-500/20 text-emerald-700" : m.disposition === "rejected" ? "bg-slate-100 text-slate-500" : "bg-amber-500/20 text-amber-900"}`}>
                      {m.disposition}
                    </span>
                  </div>

                  <p className="text-slate-800">{m.explanation}</p>

                  {/* Strictly separated 3-score display (WP5) */}
                  <div className="grid sm:grid-cols-3 gap-2 font-mono text-[11px]">
                    <div className="p-2 rounded bg-slate-50 border border-slate-200">
                      <span className="text-slate-500">Source Confidence: </span>
                      <b>{m.source_confidence_available ? `${m.source_confidence}/100` : "Unavailable"}</b>
                    </div>
                    <div className="p-2 rounded bg-slate-50 border border-slate-200">
                      <span className="text-slate-500">Match Quality: </span>
                      <b className="text-blue-700">{m.match_quality_score}/100</b>
                    </div>
                    <div className="p-2 rounded bg-slate-50 border border-slate-200">
                      <span className="text-slate-500">Business Relevance: </span>
                      <b className="text-amber-800">{m.business_relevance_score}/100</b>
                    </div>
                  </div>

                  <div className="text-[11px] font-mono text-slate-500 flex flex-wrap gap-3">
                    {m.indicator && <span>IOC: <code>{m.indicator.defanged_value}</code></span>}
                    {m.kev && <span>KEV: <b>{m.kev.cve_id}</b> (Ransomware: {m.kev.known_ransomware_use})</span>}
                    {m.asset && <span>Asset: <b className="text-blue-700">{m.asset.fqdn}</b> ({m.asset.env})</span>}
                    {m.vendor && <span>Vendor: <b className="text-indigo-700">{m.vendor.name}</b></span>}
                    {m.finding && <span>Finding #{m.finding.id} ({m.finding.verdict})</span>}
                  </div>

                  <div className="grid sm:grid-cols-2 gap-2">
                    <input
                      value={draft.reason}
                      onChange={(e) => setD({ reason: e.target.value })}
                      placeholder="Analyst disposition reason"
                      aria-label={`Review reason for match ${m.id}`}
                      className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs"
                    />
                    <input
                      value={draft.notes}
                      onChange={(e) => setD({ notes: e.target.value })}
                      placeholder="Supporting investigation notes"
                      aria-label={`Review notes for match ${m.id}`}
                      className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs"
                    />
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    <button onClick={() => handleReviewMatch(m.id, "confirmed")} className="px-2.5 py-1 rounded bg-emerald-600 text-white hover:bg-emerald-500 text-[11px] font-semibold">Confirm</button>
                    <button onClick={() => handleReviewMatch(m.id, "rejected")} className="px-2.5 py-1 rounded bg-rose-600 text-white hover:bg-red-600 text-[11px]">Reject</button>
                    <button onClick={() => handleReviewMatch(m.id, "inconclusive")} className="px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">Inconclusive</button>
                    <button onClick={() => handleReviewMatch(m.id, "needs_investigation")} className="px-2.5 py-1 rounded bg-amber-600 text-white hover:bg-amber-500 text-[11px]">Needs Investigation</button>
                  </div>

                  {Array.isArray(m.review_history) && m.review_history.length > 0 && (
                    <div className="pt-1 border-t border-slate-200 space-y-1">
                      <div className="text-[10px] font-semibold text-slate-500">Audit Review History</div>
                      {m.review_history.map((rh: any) => (
                        <div key={rh.id} className="text-[10px] font-mono text-slate-500">
                          {rh.previous_disposition} → <b>{rh.new_disposition}</b> by {rh.reviewer} {rh.reason ? `· ${rh.reason}` : ""} (Audit #{rh.audit_log_id ?? "-"})
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* 4. FEED MANAGEMENT */}
      {tab === "feeds" && (
        <div className="space-y-4 text-xs">
          <div className="space-y-2.5">
            {feeds.map((f) => (
              <div key={f.source_key} className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-semibold text-slate-900">{f.name}</span>{" "}
                    <span className="font-mono text-[11px] text-blue-700">({f.source_key})</span>{" "}
                    {f.is_synthetic_fixture ? (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-800 font-mono text-[10px]">OFFLINE FIXTURE</span>
                    ) : (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">PUBLIC LIVE SOURCE</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <button onClick={() => handleToggleFeed(f)} aria-label={`Toggle feed ${f.source_key}`} className={`px-2 py-1 rounded text-[11px] font-mono ${f.enabled ? "bg-emerald-500/20 text-emerald-700" : "bg-slate-100 text-slate-500"}`}>
                      {f.enabled ? "ENABLED" : "DISABLED"}
                    </button>
                    <button disabled={syncing} onClick={() => handleSync(f.source_key)} aria-label={`Sync feed ${f.source_key}`} className="px-2.5 py-1 rounded bg-[#090D16] text-white hover:bg-slate-800 disabled:opacity-50 text-[11px] font-semibold">
                      Sync Now
                    </button>
                  </div>
                </div>
                <p className="text-[11px] text-slate-500">{f.provenance_note}</p>
                <div className="font-mono text-[11px] text-slate-700 flex flex-wrap gap-4">
                  <span>Status: <b>{f.status}</b> ({f.freshness_status})</span>
                  <span>Last Success: {f.last_success_at ? f.last_success_at.slice(0, 19).replace("T", " ") : "Never"}</span>
                  <span>Counts: recv={f.last_counts?.received ?? 0} acc={f.last_counts?.accepted ?? 0} upd={f.last_counts?.updated ?? 0} rej={f.last_counts?.rejected ?? 0}</span>
                </div>
                {f.last_error && (
                  <div className="p-2 rounded bg-rose-50 border border-rose-200 text-rose-900 font-mono text-[11px]">
                    Last Error: {f.last_error}
                  </div>
                )}
              </div>
            ))}
          </div>

          {runs.length > 0 && (
            <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
              <h4 className="p-3 font-semibold text-slate-800 border-b border-slate-200">Recent Ingestion History</h4>
              <table className="w-full text-left text-[11px] font-mono">
                <thead className="text-slate-500 border-b border-slate-200">
                  <tr><th className="p-2.5">Source</th><th>Trigger</th><th>Status</th><th>Recv / Acc / Upd / Rej</th><th>Error</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {runs.map((r) => (
                    <tr key={r.id}>
                      <td className="p-2.5 text-blue-700">{r.source_key}</td>
                      <td>{r.trigger_mode} ({r.actor})</td>
                      <td>{r.status}</td>
                      <td>{r.records_received} / {r.records_accepted} / {r.records_updated} / {r.records_rejected}</td>
                      <td className="text-amber-800">{r.error_summary || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
