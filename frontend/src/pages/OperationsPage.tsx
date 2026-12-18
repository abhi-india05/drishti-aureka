import React, { useEffect, useState } from "react";
import { Bell, CheckCheck, Wrench, Globe, CalendarClock, GitCompare, AlertCircle, RefreshCw } from "lucide-react";
import { api } from "../api/client";

type OpsTab = "alerts" | "remediation" | "lookalikes" | "monitoring";

export function OperationsPage({
  scans,
  initialTab = "alerts",
  onAlertsChanged
}: {
  scans: any[];
  initialTab?: OpsTab;
  onAlertsChanged?: () => void;
}) {
  const [tab, setTab] = useState<OpsTab>(initialTab);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Alerts state
  const [notifData, setNotifData] = useState<{ items: any[]; total: number; unread_count: number }>({ items: [], total: 0, unread_count: 0 });
  const [prefs, setPrefs] = useState<any[]>([]);
  const [filterUnreadOnly, setFilterUnreadOnly] = useState(false);

  // Remediation state
  const [remItems, setRemItems] = useState<any[]>([]);
  const [remSummary, setRemSummary] = useState<any>(null);
  const [remDrafts, setRemDrafts] = useState<Record<number, { assignee: string; owner_team: string; due_date: string; evidence_note: string }>>({});
  const [historyFor, setHistoryFor] = useState<{ findingId: number; rows: any[] } | null>(null);

  // Lookalikes & DNS Hygiene state
  const [hygiene, setHygiene] = useState<any>(null);

  // Schedules & Compare state
  const [schedules, setSchedules] = useState<any[]>([]);
  const [newSchedName, setNewSchedName] = useState("");
  const [newSchedInterval, setNewSchedInterval] = useState(60);
  const [compareA, setCompareA] = useState<string>("");
  const [compareB, setCompareB] = useState<string>("");
  const [compareResult, setCompareResult] = useState<any>(null);

  const completedScans = scans.filter((s) => s.status === "completed");

  const loadTab = async (activeTab: OpsTab) => {
    setLoading(true);
    setError(null);
    try {
      if (activeTab === "alerts") {
        const [n, p] = await Promise.all([
          api.getNotifications(filterUnreadOnly ? { is_read: false } : undefined),
          api.getNotificationPreferences()
        ]);
        setNotifData(n);
        setPrefs(p);
      } else if (activeTab === "remediation") {
        const [r, s] = await Promise.all([api.getRemediations(), api.getRemediationSummary()]);
        setRemItems(r.items || []);
        setRemSummary(s);
      } else if (activeTab === "lookalikes") {
        setHygiene(await api.getDnsHygiene());
      } else if (activeTab === "monitoring") {
        setSchedules(await api.listSchedules());
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load operations data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTab(tab);
  }, [tab, filterUnreadOnly]);

  const handleMarkRead = async (id: number, isRead: boolean) => {
    try {
      await api.markNotificationRead(id, isRead);
      await loadTab("alerts");
      onAlertsChanged?.();
    } catch (err: any) {
      setError(err?.message || "Failed to update notification.");
    }
  };

  const handleMarkAllRead = async () => {
    try {
      const res = await api.markAllNotificationsRead();
      setNotice(`Marked ${res.marked_read} notification(s) as read.`);
      await loadTab("alerts");
      onAlertsChanged?.();
    } catch (err: any) {
      setError(err?.message || "Failed to mark notifications read.");
    }
  };

  const handleRetryNotif = async (id: number) => {
    try {
      const res = await api.retryNotification(id);
      setNotice(`Retry #${res.retry_count} status: ${res.delivery_status}${res.last_error ? ` (${res.last_error})` : ""}`);
      await loadTab("alerts");
    } catch (err: any) {
      setError(err?.message || "Retry failed.");
    }
  };

  const handleSaveRemediation = async (item: any, statusOverride?: string) => {
    const draft = remDrafts[item.finding_id] || {
      assignee: item.assignee || "",
      owner_team: item.owner_team || "",
      due_date: item.due_date ? String(item.due_date).slice(0, 10) : "",
      evidence_note: item.evidence_note || ""
    };
    setError(null);
    try {
      const updated = await api.upsertRemediation(item.finding_id, {
        assignee: draft.assignee,
        owner_team: draft.owner_team,
        due_date: draft.due_date || undefined,
        evidence_note: draft.evidence_note,
        status: statusOverride || item.status
      });
      setNotice(`Finding #${updated.finding_id} updated to '${updated.status}'.`);
      await loadTab("remediation");
    } catch (err: any) {
      setError(err?.message || "Failed to save remediation.");
    }
  };

  const handleViewRemHistory = async (findingId: number) => {
    try {
      const rows = await api.getRemediationHistory(findingId);
      setHistoryFor({ findingId, rows });
    } catch (err: any) {
      setError(err?.message || "Failed to load remediation history.");
    }
  };

  const handleReviewLookalike = async (id: number, status: "benign" | "confirmed_threat" | "monitoring") => {
    try {
      await api.reviewLookalike(id, status, `Reviewed via Operations console as ${status}`);
      setNotice(`Lookalike #${id} marked '${status}'.`);
      await loadTab("lookalikes");
    } catch (err: any) {
      setError(err?.message || "Failed to review lookalike.");
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSchedName.trim()) return;
    try {
      await api.createSchedule({ name: newSchedName.trim(), mode: "lab", interval_minutes: Number(newSchedInterval) || 60, enabled: true });
      setNewSchedName("");
      setNotice("Scan schedule created.");
      await loadTab("monitoring");
    } catch (err: any) {
      setError(err?.message || "Failed to create schedule.");
    }
  };

  const handleCompare = async () => {
    if (!compareA || !compareB) return;
    setError(null);
    try {
      setCompareResult(await api.compareScans(Number(compareA), Number(compareB)));
    } catch (err: any) {
      setError(err?.message || "Failed to compare scans.");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3" role="tablist">
        {[
          ["alerts", `Alerts & Notifications (${notifData.unread_count} unread)`, Bell],
          ["remediation", "Remediation Workflow", Wrench],
          ["lookalikes", "Lookalikes & DNS Hygiene", Globe],
          ["monitoring", "Schedules & Scan Compare", CalendarClock]
        ].map(([k, lbl, Icon]: any) => (
          <button
            key={k}
            role="tab"
            aria-selected={tab === k}
            onClick={() => { setTab(k); setNotice(null); }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400 hover:text-slate-200"}`}
          >
            <Icon className="w-3.5 h-3.5" />
            {lbl}
          </button>
        ))}
      </div>

      {notice && (
        <div role="status" className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div role="alert" className="p-3 rounded-lg bg-red-950/40 border border-red-500/40 text-xs text-red-200 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}
      {loading && <p className="text-xs text-slate-400">Loading operations data...</p>}

      {/* 1. ALERTS & NOTIFICATIONS */}
      {tab === "alerts" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={filterUnreadOnly} onChange={(e) => setFilterUnreadOnly(e.target.checked)} />
              Show unread only
            </label>
            <button onClick={handleMarkAllRead} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs">
              <CheckCheck className="w-3.5 h-3.5 text-emerald-400" /> Mark All Read
            </button>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            {notifData.items.length === 0 ? (
              <div data-testid="empty-alerts-state" className="p-6 text-center text-xs text-slate-400">
                No security notifications recorded yet. Alerts are generated automatically from scan changes and reopened remediations.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="p-3">Priority / Severity</th>
                    <th>Alert</th>
                    <th>Channel & Delivery</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {notifData.items.map((n) => (
                    <tr key={n.id} className={n.is_read ? "opacity-70" : "bg-slate-900/90"}>
                      <td className="p-3 font-mono">
                        <span className="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 mr-1">{n.priority}</span>
                        <span>{n.severity}</span>
                      </td>
                      <td>
                        <div className="font-semibold text-slate-100">{n.title}</div>
                        <div className="text-[11px] text-slate-400">{n.summary}</div>
                      </td>
                      <td className="font-mono text-[11px]">
                        <div>{n.channel} · {n.delivery_status}</div>
                        {n.last_error && <div className="text-amber-300">{n.last_error}</div>}
                      </td>
                      <td>{n.is_read ? <span className="text-slate-500">Read</span> : <span className="text-cyan-300 font-semibold">Unread</span>}</td>
                      <td className="space-x-1.5">
                        <button onClick={() => handleMarkRead(n.id, !n.is_read)} className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px]">
                          {n.is_read ? "Mark Unread" : "Mark Read"}
                        </button>
                        {n.delivery_status !== "recorded_local" && n.retry_count < n.max_retries && (
                          <button onClick={() => handleRetryNotif(n.id)} className="px-2 py-1 rounded bg-indigo-600/40 hover:bg-indigo-600/60 text-[11px]">
                            Retry ({n.retry_count}/{n.max_retries})
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {/* Channel Preferences */}
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
            <h4 className="text-xs font-semibold text-slate-200">Notification Channel Boundaries & Preferences</h4>
            <div className="grid md:grid-cols-2 gap-2 text-xs">
              {prefs.map((p) => (
                <div key={p.channel} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2">
                  <div>
                    <div className="font-mono font-semibold text-cyan-300">
                      {p.channel} {p.external_delivery_implemented ? "(Local Active)" : "(Adapter Stub — Offline)"}
                    </div>
                    <div className="text-[11px] text-slate-400">{p.target_summary} · Min Severity: {p.min_severity}</div>
                  </div>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono ${p.enabled ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                    {p.enabled ? "ENABLED" : "DISABLED"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 2. REMEDIATION WORKFLOW */}
      {tab === "remediation" && (
        <div className="space-y-4">
          {remSummary && (
            <div data-testid="remediation-summary" className="grid sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                <p className="text-slate-400 text-[11px]">Open / Reopened Risk</p>
                <p className="text-lg font-bold text-red-400 font-mono">{remSummary.open_risk_score}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900 border border-amber-500/30">
                <p className="text-amber-300 text-[11px]">Analyst Claimed Fixed (Unverified)</p>
                <p className="text-lg font-bold text-amber-200 font-mono">{remSummary.analyst_claimed_fixed_risk}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900 border border-emerald-500/30">
                <p className="text-emerald-300 text-[11px]">System Scan-Verified Risk Removed</p>
                <p className="text-lg font-bold text-emerald-300 font-mono">{remSummary.system_verified_risk_removed}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
                <p className="text-slate-400 text-[11px]">Reopened / Overdue</p>
                <p className="text-lg font-bold text-slate-100 font-mono">
                  {remSummary.counts_by_status?.reopened ?? 0} / {remSummary.overdue_count ?? 0}
                </p>
              </div>
            </div>
          )}

          {historyFor && (
            <div className="p-4 rounded-xl bg-slate-900 border border-cyan-500/40 text-xs space-y-2">
              <div className="flex justify-between">
                <h4 className="font-semibold text-cyan-300">Remediation History — Finding #{historyFor.findingId}</h4>
                <button onClick={() => setHistoryFor(null)} className="text-slate-400 hover:text-white">Close</button>
              </div>
              {historyFor.rows.length === 0 ? (
                <p className="text-slate-400">No recorded state transitions yet.</p>
              ) : (
                historyFor.rows.map((h) => (
                  <div key={h.id} className="p-2 rounded bg-slate-950 border border-slate-800 flex justify-between font-mono text-[11px]">
                    <span>{h.from_status} → <b>{h.to_status}</b> ({h.actor_type}: {h.actor}) {h.note ? `· ${h.note}` : ""}</span>
                    <span className="text-slate-500">Audit #{h.audit_log_id ?? "-"}</span>
                  </div>
                ))
              )}
            </div>
          )}

          <div className="space-y-2.5">
            {remItems.length === 0 ? (
              <div className="p-6 rounded-xl bg-slate-900 border border-slate-800 text-center text-xs text-slate-400">
                No actionable findings require remediation tracking.
              </div>
            ) : (
              remItems.map((it) => {
                const draft = remDrafts[it.finding_id] || {
                  assignee: it.assignee || "",
                  owner_team: it.owner_team || "",
                  due_date: it.due_date ? String(it.due_date).slice(0, 10) : "",
                  evidence_note: it.evidence_note || ""
                };
                const setD = (patch: Partial<typeof draft>) =>
                  setRemDrafts((prev) => ({ ...prev, [it.finding_id]: { ...draft, ...patch } }));
                return (
                  <div key={it.finding_id} className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono text-cyan-300 mr-2">#{it.finding_id}</span>
                        <span className="font-semibold text-slate-100">{it.finding_title}</span>
                        <span className="ml-2 text-slate-400 font-mono">({it.asset} · Risk {it.finding_risk_score})</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded font-mono text-[10px] uppercase ${it.status === "verified_fixed" ? "bg-emerald-500/20 text-emerald-300" : it.status === "analyst_marked_fixed" ? "bg-amber-500/20 text-amber-300" : it.status === "reopened" ? "bg-red-500/20 text-red-300" : "bg-slate-800 text-slate-300"}`}>
                          {it.status.replace(/_/g, " ")}
                        </span>
                        {it.reopened_count > 0 && (
                          <span className="text-[10px] font-mono text-red-300">Reopened x{it.reopened_count}</span>
                        )}
                        <button onClick={() => handleViewRemHistory(it.finding_id)} className="text-cyan-400 hover:underline text-[11px]">History</button>
                      </div>
                    </div>
                    <div className="grid sm:grid-cols-4 gap-2">
                      <input value={draft.assignee} onChange={(e) => setD({ assignee: e.target.value })} placeholder="Assignee" aria-label={`Assignee for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-xs" />
                      <input value={draft.owner_team} onChange={(e) => setD({ owner_team: e.target.value })} placeholder="Owner team" aria-label={`Owner team for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-xs" />
                      <input type="date" value={draft.due_date} onChange={(e) => setD({ due_date: e.target.value })} aria-label={`Due date for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-xs" />
                      <input value={draft.evidence_note} onChange={(e) => setD({ evidence_note: e.target.value })} placeholder="Remediation evidence / ticket ref" aria-label={`Evidence note for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-xs" />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button onClick={() => handleSaveRemediation(it, "in_progress")} className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px]">Save / In Progress</button>
                      <button onClick={() => handleSaveRemediation(it, "analyst_marked_fixed")} className="px-2.5 py-1 rounded bg-amber-600/80 hover:bg-amber-500 text-[11px] font-semibold">Mark Fixed (Pending Scan Verification)</button>
                      <button onClick={() => handleSaveRemediation(it, "accepted_risk")} className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-slate-300">Accept Risk</button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* 3. LOOKALIKES & DNS HYGIENE */}
      {tab === "lookalikes" && hygiene && (
        <div className="space-y-4 text-xs">
          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">{hygiene.safety_note}</div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            <h4 className="p-3 font-semibold text-slate-200 border-b border-slate-800">Lookalike Domains ({hygiene.lookalike_total})</h4>
            {hygiene.lookalikes.length === 0 ? (
              <p className="p-4 text-slate-400">No lookalike domain candidates detected yet. Run a scan to evaluate offline CT/DNS fixtures.</p>
            ) : (
              <table className="w-full text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="p-3">Candidate FQDN</th>
                    <th>Permutation</th>
                    <th>Similarity</th>
                    <th>CT / DNS Evidence</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th>Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {hygiene.lookalikes.map((ll: any) => (
                    <tr key={ll.id}>
                      <td className="p-3 font-mono text-pink-300">{ll.candidate_fqdn}</td>
                      <td className="font-mono text-slate-300">{ll.permutation_type}</td>
                      <td className="font-mono">{Math.round(ll.similarity_score * 100)}%</td>
                      <td className="font-mono text-[11px] text-slate-400">
                        {ll.ct_observed ? "CT observed" : "No CT"} · {ll.dns_resolved_ip || "No IP"}
                      </td>
                      <td className="font-mono">{Math.round(ll.confidence * 100)}%</td>
                      <td className="font-mono">{ll.status}</td>
                      <td className="space-x-1">
                        <button onClick={() => handleReviewLookalike(ll.id, "confirmed_threat")} className="px-2 py-0.5 rounded bg-red-600/70 hover:bg-red-500 text-[11px]">Threat</button>
                        <button onClick={() => handleReviewLookalike(ll.id, "monitoring")} className="px-2 py-0.5 rounded bg-amber-600/60 hover:bg-amber-500 text-[11px]">Monitor</button>
                        <button onClick={() => handleReviewLookalike(ll.id, "benign")} className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[11px]">Benign</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            <h4 className="p-3 font-semibold text-slate-200 border-b border-slate-800">Dangling CNAME & Email SPF Hygiene ({hygiene.dangling_dns_and_spf.length})</h4>
            {hygiene.dangling_dns_and_spf.length === 0 ? (
              <p className="p-4 text-slate-400">No active dangling CNAME or permissive SPF findings.</p>
            ) : (
              <table className="w-full text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr><th className="p-3">Kind</th><th>Asset</th><th>Title</th><th>Risk</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {hygiene.dangling_dns_and_spf.map((d: any) => (
                    <tr key={d.finding_id}>
                      <td className="p-3 font-mono text-amber-300">{d.kind}</td>
                      <td className="font-mono text-cyan-300">{d.asset}</td>
                      <td className="text-slate-200">{d.title}</td>
                      <td className="font-mono font-bold text-red-300">{d.risk_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* 4. SCHEDULES & SCAN COMPARE */}
      {tab === "monitoring" && (
        <div className="space-y-4 text-xs">
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
            <h4 className="font-semibold text-slate-200">Recurring Scan Schedules</h4>
            <form onSubmit={handleCreateSchedule} className="flex flex-wrap gap-2">
              <input value={newSchedName} onChange={(e) => setNewSchedName(e.target.value)} placeholder="Schedule name (e.g., Hourly Lab Monitor)" className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 flex-1 min-w-[200px]" />
              <input type="number" min={1} max={10080} value={newSchedInterval} onChange={(e) => setNewSchedInterval(Number(e.target.value))} className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 w-28" />
              <button type="submit" className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold">Add Schedule</button>
            </form>
            {schedules.length === 0 ? (
              <p className="text-slate-400">No recurring schedules configured yet.</p>
            ) : (
              <div className="space-y-2">
                {schedules.map((sc) => (
                  <div key={sc.id} className="p-2.5 rounded bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-cyan-300">{sc.name}</span>{" "}
                      <span className="font-mono text-slate-400">({sc.mode} · every {sc.interval_minutes}m · {sc.enabled ? "enabled" : "paused"})</span>
                    </div>
                    <button onClick={() => api.updateSchedule(sc.id, { enabled: !sc.enabled }).then(() => loadTab("monitoring"))} className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px]">
                      {sc.enabled ? "Pause" : "Enable"}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
            <h4 className="font-semibold text-slate-200 flex items-center gap-1.5">
              <GitCompare className="w-4 h-4 text-cyan-400" /> Side-by-Side Historical Scan Comparison
            </h4>
            <div className="flex flex-wrap items-center gap-2">
              <select aria-label="Baseline Scan A" value={compareA} onChange={(e) => setCompareA(e.target.value)} className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5">
                <option value="">Select Scan A...</option>
                {completedScans.map((s) => (<option key={s.id} value={s.id}>Scan #{s.id} ({s.mode})</option>))}
              </select>
              <span className="text-slate-500">vs</span>
              <select aria-label="Target Scan B" value={compareB} onChange={(e) => setCompareB(e.target.value)} className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5">
                <option value="">Select Scan B...</option>
                {completedScans.map((s) => (<option key={s.id} value={s.id}>Scan #{s.id} ({s.mode})</option>))}
              </select>
              <button onClick={handleCompare} disabled={!compareA || !compareB} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 font-semibold">
                <RefreshCw className="w-3.5 h-3.5" /> Compare
              </button>
            </div>
            {compareResult && (
              <div data-testid="scan-compare-result" className="p-3 rounded bg-slate-950 border border-slate-800 space-y-1.5 font-mono text-[11px]">
                <div>Risk Delta (Scan #{compareResult.scan_a.id} → #{compareResult.scan_b.id}): <b className="text-amber-300">{compareResult.risk_delta >= 0 ? `+${compareResult.risk_delta}` : compareResult.risk_delta}</b></div>
                <div>Assets Added: {compareResult.assets_added.join(", ") || "None"} | Removed: {compareResult.assets_removed.join(", ") || "None"}</div>
                <div>Findings Added: {compareResult.findings_added.length} | Resolved: {compareResult.findings_resolved.length}</div>
                <div>Technology Changes: {compareResult.technology_changes.length} | Vendor Risk Shifts: {compareResult.vendor_risk_changes.length}</div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
