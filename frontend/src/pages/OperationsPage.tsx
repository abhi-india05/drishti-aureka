import React, { useEffect, useMemo, useState } from "react";
import { Bell, CheckCheck, Wrench, Globe, CalendarClock, GitCompare, AlertCircle, RefreshCw, Trash2, Play, Activity } from "lucide-react";
import { api } from "../api/client";

type OpsTab = "alerts" | "remediation" | "lookalikes" | "monitoring" | "health";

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
  const [notice, setNotice] = useState<{ tone: "info" | "success"; text: string } | null>(null);

  const [notifData, setNotifData] = useState<{ items: any[]; total: number; unread_count: number }>({ items: [], total: 0, unread_count: 0 });
  const [prefs, setPrefs] = useState<any[]>([]);
  const [filterUnreadOnly, setFilterUnreadOnly] = useState(false);
  const [filterAlertSeverity, setFilterAlertSeverity] = useState<string>("");

  const [remItems, setRemItems] = useState<any[]>([]);
  const [remSummary, setRemSummary] = useState<any>(null);
  const [remFilterStatus, setRemFilterStatus] = useState<string>("");
  const [remSortBy, setRemSortBy] = useState<"risk" | "due_date">("risk");
  const [remDrafts, setRemDrafts] = useState<Record<number, { assignee: string; owner_team: string; due_date: string; evidence_note: string }>>({});
  const [historyFor, setHistoryFor] = useState<{ findingId: number; rows: any[] } | null>(null);

  const [hygiene, setHygiene] = useState<any>(null);
  const [llFilterStatus, setLlFilterStatus] = useState<string>("");

  const [schedules, setSchedules] = useState<any[]>([]);
  const [newSchedName, setNewSchedName] = useState("");
  const [newSchedInterval, setNewSchedInterval] = useState(60);
  const [compareA, setCompareA] = useState<string>("");
  const [compareB, setCompareB] = useState<string>("");
  const [compareResult, setCompareResult] = useState<any>(null);
  const [opsHealth, setOpsHealth] = useState<any>(null);
  const [connectors, setConnectors] = useState<any[]>([]);
  const [deliveries, setDeliveries] = useState<any[]>([]);

  const completedScans = scans.filter((s) => s.status === "completed");

  const loadTab = async (activeTab: OpsTab) => {
    setLoading(true);
    setError(null);
    try {
      if (activeTab === "alerts") {
        const [n, p] = await Promise.all([
          api.getNotifications({
            ...(filterUnreadOnly ? { is_read: false } : {}),
            ...(filterAlertSeverity ? { severity: filterAlertSeverity } : {})
          }),
          api.getNotificationPreferences()
        ]);
        setNotifData(n);
        setPrefs(p);
      } else if (activeTab === "remediation") {
        const [r, s] = await Promise.all([
          api.getRemediations(remFilterStatus ? { status: remFilterStatus } : undefined),
          api.getRemediationSummary()
        ]);
        setRemItems(r.items || []);
        setRemSummary(s);
      } else if (activeTab === "lookalikes") {
        setHygiene(await api.getDnsHygiene());
      } else if (activeTab === "monitoring") {
        setSchedules(await api.listSchedules());
      } else if (activeTab === "health") {
        const [oh, cs, ds] = await Promise.all([api.getOperationsHealth(), api.getIntegrations(), api.getIntegrationDeliveries()]);
        setOpsHealth(oh); setConnectors(cs || []); setDeliveries(ds || []);
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load operations data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTab(tab);
  }, [tab, filterUnreadOnly, filterAlertSeverity, remFilterStatus]);

  const sortedRemItems = useMemo(() => {
    const copy = [...remItems];
    if (remSortBy === "due_date") {
      copy.sort((a, b) => String(a.due_date || "9999").localeCompare(String(b.due_date || "9999")));
    } else {
      copy.sort((a, b) => Number(b.finding_risk_score || 0) - Number(a.finding_risk_score || 0));
    }
    return copy;
  }, [remItems, remSortBy]);

  const filteredLookalikes = useMemo(() => {
    const list = hygiene?.lookalikes || [];
    if (!llFilterStatus) return list;
    return list.filter((x: any) => String(x.status).toLowerCase() === llFilterStatus.toLowerCase());
  }, [hygiene, llFilterStatus]);

  const handleMarkRead = async (id: number, isRead: boolean) => {
    setError(null);
    try {
      await api.markNotificationRead(id, isRead);
      await loadTab("alerts");
      onAlertsChanged?.();
    } catch (err: any) {
      setError(err?.message || "Failed to update notification.");
    }
  };

  const handleMarkAllRead = async () => {
    setError(null);
    try {
      const res = await api.markAllNotificationsRead();
      setNotice({ tone: "success", text: `Marked ${res.marked_read} notification(s) as read.` });
      await loadTab("alerts");
      onAlertsChanged?.();
    } catch (err: any) {
      setError(err?.message || "Failed to mark notifications read.");
    }
  };

  const handleRetryNotif = async (id: number) => {
    setError(null);
    try {
      const res = await api.retryNotification(id);
      setNotice({
        tone: res.delivery_status === "recorded_local" ? "success" : "info",
        text: `Retry #${res.retry_count} recorded status '${res.delivery_status}'${res.last_error ? ` — ${res.last_error}` : ""}`
      });
      await loadTab("alerts");
    } catch (err: any) {
      setError(err?.message || "Retry failed.");
    }
  };

  const handleUpdatePref = async (pref: any, patch: { enabled?: boolean; min_severity?: string }) => {
    setError(null);
    try {
      const updated = await api.updateNotificationPreference(pref.channel, {
        enabled: patch.enabled !== undefined ? patch.enabled : pref.enabled,
        min_severity: patch.min_severity || pref.min_severity,
        include_entity_types: pref.include_entity_types || [],
        target_summary: pref.target_summary
      });
      setNotice({
        tone: updated.external_delivery_implemented ? "success" : "info",
        text: updated.external_delivery_implemented
          ? `Channel '${updated.channel}' updated (enabled=${updated.enabled}, min_severity=${updated.min_severity}).`
          : `Preference saved for '${updated.channel}'. Note: external delivery adapter is a stub and does not dispatch external messages.`
      });
      await loadTab("alerts");
    } catch (err: any) {
      setError(err?.message || "Failed to update notification preference.");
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
      if (updated.status === "analyst_marked_fixed") {
        setNotice({
          tone: "info",
          text: `Finding #${updated.finding_id} recorded as analyst-claimed fixed. System verification requires confirmation by a subsequent scan.`
        });
      } else {
        setNotice({ tone: "success", text: `Finding #${updated.finding_id} updated to '${updated.status}'.` });
      }
      await loadTab("remediation");
    } catch (err: any) {
      setError(err?.message || "Failed to save remediation.");
    }
  };

  const handleViewRemHistory = async (findingId: number) => {
    setError(null);
    try {
      setHistoryFor({ findingId, rows: await api.getRemediationHistory(findingId) });
    } catch (err: any) {
      setError(err?.message || "Failed to load remediation history.");
    }
  };

  const handleReviewLookalike = async (id: number, status: "benign" | "confirmed_threat" | "monitoring") => {
    setError(null);
    try {
      await api.reviewLookalike(id, status, `Reviewed via Operations console as ${status}`);
      setNotice({ tone: "success", text: `Lookalike #${id} disposition updated to '${status}'.` });
      await loadTab("lookalikes");
    } catch (err: any) {
      setError(err?.message || "Failed to review lookalike.");
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSchedName.trim()) return;
    setError(null);
    try {
      await api.createSchedule({ name: newSchedName.trim(), mode: "lab", interval_minutes: Number(newSchedInterval) || 60, enabled: true });
      setNewSchedName("");
      setNotice({ tone: "success", text: "Recurring scan schedule created." });
      await loadTab("monitoring");
    } catch (err: any) {
      setError(err?.message || "Failed to create schedule.");
    }
  };

  const handleToggleSchedule = async (sc: any) => {
    setError(null);
    try {
      await api.updateSchedule(sc.id, { enabled: !sc.enabled });
      setNotice({ tone: "success", text: `Schedule '${sc.name}' ${!sc.enabled ? "enabled" : "paused"}.` });
      await loadTab("monitoring");
    } catch (err: any) {
      setError(err?.message || "Failed to update schedule.");
    }
  };

  const handleDeleteSchedule = async (sc: any) => {
    setError(null);
    try {
      await api.deleteSchedule(sc.id);
      setNotice({ tone: "info", text: `Schedule '${sc.name}' deleted.` });
      await loadTab("monitoring");
    } catch (err: any) {
      setError(err?.message || "Failed to delete schedule.");
    }
  };

  const handleTriggerSchedule = async (sc: any) => {
    setError(null);
    try {
      const res = await api.triggerSchedule(sc.id, false);
      setNotice({ tone: "info", text: `Triggered schedule '${sc.name}' (Scan #${res.scan?.scan_id ?? "?"} status: ${res.scan?.status ?? "running"}).` });
      await loadTab("monitoring");
    } catch (err: any) {
      setError(err?.message || "Failed to trigger scheduled scan.");
    }
  };

  const handleCompare = async () => {
    if (!compareA || !compareB) return;
    setError(null);
    try {
      setCompareResult(await api.compareScans(Number(compareA), Number(compareB)));
    } catch (err: any) {
      setCompareResult(null);
      setError(err?.message || "Failed to compare scans.");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3" role="tablist">
        {[
          ["alerts", `Alerts & Notifications (${notifData.unread_count} unread)`, Bell],
          ["remediation", "Remediation Workflow", Wrench],
          ["lookalikes", "Lookalikes & DNS Hygiene", Globe],
          ["monitoring", "Schedules & Scan Compare", CalendarClock],
          ["health", "Ops Health & SIEM/ITSM", Activity]
        ].map(([k, lbl, Icon]: any) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => { setTab(k); setNotice(null); }} className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium ${tab === k ? "bg-blue-50 text-blue-700 border border-blue-300" : "bg-white shadow-sm text-slate-500 hover:text-slate-800"}`}>
            <Icon className="w-3.5 h-3.5" />
            {lbl}
          </button>
        ))}
      </div>

      {notice && (
        <div role="status" className={`p-3 rounded-lg text-xs border ${notice.tone === "success" ? "bg-emerald-50 border-emerald-200 text-emerald-900" : "bg-amber-50 border-amber-200 text-amber-900"}`}>
          {notice.text}
        </div>
      )}
      {error && (
        <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-700" />
          <span>{error}</span>
        </div>
      )}
      {loading && <p className="text-xs text-slate-500">Loading operations data...</p>}

      {tab === "alerts" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-2 text-slate-700">
                <input type="checkbox" checked={filterUnreadOnly} onChange={(e) => setFilterUnreadOnly(e.target.checked)} />
                Show unread only
              </label>
              <select aria-label="Filter alerts by severity" value={filterAlertSeverity} onChange={(e) => setFilterAlertSeverity(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
                <option value="">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
            <button onClick={handleMarkAllRead} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs">
              <CheckCheck className="w-3.5 h-3.5 text-emerald-600" /> Mark All Read
            </button>
          </div>

          <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
            {notifData.items.length === 0 ? (
              <div data-testid="empty-alerts-state" className="p-6 text-center text-xs text-slate-500">
                No security notifications match the current filters. Alerts are generated automatically from scan changes and reopened remediations.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="text-slate-500 border-b border-slate-200">
                  <tr><th className="p-3">Priority / Severity</th><th>Alert</th><th>Channel & Delivery</th><th>Status</th><th>Action</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {notifData.items.map((n) => (
                    <tr key={n.id} className={n.is_read ? "opacity-70" : "bg-white shadow-sm/90"}>
                      <td className="p-3 font-mono"><span className="px-1.5 py-0.5 rounded bg-red-500/20 text-rose-800 mr-1">{n.priority}</span><span>{n.severity}</span></td>
                      <td><div className="font-semibold text-slate-900">{n.title}</div><div className="text-[11px] text-slate-500">{n.summary}</div></td>
                      <td className="font-mono text-[11px]"><div>{n.channel} · {n.delivery_status}</div>{n.last_error && <div className="text-amber-800">{n.last_error}</div>}</td>
                      <td>{n.is_read ? <span className="text-slate-500">Read</span> : <span className="text-blue-700 font-semibold">Unread</span>}</td>
                      <td className="space-x-1.5">
                        <button onClick={() => handleMarkRead(n.id, !n.is_read)} className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">{n.is_read ? "Mark Unread" : "Mark Read"}</button>
                        {n.delivery_status !== "recorded_local" && n.retry_count < n.max_retries && (
                          <button onClick={() => handleRetryNotif(n.id)} className="px-2 py-1 rounded bg-indigo-600/40 hover:bg-indigo-600/60 text-[11px]">Retry ({n.retry_count}/{n.max_retries})</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2">
            <h4 className="text-xs font-semibold text-slate-800">Notification Channel Boundaries & Preferences</h4>
            <div className="grid md:grid-cols-2 gap-2 text-xs">
              {prefs.map((p) => (
                <div key={p.channel} className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-mono font-semibold text-blue-700">{p.channel} {p.external_delivery_implemented ? "(Local Active)" : "(Adapter Stub — Offline)"}</div>
                    <div className="text-[11px] text-slate-500">{p.target_summary}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <select aria-label={`Minimum severity for ${p.channel}`} value={p.min_severity} onChange={(e) => handleUpdatePref(p, { min_severity: e.target.value })} className="bg-white shadow-sm border border-slate-700 rounded px-1.5 py-0.5 text-[11px]">
                      <option value="Low">Low</option><option value="Medium">Medium</option><option value="High">High</option><option value="Critical">Critical</option>
                    </select>
                    <button aria-label={`Toggle ${p.channel} channel`} onClick={() => handleUpdatePref(p, { enabled: !p.enabled })} className={`px-2 py-0.5 rounded text-[10px] font-mono ${p.enabled ? "bg-emerald-500/20 text-emerald-700" : "bg-slate-100 text-slate-500"}`}>
                      {p.enabled ? "ENABLED" : "DISABLED"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "remediation" && (
        <div className="space-y-4">
          {remSummary && (
            <div data-testid="remediation-summary" className="grid sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Open / Reopened Risk</p><p className="text-lg font-bold text-rose-700 font-mono">{remSummary.open_risk_score}</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-amber-200"><p className="text-amber-800 text-[11px]">Analyst Claimed Fixed (Unverified)</p><p className="text-lg font-bold text-amber-900 font-mono">{remSummary.analyst_claimed_fixed_risk}</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-emerald-500/30"><p className="text-emerald-700 text-[11px]">System Scan-Verified Risk Removed</p><p className="text-lg font-bold text-emerald-700 font-mono">{remSummary.system_verified_risk_removed}</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Reopened / Overdue</p><p className="text-lg font-bold text-slate-900 font-mono">{remSummary.counts_by_status?.reopened ?? 0} / {remSummary.overdue_count ?? 0}</p></div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <select aria-label="Filter remediations by status" value={remFilterStatus} onChange={(e) => setRemFilterStatus(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
                <option value="">All Statuses</option><option value="open">Open</option><option value="in_progress">In Progress</option><option value="analyst_marked_fixed">Analyst-Marked Fixed</option><option value="verified_fixed">System Verified Fixed</option><option value="reopened">Reopened</option><option value="accepted_risk">Accepted Risk</option>
              </select>
              <select aria-label="Sort remediations" value={remSortBy} onChange={(e) => setRemSortBy(e.target.value as any)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
                <option value="risk">Sort: Highest Risk</option><option value="due_date">Sort: Earliest Due Date</option>
              </select>
            </div>
            <span className="text-slate-500 font-mono">{sortedRemItems.length} item(s)</span>
          </div>

          {historyFor && (
            <div className="p-4 rounded-xl bg-white shadow-sm border border-blue-300 text-xs space-y-2">
              <div className="flex justify-between"><h4 className="font-semibold text-blue-700">Remediation History — Finding #{historyFor.findingId}</h4><button onClick={() => setHistoryFor(null)} className="text-slate-500 hover:text-slate-900">Close</button></div>
              {historyFor.rows.length === 0 ? <p className="text-slate-500">No recorded state transitions yet.</p> : historyFor.rows.map((h) => (
                <div key={h.id} className="p-2 rounded bg-slate-50 border border-slate-200 flex justify-between font-mono text-[11px]">
                  <span>{h.from_status} → <b>{h.to_status}</b> ({h.actor_type}: {h.actor}) {h.note ? `· ${h.note}` : ""}</span>
                  <span className="text-slate-500">Audit #{h.audit_log_id ?? "-"}</span>
                </div>
              ))}
            </div>
          )}

          <div className="space-y-2.5">
            {sortedRemItems.length === 0 ? (
              <div className="p-6 rounded-xl bg-white shadow-sm border border-slate-200 text-center text-xs text-slate-500">No remediation items match the selected filter.</div>
            ) : (
              sortedRemItems.map((it) => {
                const draft = remDrafts[it.finding_id] || { assignee: it.assignee || "", owner_team: it.owner_team || "", due_date: it.due_date ? String(it.due_date).slice(0, 10) : "", evidence_note: it.evidence_note || "" };
                const setD = (patch: Partial<typeof draft>) => setRemDrafts((prev) => ({ ...prev, [it.finding_id]: { ...draft, ...patch } }));
                return (
                  <div key={it.finding_id} className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div><span className="font-mono text-blue-700 mr-2">#{it.finding_id}</span><span className="font-semibold text-slate-900">{it.finding_title}</span><span className="ml-2 text-slate-500 font-mono">({it.asset} · Risk {it.finding_risk_score})</span></div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded font-mono text-[10px] uppercase ${it.status === "verified_fixed" ? "bg-emerald-500/20 text-emerald-700" : it.status === "analyst_marked_fixed" ? "bg-amber-500/20 text-amber-800" : it.status === "reopened" ? "bg-red-500/20 text-rose-800" : "bg-slate-100 text-slate-700"}`}>{it.status.replace(/_/g, " ")}</span>
                        {it.reopened_count > 0 && <span className="text-[10px] font-mono text-rose-800">Reopened x{it.reopened_count}</span>}
                        <button onClick={() => handleViewRemHistory(it.finding_id)} className="text-blue-600 hover:underline text-[11px]">History</button>
                      </div>
                    </div>
                    <div className="grid sm:grid-cols-4 gap-2">
                      <input value={draft.assignee} onChange={(e) => setD({ assignee: e.target.value })} placeholder="Assignee" aria-label={`Assignee for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs" />
                      <input value={draft.owner_team} onChange={(e) => setD({ owner_team: e.target.value })} placeholder="Owner team" aria-label={`Owner team for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs" />
                      <input type="date" value={draft.due_date} onChange={(e) => setD({ due_date: e.target.value })} aria-label={`Due date for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs" />
                      <input value={draft.evidence_note} onChange={(e) => setD({ evidence_note: e.target.value })} placeholder="Remediation evidence / ticket ref" aria-label={`Evidence note for finding ${it.finding_id}`} className="px-2 py-1 rounded bg-slate-50 border border-slate-200 text-xs" />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button onClick={() => handleSaveRemediation(it, "in_progress")} className="px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">Save / In Progress</button>
                      <button onClick={() => handleSaveRemediation(it, "analyst_marked_fixed")} className="px-2.5 py-1 rounded bg-amber-600/80 hover:bg-amber-500 text-[11px] font-semibold">Mark Fixed (Pending Scan Verification)</button>
                      <button onClick={() => handleSaveRemediation(it, "accepted_risk")} className="px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-[11px] text-slate-700">Accept Risk</button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {tab === "lookalikes" && hygiene && (
        <div className="space-y-4 text-xs">
          <div className="p-3 rounded-lg bg-white shadow-sm border border-amber-200 text-amber-900/90 space-y-1">
            <div>{hygiene.safety_note}</div>
            <div className="text-[11px] text-slate-500">Mode: <span className="font-mono text-blue-700">offline_fixture</span> · Scores are uncalibrated additive heuristics (not statistical probabilities).</div>
          </div>

          <div className="flex items-center justify-between gap-2">
            <select aria-label="Filter lookalikes by status" value={llFilterStatus} onChange={(e) => setLlFilterStatus(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1 text-xs">
              <option value="">All Dispositions</option><option value="unreviewed">Unreviewed</option><option value="confirmed_threat">Confirmed Threat</option><option value="monitoring">Monitoring</option><option value="benign">Benign</option>
            </select>
            <span className="text-slate-500 font-mono">Showing {filteredLookalikes.length} of {hygiene.lookalike_total}</span>
          </div>

          <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
            <h4 className="p-3 font-semibold text-slate-800 border-b border-slate-200">Lookalike Domains ({filteredLookalikes.length})</h4>
            {filteredLookalikes.length === 0 ? <p className="p-4 text-slate-500">No lookalike domain candidates match the selected filter.</p> : (
              <table className="w-full text-left">
                <thead className="text-slate-500 border-b border-slate-200">
                  <tr><th className="p-3">Candidate FQDN</th><th>Permutation</th><th>Similarity</th><th>CT / DNS Evidence (Offline)</th><th>Heuristic Score</th><th>Status</th><th>Review</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredLookalikes.map((ll: any) => (
                    <tr key={ll.id}>
                      <td className="p-3 font-mono text-rose-700"><div>{ll.candidate_fqdn}</div>{ll.is_idn && <span className="text-[10px] text-amber-800">IDN: {ll.normalized_unicode}</span>}</td>
                      <td className="font-mono text-slate-700">{ll.permutation_type}</td>
                      <td className="font-mono">{Math.round(ll.similarity_score * 100)}%</td>
                      <td className="font-mono text-[11px] text-slate-500">{ll.ct_observed ? "CT fixture" : "No CT"} · {ll.dns_resolved_ip || "No IP"}</td>
                      <td className="font-mono" title="Uncalibrated heuristic score">{Math.round((ll.heuristic_score ?? ll.confidence) * 100)}%<div className="text-[9px] text-slate-500">heuristic</div></td>
                      <td className="font-mono">{ll.status}</td>
                      <td className="space-x-1">
                        <button onClick={() => handleReviewLookalike(ll.id, "confirmed_threat")} className="px-2 py-0.5 rounded bg-red-600/70 hover:bg-red-500 text-[11px]">Threat</button>
                        <button onClick={() => handleReviewLookalike(ll.id, "monitoring")} className="px-2 py-0.5 rounded bg-amber-600/60 hover:bg-amber-500 text-[11px]">Monitor</button>
                        <button onClick={() => handleReviewLookalike(ll.id, "benign")} className="px-2 py-0.5 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">Benign</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
            <h4 className="p-3 font-semibold text-slate-800 border-b border-slate-200">Dangling CNAME & Email SPF Hygiene ({hygiene.dangling_dns_and_spf.length})</h4>
            {hygiene.dangling_dns_and_spf.length === 0 ? <p className="p-4 text-slate-500">No active dangling CNAME or permissive SPF findings.</p> : (
              <table className="w-full text-left">
                <thead className="text-slate-500 border-b border-slate-200"><tr><th className="p-3">Kind</th><th>Asset</th><th>Title</th><th>Risk</th></tr></thead>
                <tbody className="divide-y divide-slate-100">
                  {hygiene.dangling_dns_and_spf.map((d: any) => (
                    <tr key={d.finding_id}><td className="p-3 font-mono text-amber-800">{d.kind}</td><td className="font-mono text-blue-700">{d.asset}</td><td className="text-slate-800">{d.title}</td><td className="font-mono font-bold text-rose-800">{d.risk_score}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === "monitoring" && (
        <div className="space-y-4 text-xs">
          <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-3">
            <h4 className="font-semibold text-slate-800">Recurring Scan Schedules (Single-Owner DB Leased)</h4>
            <form onSubmit={handleCreateSchedule} className="flex flex-wrap gap-2">
              <input value={newSchedName} onChange={(e) => setNewSchedName(e.target.value)} placeholder="Schedule name (e.g., Hourly Lab Monitor)" className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 flex-1 min-w-[200px]" />
              <input type="number" min={1} max={10080} value={newSchedInterval} onChange={(e) => setNewSchedInterval(Number(e.target.value))} aria-label="Schedule interval in minutes" className="px-2.5 py-1.5 rounded bg-slate-50 border border-slate-200 w-28" />
              <button type="submit" className="px-3 py-1.5 rounded bg-[#090D16] text-white hover:bg-slate-800 font-semibold">Add Schedule</button>
            </form>
            {schedules.length === 0 ? <p className="text-slate-500">No recurring schedules configured yet.</p> : (
              <div className="space-y-2">
                {schedules.map((sc) => (
                  <div key={sc.id} className="p-2.5 rounded bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                    <div><span className="font-semibold text-blue-700">{sc.name}</span> <span className="font-mono text-slate-500">({sc.mode} · every {sc.interval_minutes}m · {sc.enabled ? "enabled" : "paused"})</span></div>
                    <div className="flex items-center gap-1.5">
                      <button onClick={() => handleTriggerSchedule(sc)} aria-label={`Trigger schedule ${sc.name}`} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#090D16] text-white/30 hover:bg-[#090D16] text-white/50 text-cyan-200 text-[11px]"><Play className="w-3 h-3" /> Run Now</button>
                      <button onClick={() => handleToggleSchedule(sc)} className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-[11px]">{sc.enabled ? "Pause" : "Enable"}</button>
                      <button onClick={() => handleDeleteSchedule(sc)} aria-label={`Delete schedule ${sc.name}`} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-900/40 hover:bg-red-800/60 text-rose-900 text-[11px]"><Trash2 className="w-3 h-3" /> Delete</button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-3">
            <h4 className="font-semibold text-slate-800 flex items-center gap-1.5"><GitCompare className="w-4 h-4 text-blue-600" /> Side-by-Side Historical Scan Comparison</h4>
            <div className="flex flex-wrap items-center gap-2">
              <select aria-label="Baseline Scan A" value={compareA} onChange={(e) => setCompareA(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
                <option value="">Select Scan A...</option>
                {completedScans.map((s) => (<option key={s.id} value={s.id}>Scan #{s.id} ({s.mode})</option>))}
              </select>
              <span className="text-slate-500">vs</span>
              <select aria-label="Target Scan B" value={compareB} onChange={(e) => setCompareB(e.target.value)} className="bg-slate-50 border border-slate-200 rounded px-2 py-1.5">
                <option value="">Select Scan B...</option>
                {completedScans.map((s) => (<option key={s.id} value={s.id}>Scan #{s.id} ({s.mode})</option>))}
              </select>
              <button onClick={handleCompare} disabled={!compareA || !compareB} className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 font-semibold"><RefreshCw className="w-3.5 h-3.5" /> Compare</button>
            </div>
            {compareResult && (
              <div data-testid="scan-compare-result" className="p-3 rounded bg-slate-50 border border-slate-200 space-y-1.5 font-mono text-[11px]">
                <div>Risk Delta (Scan #{compareResult.scan_a.id} → #{compareResult.scan_b.id}): <b className="text-amber-800">{compareResult.risk_delta >= 0 ? `+${compareResult.risk_delta}` : compareResult.risk_delta}</b></div>
                <div>Assets Added: {compareResult.assets_added.join(", ") || "None"} | Removed: {compareResult.assets_removed.join(", ") || "None"}</div>
                <div>Findings Added: {compareResult.findings_added.length} | Resolved: {compareResult.findings_resolved.length}</div>
                <div>Technology Changes: {compareResult.technology_changes.length} | Vendor Risk Shifts: {compareResult.vendor_risk_changes.length}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "health" && (
        <div className="space-y-4 text-xs">
          {opsHealth && (
            <div data-testid="ops-health-grid" className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Database & Schema</p><p className="font-mono font-bold text-emerald-700 mt-1">v{opsHealth.database.schema_version}/{opsHealth.database.expected_schema_version} · {opsHealth.database.journal_mode.toUpperCase()}</p><p className="text-[10px] text-slate-500">{opsHealth.database.coordination_scope}</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Audit Chain</p><p className={`font-mono font-bold mt-1 ${opsHealth.audit_chain?.valid ? "text-emerald-700" : "text-rose-800"}`}>{opsHealth.audit_chain?.valid ? "VALID" : "BROKEN"} ({opsHealth.audit_chain?.entries ?? 0} rows)</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">Scheduler & Alerts</p><p className="font-mono text-slate-800 mt-1">{opsHealth.scheduler.active_schedules} schedule(s) · {opsHealth.alerts.pending_unread} unread</p></div>
              <div className="p-3.5 rounded-xl bg-white shadow-sm border border-slate-200"><p className="text-slate-500 text-[11px]">TI Feeds & Connectors</p><p className="font-mono text-blue-700 mt-1">{opsHealth.feeds.healthy}/{opsHealth.feeds.total} feeds · {opsHealth.integrations.test_receiver_active} test receiver</p></div>
            </div>
          )}
          <div className="p-4 rounded-xl bg-white shadow-sm border border-slate-200 space-y-2.5">
            <h4 className="font-semibold text-slate-800">SIEM, SOAR & ITSM Integration Connectors</h4>
            {connectors.map((c) => (
              <div key={c.connector_key} className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-2">
                <div><div className="font-semibold text-blue-700">{c.name} <span className="font-mono text-[10px] text-slate-500">({c.connector_type} · schema v{c.event_schema_version})</span></div><div className="text-[11px] font-mono text-slate-500">Status: <b>{c.status}</b> · Auth: {c.auth_scheme} · Events: {(c.event_types || []).join(", ")}</div></div>
                <button onClick={async () => { setError(null); try { const r = await api.testIntegration(c.connector_key, {}); setNotice({ tone: r.delivery.delivery_status === "delivered_test_receiver" ? "success" : "info", text: `Connector '${c.connector_key}' dispatch status: ${r.delivery.delivery_status}${r.delivery.last_error ? ` — ${r.delivery.last_error}` : ""}` }); await loadTab("health"); } catch (err: any) { setError(err?.message || "Test dispatch failed."); } }} className="px-2.5 py-1 rounded bg-blue-600 text-white hover:bg-indigo-500 text-[11px] font-semibold">Send Test Event</button>
              </div>
            ))}
          </div>
          {deliveries.length > 0 && (
            <div className="rounded-xl bg-white shadow-sm border border-slate-200 overflow-x-auto">
              <h4 className="p-3 font-semibold text-slate-800 border-b border-slate-200">Integration Delivery Logs</h4>
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="text-slate-500 border-b border-slate-200"><tr><th className="p-2.5">Connector</th><th>Event</th><th>Mode</th><th>Status</th><th>Signature</th></tr></thead>
                <tbody className="divide-y divide-slate-100">{deliveries.map((d) => (<tr key={d.id}><td className="p-2.5 text-blue-700">{d.connector_key}</td><td>{d.event_type} (v{d.event_schema_version})</td><td>{d.delivery_mode}</td><td className={d.delivery_status === "delivered_test_receiver" ? "text-emerald-700" : "text-amber-800"}>{d.delivery_status}</td><td className="text-slate-500">{d.signature_preview}</td></tr>))}</tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
