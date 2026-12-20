import React, { useEffect, useState } from "react";
import { ShieldCheck, KeyRound, Database, RefreshCw } from "lucide-react";
import { api } from "../api/client";
import { PageHeader, StatusPill } from "../components/ui/Primitives";

export function SettingsPage({
  authInfo,
  onSignOut
}: {
  authInfo: any;
  onSignOut?: () => void;
}) {
  const [scope, setScope] = useState<any>(null);
  const [health, setHealth] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [sc, oh] = await Promise.all([
        api.getScopeStatus().catch(() => null),
        api.getOperationsHealth().catch(() => null)
      ]);
      setScope(sc);
      setHealth(oh);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  return (
    <div data-testid="settings-page" className="space-y-5 text-xs">
      <PageHeader
        eyebrow="Platform Configuration"
        title="Settings, Scope Governance & Identity"
        description="Read-only inspection of active backend security posture, signed scope parameters, and deployment authentication mode. Secrets are never exposed to the browser."
        actions={
          <button onClick={load} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-700 hover:bg-slate-50 font-semibold">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh Status
          </button>
        }
      />

      <div className="grid md:grid-cols-2 gap-4">
        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2"><KeyRound className="w-4 h-4 text-blue-700" /> Identity &amp; Authentication Mode</h3>
            <StatusPill status={authInfo?.auth_enabled ? "ok" : "warn"} label={authInfo?.auth_enabled ? "RBAC Enforced" : "Local Dev Mode"} />
          </div>
          <div className="space-y-1.5 font-mono text-[11px] bg-slate-50 border border-slate-200 rounded-xl p-3.5">
            <div>Principal: <b>{authInfo?.principal || "local-dev"}</b></div>
            <div>Role: <b className="uppercase text-blue-700">{authInfo?.role || "admin"}</b></div>
            <div>Deployment Mode: <b>{authInfo?.deployment_mode || "local_dev"}</b> ({authInfo?.is_remote ? "Remote — Fail-Closed" : "Local"})</div>
            <div>Authenticated Session: <b>{String(Boolean(authInfo?.authenticated))}</b></div>
          </div>
          {!authInfo?.auth_enabled && (
            <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-lg p-2.5">
              Local development mode has authentication disabled. Set <code className="font-mono">DRISHTI_AUTH_ENABLED=true</code> and <code className="font-mono">DRISHTI_API_KEYS</code> before exposing Drishti beyond localhost.
            </p>
          )}
          {authInfo?.authenticated && onSignOut && (
            <button onClick={onSignOut} className="px-3.5 py-1.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 hover:bg-rose-100 font-semibold">
              Sign Out &amp; Clear Credential
            </button>
          )}
        </section>

        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2"><ShieldCheck className="w-4 h-4 text-emerald-600" /> Authorised Scope Governance</h3>
            <StatusPill status={scope?.valid ? "ok" : "error"} label={scope?.valid ? "Signed & Valid" : scope?.status || "Unavailable"} />
          </div>
          {scope ? (
            <div className="space-y-1.5 font-mono text-[11px] bg-slate-50 border border-slate-200 rounded-xl p-3.5">
              <div>Organisation: <b>{scope.org || "—"}</b></div>
              <div>Domains: <b>{(scope.domains || []).join(", ") || "None"}</b></div>
              <div>CIDRs: <b>{(scope.cidrs || []).join(", ") || "None"}</b></div>
              <div>Techniques: <b>{(scope.techniques || []).join(", ") || "None"}</b></div>
              <div>Valid Window: {scope.valid_from || "?"} → {scope.valid_to || "?"}</div>
            </div>
          ) : (
            <p className="text-slate-500">Unable to retrieve scope status.</p>
          )}
        </section>
      </div>

      {health?.database && (
        <section className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2"><Database className="w-4 h-4 text-slate-700" /> Persistence &amp; Coordination</h3>
          <div className="flex flex-wrap gap-4 font-mono text-[11px] text-slate-700">
            <span>Schema: <b>v{health.database.schema_version} / v{health.database.expected_schema_version}</b></span>
            <span>Journal Mode: <b>{health.database.journal_mode}</b></span>
            <span>Foreign Keys: <b>{health.database.foreign_keys ? "ON" : "OFF"}</b></span>
            <span>Coordination: <b>{health.database.coordination_scope}</b></span>
          </div>
        </section>
      )}
    </div>
  );
}
