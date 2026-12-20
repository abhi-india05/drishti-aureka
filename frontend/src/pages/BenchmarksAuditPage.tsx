import React from "react";
import { Award, ShieldCheck, FileKey, CheckCircle2, XCircle } from "lucide-react";
import { AccessDeniedPanel, PageHeader, StatusPill } from "../components/ui/Primitives";

export function BenchmarksAuditPage({
  bench,
  audit,
  mode = "both",
  canViewAudit = true,
  role,
  onReturnOverview
}: {
  bench: any;
  audit: any;
  mode?: "both" | "bench" | "audit";
  canViewAudit?: boolean;
  role?: string;
  onReturnOverview?: () => void;
}) {
  if (mode === "audit" && !canViewAudit) {
    return (
      <AccessDeniedPanel
        role={role}
        requiredCapability="Cryptographic Audit Trail & Scope Manifest"
        onReturn={onReturnOverview || (() => {})}
      />
    );
  }

  return (
    <div className="space-y-6 text-xs">
      <PageHeader
        eyebrow={mode === "audit" ? "Operations · Tamper-Evident Governance" : "Evaluation & Verification"}
        title={mode === "audit" ? "Cryptographic Audit Trail & Scope Manifest" : "Drishti Bench (M1–M13) & Audit Verification"}
        description={
          mode === "audit"
            ? "Every scope check, collector probe, analyst disposition, SBOM ingest, and schedule mutation is chained via SHA-256."
            : "Reproducible accuracy benchmarks evaluated against lab/ground_truth.yaml alongside tamper-evident audit verification."
        }
      />

      {mode !== "audit" && (
        <section className="rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Award className="w-4 h-4 text-blue-700" /> Drishti Bench Metrics (M1–M13)
            </h3>
            {bench?.scan_id && <span className="font-mono text-slate-500">Evaluated on Scan #{bench.scan_id} ({bench.mode})</span>}
          </div>
          {!bench || bench.error ? (
            <p className="text-slate-500">{bench?.error || "Run a lab or fixture scan to compute M1–M13 benchmarks."}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 uppercase text-[10px] border-b border-slate-200">
                  <tr><th className="p-2.5">ID</th><th>Metric</th><th>Measured</th><th>Target</th><th>Status</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono">
                  {(bench.metrics || []).map((m: any) => (
                    <tr key={m.id} className="hover:bg-slate-50">
                      <td className="p-2.5 font-bold text-blue-800">{m.id}</td>
                      <td className="font-sans text-slate-800">{m.name}</td>
                      <td className="font-bold text-slate-900">{m.value}</td>
                      <td className="text-slate-500">{m.target}</td>
                      <td>
                        {m.passed ? (
                          <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold"><CheckCircle2 className="w-3.5 h-3.5" /> PASS</span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-700 font-semibold"><XCircle className="w-3.5 h-3.5" /> FAIL</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {mode !== "bench" && canViewAudit && (
        <div className="space-y-4">
          <div className="grid md:grid-cols-2 gap-4">
            <section className="rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" /> SHA-256 Hash Chain Integrity
                </h3>
                <StatusPill status={audit?.audit_chain?.valid ? "ok" : "error"} label={audit?.audit_chain?.valid ? "CHAIN VALID" : "BROKEN"} />
              </div>
              <div className="font-mono text-[11px] text-slate-700 space-y-1">
                <div>Total Audit Entries: <b>{audit?.audit_chain?.entries ?? 0}</b></div>
                <div>Broken At Row ID: <b>{audit?.audit_chain?.broken_at_id ?? "None"}</b></div>
              </div>
            </section>

            <section className="rounded-2xl bg-white border border-slate-200 shadow-sm p-5 space-y-2">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <FileKey className="w-4 h-4 text-blue-700" /> Active Signed Scope Manifest (Redacted)
              </h3>
              <pre className="p-3 rounded-xl bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 overflow-x-auto max-h-40">
                {audit?.scope_manifest || "No scope manifest configured."}
              </pre>
            </section>
          </div>

          <section className="rounded-2xl bg-white border border-slate-200 shadow-sm overflow-x-auto">
            <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 font-bold text-slate-700">
              Chronological Audit Trail (Latest {(audit?.logs || []).length})
            </div>
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="text-slate-500 border-b border-slate-200 bg-slate-50/50">
                <tr><th className="p-3">ID</th><th>Timestamp</th><th>Action</th><th>Target</th><th>Allowed</th><th>Reason</th><th>Hash</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(audit?.logs || []).map((l: any) => (
                  <tr key={l.id} className="hover:bg-slate-50">
                    <td className="p-3 text-slate-500">#{l.id}</td>
                    <td className="text-slate-500 whitespace-nowrap">{String(l.ts || "").slice(0, 19).replace("T", " ")}</td>
                    <td className="font-semibold text-blue-800">{l.action}</td>
                    <td className="text-slate-900">{l.target}</td>
                    <td>{l.allowed ? <span className="text-emerald-700 font-semibold">ALLOW</span> : <span className="text-rose-700 font-semibold">DENY</span>}</td>
                    <td className="font-sans text-slate-600 max-w-xs truncate" title={l.reason}>{l.reason}</td>
                    <td className="text-slate-400">{l.hash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}
    </div>
  );
}
