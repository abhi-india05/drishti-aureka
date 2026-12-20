import React from "react";
import { AlertCircle, CheckCircle2, Info, Lock, RefreshCw, ShieldAlert } from "lucide-react";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  meta
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
  meta?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-4 border-b border-slate-200/90">
      <div className="space-y-1 min-w-0">
        {eyebrow && (
          <p className="text-[11px] font-semibold uppercase tracking-[0.12em] text-blue-700">
            {eyebrow}
          </p>
        )}
        <h2 className="text-xl font-bold tracking-tight text-slate-900">{title}</h2>
        {description && <p className="text-xs text-slate-600 max-w-2xl leading-relaxed">{description}</p>}
        {meta && <div className="pt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">{meta}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function StatusPill({
  status,
  label
}: {
  status: "ok" | "running" | "warn" | "error" | "muted" | "info";
  label: string;
}) {
  const styles: Record<string, string> = {
    ok: "bg-emerald-50 text-emerald-800 border-emerald-200",
    running: "bg-blue-50 text-blue-800 border-blue-200",
    warn: "bg-amber-50 text-amber-800 border-amber-200",
    error: "bg-rose-50 text-rose-800 border-rose-200",
    muted: "bg-slate-100 text-slate-600 border-slate-200",
    info: "bg-indigo-50 text-indigo-800 border-indigo-200"
  };
  const dot: Record<string, string> = {
    ok: "bg-emerald-500",
    running: "bg-blue-600 animate-pulse",
    warn: "bg-amber-500",
    error: "bg-rose-600",
    muted: "bg-slate-400",
    info: "bg-indigo-500"
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${styles[status] || styles.muted}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${dot[status] || dot.muted}`} aria-hidden="true" />
      {label}
    </span>
  );
}

export function ProvenanceTag({
  kind
}: {
  kind: "direct" | "enrichment" | "inferred" | "synthetic";
}) {
  const cfg = {
    direct: { label: "Direct Observation", cls: "bg-emerald-50 text-emerald-800 border-emerald-200" },
    enrichment: { label: "3rd-Party Enrichment", cls: "bg-blue-50 text-blue-800 border-blue-200" },
    inferred: { label: "Inferred Relationship", cls: "bg-indigo-50 text-indigo-800 border-indigo-200" },
    synthetic: { label: "Synthetic Demo Fixture", cls: "bg-amber-50 text-amber-900 border-amber-300" }
  }[kind];
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
}

export function InlineRiskMeter({ score, max = 100 }: { score: number; max?: number }) {
  const pct = Math.max(0, Math.min(100, (Number(score || 0) / max) * 100));
  const barCls =
    pct >= 75 ? "bg-rose-600" : pct >= 50 ? "bg-amber-500" : pct >= 25 ? "bg-blue-600" : "bg-emerald-500";
  return (
    <div className="inline-flex items-center gap-2 min-w-[84px]">
      <div className="w-14 h-1.5 rounded-full bg-slate-200 overflow-hidden">
        <div className={`h-full rounded-full ${barCls}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs font-bold text-slate-900 tabular-nums">{Number(score || 0).toFixed(1)}</span>
    </div>
  );
}

export function EmptyPanel({
  title,
  description,
  action,
  testId
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
  testId?: string;
}) {
  return (
    <div data-testid={testId} className="p-8 rounded-xl bg-white border border-slate-200 text-center space-y-2 shadow-sm">
      <p className="text-sm font-semibold text-slate-900">{title}</p>
      <p className="text-xs text-slate-600 max-w-md mx-auto">{description}</p>
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}

export function LoadingPanel({ message = "Loading data..." }: { message?: string }) {
  return (
    <div role="status" className="p-6 rounded-xl bg-white border border-slate-200 flex items-center justify-center gap-2.5 text-xs text-slate-600 shadow-sm">
      <RefreshCw className="w-4 h-4 animate-spin text-blue-600" />
      <span>{message}</span>
    </div>
  );
}

export function ErrorCallout({
  title = "Unable to complete request",
  message,
  nextStep,
  onRetry,
  testId
}: {
  title?: string;
  message: string;
  nextStep?: string;
  onRetry?: () => void;
  testId?: string;
}) {
  return (
    <div role="alert" data-testid={testId} className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900 space-y-1.5">
      <div className="flex items-start gap-2">
        <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
        <div className="space-y-0.5 flex-1">
          <p className="font-semibold text-rose-950">{title}</p>
          <p className="text-rose-800">{message}</p>
          {nextStep && <p className="text-rose-700"><b>Next step:</b> {nextStep}</p>}
        </div>
        {onRetry && (
          <button onClick={onRetry} className="px-2.5 py-1 rounded-lg bg-white border border-rose-300 text-rose-800 hover:bg-rose-100 font-semibold shrink-0">
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function ToastBanner({
  tone,
  text,
  onDismiss
}: {
  tone: "success" | "info" | "error";
  text: string;
  onDismiss?: () => void;
}) {
  const cls =
    tone === "success"
      ? "bg-emerald-50 border-emerald-200 text-emerald-900"
      : tone === "error"
      ? "bg-rose-50 border-rose-200 text-rose-900"
      : "bg-amber-50 border-amber-200 text-amber-900";
  return (
    <div role={tone === "error" ? "alert" : "status"} className={`p-3 rounded-xl border text-xs flex items-center justify-between gap-3 ${cls}`}>
      <div className="flex items-center gap-2">
        {tone === "success" ? <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" /> : tone === "error" ? <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" /> : <Info className="w-4 h-4 shrink-0 text-amber-600" />}
        <span>{text}</span>
      </div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-[11px] font-semibold underline opacity-80 hover:opacity-100 shrink-0">
          Dismiss
        </button>
      )}
    </div>
  );
}

export function AccessDeniedPanel({
  role,
  requiredCapability,
  onReturn
}: {
  role?: string;
  requiredCapability: string;
  onReturn: () => void;
}) {
  return (
    <div data-testid="access-denied-panel" className="max-w-xl mx-auto my-8 p-6 rounded-2xl bg-white border border-slate-200 shadow-sm text-center space-y-3">
      <div className="w-11 h-11 rounded-xl bg-rose-50 border border-rose-200 text-rose-600 flex items-center justify-center mx-auto">
        <Lock className="w-5 h-5" />
      </div>
      <h3 className="text-base font-bold text-slate-900">Access Restricted</h3>
      <p className="text-xs text-slate-600 leading-relaxed">
        Your current account{role ? ` (${role})` : ""} does not have permission to access <b>{requiredCapability}</b>.
        Authorisation is enforced by the backend RBAC policy.
      </p>
      <div className="pt-1">
        <button onClick={onReturn} className="px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold">
          Return to Command Overview
        </button>
      </div>
    </div>
  );
}

export function SyntheticDisclosureStrip({ text }: { text: string }) {
  return (
    <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-start gap-2">
      <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
      <span>{text}</span>
    </div>
  );
}
