import React, { useState } from "react";
import { Eye, EyeOff, KeyRound, Lock, Radar, ShieldCheck, AlertCircle, RefreshCw } from "lucide-react";

export type AuthUiState =
  | "unauthenticated"
  | "authenticating"
  | "session_expired"
  | "invalid_credentials"
  | "auth_service_unavailable";

export function AuthScreen({
  state,
  errorMessage,
  onSubmitToken
}: {
  state: AuthUiState;
  errorMessage?: string | null;
  onSubmitToken: (token: string) => Promise<void>;
}) {
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    const trimmed = token.trim();
    if (!trimmed) {
      setFieldError("Enter your Bearer API key to authenticate with Drishti.");
      return;
    }
    setFieldError(null);
    setSubmitting(true);
    try {
      await onSubmitToken(trimmed);
    } finally {
      setSubmitting(false);
    }
  };

  const isBusy = submitting || state === "authenticating";

  return (
    <div data-testid="auth-login-screen" className="min-h-screen grid lg:grid-cols-12 bg-[#F2F4F8]">
      {/* Left Tactical Obsidian Brand Panel */}
      <div className="lg:col-span-5 bg-[#090D16] text-white p-8 lg:p-12 flex flex-col justify-between tactical-grid relative overflow-hidden">
        <div className="space-y-6 relative z-10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-rose-600/20 border border-rose-500/40 flex items-center justify-center">
              <Radar className="w-5 h-5 text-rose-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight">DRISHTI</h1>
              <p className="text-[11px] uppercase tracking-[0.14em] text-slate-400">EASM · Vulnerability · Supply Chain</p>
            </div>
          </div>

          <div className="space-y-3 pt-4">
            <h2 className="text-2xl font-bold tracking-tight leading-snug">
              Evidence-First External Attack Surface &amp; Supply Chain Intelligence
            </h2>
            <p className="text-xs text-slate-300 leading-relaxed">
              Sign in with your administrator-issued API credential to access external asset inventories,
              backport-aware CVE verdicts, SBOM supply-chain risk, and cryptographically chained audit records.
            </p>
          </div>

          <div className="grid gap-2.5 pt-2">
            {[
              ["HMAC-SHA256 Signed Scope", "Active and passive collection strictly bounded by authorised scope manifests."],
              ["4-Tier RBAC Enforcement", "Viewer, Analyst, Lead Analyst, and Admin permissions enforced authoritatively by the backend."],
              ["Fail-Closed Remote Security", "Remote deployments reject unauthenticated requests and never store secrets in source code."]
            ].map(([h, sub]) => (
              <div key={h} className="p-3 rounded-xl bg-white/5 border border-white/10 space-y-0.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> {h}
                </div>
                <p className="text-[11px] text-slate-400 pl-5">{sub}</p>
              </div>
            ))}
          </div>
        </div>

        <p className="text-[11px] text-slate-500 font-mono relative z-10 pt-8">
          Drishti Security Console · Defensive Assessment Only
        </p>
      </div>

      {/* Right Sign-In Surface */}
      <div className="lg:col-span-7 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-md bg-white rounded-2xl border border-slate-200 shadow-lg p-7 space-y-5">
          <div className="space-y-1">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-700 text-[11px] font-semibold">
              <Lock className="w-3 h-3" /> Bearer / API-Key Authentication
            </span>
            <h2 className="text-xl font-bold text-slate-900 pt-1">Sign in to Drishti</h2>
            <p className="text-xs text-slate-600">
              Authentication is enabled on this deployment. Provide the API key issued for your RBAC role.
            </p>
          </div>

          {state === "session_expired" && (
            <div role="alert" data-testid="auth-session-expired" className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Session expired or credential revoked</p>
                <p>Re-enter a valid API key to resume access to Drishti.</p>
              </div>
            </div>
          )}

          {state === "invalid_credentials" && (
            <div role="alert" data-testid="auth-invalid-credentials" className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Invalid credentials</p>
                <p>{errorMessage || "The supplied API key was rejected by the backend (HTTP 401). Verify your key and retry."}</p>
              </div>
            </div>
          )}

          {state === "auth_service_unavailable" && (
            <div role="alert" data-testid="auth-service-unavailable" className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Authentication service unavailable (Fail-Closed)</p>
                <p>{errorMessage || "Authentication is required but no valid DRISHTI_API_KEYS are configured on the server (HTTP 503). Contact your administrator."}</p>
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <label htmlFor="drishti-api-token" className="block text-xs font-semibold text-slate-800">
                API Key / Bearer Token
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="drishti-api-token"
                  type={showToken ? "text" : "password"}
                  autoComplete="current-password"
                  disabled={isBusy}
                  value={token}
                  onChange={(e) => {
                    setToken(e.target.value);
                    if (fieldError) setFieldError(null);
                  }}
                  placeholder="Enter your Drishti API key"
                  aria-invalid={Boolean(fieldError)}
                  className="w-full pl-9 pr-10 py-2.5 rounded-lg bg-slate-50 border border-slate-300 text-xs text-slate-900 placeholder-slate-400 focus:bg-white focus:border-blue-600 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowToken((v) => !v)}
                  aria-label={showToken ? "Hide API key" : "Show API key"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-500 hover:text-slate-800"
                >
                  {showToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {fieldError && <p role="alert" className="text-[11px] text-rose-700 font-medium">{fieldError}</p>}
            </div>

            <button
              type="submit"
              disabled={isBusy}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#090D16] hover:bg-slate-800 disabled:opacity-60 text-white text-xs font-semibold shadow-sm"
            >
              {isBusy ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Lock className="w-4 h-4" />}
              {isBusy ? "Verifying Credentials..." : "Sign In"}
            </button>
          </form>

          <p className="text-[11px] text-slate-500 leading-relaxed pt-2 border-t border-slate-100">
            Credentials are verified against the backend <code className="text-slate-700">/auth/me</code> endpoint using constant-time SHA-256 comparison. Username/password accounts and SSO are not enabled on this backend.
          </p>
        </div>
      </div>
    </div>
  );
}
