import React, { useEffect, useState } from "react";
import {
  Globe,
  Package,
  FlaskConical,
  ShieldCheck,
  ShieldAlert,
  ArrowRight,
  ArrowLeft,
  Upload,
  CheckCircle2,
  AlertCircle,
  Play,
  Lock,
  RefreshCw,
  FileCode
} from "lucide-react";
import { api } from "../api/client";
import { PageHeader, ProvenanceTag, StatusPill } from "../components/ui/Primitives";

type FlowMode = "choose" | "easm" | "sbom" | "lab";

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const MAX_SBOM_BYTES = 2_000_000;

export function CreateScanPage({
  canRunScans = true,
  canIngestSbom = true,
  onScanStarted,
  onOpenSbomInventory
}: {
  canRunScans?: boolean;
  canIngestSbom?: boolean;
  onScanStarted: (scanId: number) => void;
  onOpenSbomInventory: () => void;
}) {
  const [flow, setFlow] = useState<FlowMode>("choose");

  // EASM 4-Step Wizard State
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [orgName, setOrgName] = useState("Demo Bank Ltd");
  const [orgDesc, setOrgDesc] = useState("");
  const [rootDomain, setRootDomain] = useState("demobank.test");
  const [fieldErrors, setFieldErrors] = useState<{ org?: string; domain?: string }>({});
  const [scanMode, setScanMode] = useState<"passive_live" | "lab">("passive_live");
  const [scopeStatus, setScopeStatus] = useState<any>(null);
  const [scopeLoading, setScopeLoading] = useState(false);
  const [customManifestText, setCustomManifestText] = useState("");
  const [showCustomManifest, setShowCustomManifest] = useState(false);
  const [startingScan, setStartingScan] = useState(false);
  const [wizardError, setWizardError] = useState<string | null>(null);

  // SBOM Upload State
  const [sbomFile, setSbomFile] = useState<{ name: string; size: number; text: string } | null>(null);
  const [sbomBusy, setSbomBusy] = useState(false);
  const [sbomError, setSbomError] = useState<string | null>(null);
  const [sbomSuccess, setSbomSuccess] = useState<any>(null);
  const [sbomHistory, setSbomHistory] = useState<any[]>([]);

  // Demo Lab State
  const [labHealth, setLabHealth] = useState<any>(null);
  const [labBusy, setLabBusy] = useState(false);
  const [labError, setLabError] = useState<string | null>(null);

  const loadScopeValidation = async (manifestYaml?: string, targetDom?: string, targetMode?: string) => {
    setScopeLoading(true);
    try {
      const res = manifestYaml !== undefined
        ? await api.validateScope({
            manifest_yaml: manifestYaml || undefined,
            root_domain: targetDom || rootDomain.trim(),
            mode: targetMode || scanMode
          })
        : await api.validateScope({
            root_domain: targetDom || rootDomain.trim(),
            mode: targetMode || scanMode
          });
      setScopeStatus(res);
    } catch {
      try {
        setScopeStatus(await api.getScopeStatus());
      } catch (err: any) {
        setScopeStatus({ valid: false, status: "unreachable", error: err?.message || "Unable to verify scope manifest with backend." });
      }
    } finally {
      setScopeLoading(false);
    }
  };

  useEffect(() => {
    if (flow === "easm" && step === 3) {
      loadScopeValidation(showCustomManifest && customManifestText.trim() ? customManifestText : undefined);
    }
    if (flow === "sbom") {
      api.getSbom().then((d) => setSbomHistory(d?.documents || [])).catch(() => {});
    }
    if (flow === "lab") {
      Promise.all([
        api.getOperationsHealth().catch(() => null),
        api.getScopeStatus().catch(() => null)
      ]).then(([oh, sc]) => {
        setLabHealth(oh);
        if (sc) setScopeStatus(sc);
      });
    }
  }, [flow, step, scanMode]);

  const validateStep1 = (): boolean => {
    const errs: { org?: string; domain?: string } = {};
    if (!orgName.trim()) errs.org = "Organisation name is required.";
    const dom = rootDomain.trim().toLowerCase().replace(/\.$/, "");
    if (!dom) {
      errs.domain = "Root domain is required (e.g. demobank.test or example-owned-domain.com).";
    } else if (!DOMAIN_RE.test(dom)) {
      errs.domain = "Enter a valid domain name without protocol or path (e.g. demobank.test).";
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleStartAuthorisedScan = async () => {
    if (startingScan || !canRunScans) return;
    setStartingScan(true);
    setWizardError(null);
    try {
      const res = await api.triggerScan(scanMode, false, false, {
        organization: orgName.trim(),
        root_domain: rootDomain.trim().toLowerCase().replace(/\.$/, "")
      });
      if (res?.scan_id) {
        onScanStarted(Number(res.scan_id));
      } else {
        setWizardError("Backend did not return a scan_id.");
      }
    } catch (err: any) {
      setWizardError(err?.message || "Unable to start authorised scan.");
    } finally {
      setStartingScan(false);
    }
  };

  const handleSbomFileChange = async (file: File | null) => {
    if (!file) return;
    setSbomError(null);
    setSbomSuccess(null);
    const low = file.name.toLowerCase();
    if (!low.endsWith(".json")) {
      setSbomFile({ name: file.name, size: file.size, text: "" });
      setSbomError(
        `Unsupported format '${file.name}'. The backend currently accepts CycloneDX 1.4/1.5 JSON and SPDX 2.3 JSON files only (.json). XML and tag-value formats are not yet supported.`
      );
      return;
    }
    if (file.size > MAX_SBOM_BYTES) {
      setSbomFile({ name: file.name, size: file.size, text: "" });
      setSbomError(`File exceeds the 2 MB backend limit (${(file.size / 1_000_000).toFixed(2)} MB). Reduce component list or split per service.`);
      return;
    }
    const text = await file.text();
    setSbomFile({ name: file.name, size: file.size, text });
  };

  const handleSbomSubmit = async () => {
    if (!sbomFile || !sbomFile.text || sbomBusy || !canIngestSbom) return;
    setSbomError(null);
    let parsed: any;
    try {
      parsed = JSON.parse(sbomFile.text);
    } catch {
      setSbomError("Malformed JSON file: unable to parse JSON syntax. Export a valid CycloneDX or SPDX JSON file and retry.");
      return;
    }
    setSbomBusy(true);
    try {
      const doc = await api.ingestSbom({ payload: parsed });
      setSbomSuccess(doc);
      const updated = await api.getSbom();
      setSbomHistory(updated?.documents || []);
    } catch (err: any) {
      setSbomError(err?.message || "Backend rejected SBOM document.");
    } finally {
      setSbomBusy(false);
    }
  };

  const handleLoadCuratedDemoSbom = async () => {
    if (sbomBusy || !canIngestSbom) return;
    setSbomBusy(true);
    setSbomError(null);
    try {
      const doc = await api.ingestDemoSbom();
      setSbomSuccess(doc);
      const updated = await api.getSbom();
      setSbomHistory(updated?.documents || []);
    } catch (err: any) {
      setSbomError(err?.message || "Failed to load curated demo SBOM.");
    } finally {
      setSbomBusy(false);
    }
  };

  const handleRunDemoLabScan = async (mode: "lab" | "fixture") => {
    if (labBusy || !canRunScans) return;
    setLabBusy(true);
    setLabError(null);
    try {
      const res = await api.triggerScan(mode, false, false, {
        organization: "Demo Bank Ltd (Local Lab)",
        root_domain: "demobank.test"
      });
      if (res?.scan_id) onScanStarted(Number(res.scan_id));
    } catch (err: any) {
      setLabError(err?.message || "Failed to start Demo Lab scan.");
    } finally {
      setLabBusy(false);
    }
  };

  return (
    <div data-testid="create-scan-page" className="space-y-6">
      <PageHeader
        eyebrow="Guided Input & Onboarding"
        title="Create New Scan or Supply-Chain Analysis"
        description="Choose how you want to feed authorised data into Drishti. External attack-surface discovery and software SBOM composition are kept strictly separate so provenance stays unambiguous."
        actions={
          flow !== "choose" ? (
            <button onClick={() => { setFlow("choose"); setStep(1); setWizardError(null); }} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50">
              <ArrowLeft className="w-3.5 h-3.5" /> All Input Options
            </button>
          ) : undefined
        }
      />

      {/* INITIAL 3-CARD LAUNCHER */}
      {flow === "choose" && (
        <div className="grid md:grid-cols-3 gap-5">
          {/* Card 1: External Attack Surface */}
          <div className="rounded-2xl bg-white border border-slate-200 shadow-sm p-6 flex flex-col justify-between space-y-5 hover:border-blue-400 transition">
            <div className="space-y-3">
              <div className="w-11 h-11 rounded-xl bg-[#090D16] text-blue-400 flex items-center justify-center">
                <Globe className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <span className="text-[10px] font-mono uppercase tracking-wider text-blue-700 font-semibold">Input Type A · External EASM</span>
                <h3 className="text-base font-bold text-slate-900">External Attack Surface Scan</h3>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Provide an organisation and authorised root domain to discover publicly observable assets, DNS, TLS certificates, exposed services, APIs, and vulnerabilities under signed-scope control.
                </p>
              </div>
              <ul className="text-[11px] text-slate-600 space-y-1 pt-1">
                <li>• Supports Passive Live &amp; Authorised Lab modes</li>
                <li>• Enforces HMAC-SHA256 signed scope manifest</li>
                <li>• Live 14-stage step-by-step progress timeline</li>
              </ul>
            </div>
            <button
              onClick={() => { setFlow("easm"); setStep(1); }}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-[#090D16] hover:bg-slate-800 text-white text-xs font-semibold"
            >
              Configure Attack Surface Scan <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Card 2: Software Supply Chain / SBOM */}
          <div className="rounded-2xl bg-white border border-slate-200 shadow-sm p-6 flex flex-col justify-between space-y-5 hover:border-indigo-400 transition">
            <div className="space-y-3">
              <div className="w-11 h-11 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-700 flex items-center justify-center">
                <Package className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <span className="text-[10px] font-mono uppercase tracking-wider text-indigo-700 font-semibold">Input Type B · Software Composition</span>
                <h3 className="text-base font-bold text-slate-900">Software Supply Chain Analysis</h3>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Upload a CycloneDX or SPDX JSON Software Bill of Materials (SBOM) to uncover vulnerable direct/transitive packages, copyleft licence risks, typosquatting suspects, and blast radius.
                </p>
              </div>
              <ul className="text-[11px] text-slate-600 space-y-1 pt-1">
                <li>• Accepted: CycloneDX 1.4/1.5 JSON &amp; SPDX 2.3 JSON</li>
                <li>• 100% offline OSV/CVE &amp; SHA-256 threat correlation</li>
                <li>• Up to 2 MB / 500 components per SBOM</li>
              </ul>
            </div>
            <button
              onClick={() => setFlow("sbom")}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold"
            >
              Analyse Software / SBOM <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Card 3: Explore Demo Lab */}
          <div className="rounded-2xl bg-white border border-slate-200 shadow-sm p-6 flex flex-col justify-between space-y-5 hover:border-amber-400 transition">
            <div className="space-y-3">
              <div className="w-11 h-11 rounded-xl bg-amber-50 border border-amber-200 text-amber-700 flex items-center justify-center">
                <FlaskConical className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <span className="text-[10px] font-mono uppercase tracking-wider text-amber-800 font-semibold">Zero External Keys · Synthetic Estate</span>
                <h3 className="text-base font-bold text-slate-900">Explore Demo Lab</h3>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Run Drishti against its isolated synthetic banking lab (<code className="text-slate-800">demobank.test</code>) with planted shadow IT, backported SSH, KEV Apache 2.4.49, and vendor dependencies.
                </p>
              </div>
              <ul className="text-[11px] text-slate-600 space-y-1 pt-1">
                <li>• Clearly labelled synthetic demonstration data</li>
                <li>• Exercises full 14-stage pipeline offline</li>
                <li>• Evaluates Drishti Bench M1–M13 automatically</li>
              </ul>
            </div>
            <button
              onClick={() => setFlow("lab")}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-900 border border-slate-300 text-xs font-semibold"
            >
              Open Demo Lab Launchpad <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* FLOW 1: 4-STEP EXTERNAL ATTACK SURFACE WIZARD */}
      {flow === "easm" && (
        <div className="max-w-3xl mx-auto space-y-5">
          {/* Stepper */}
          <ol className="grid grid-cols-4 gap-2 text-xs">
            {[
              [1, "Organisation"],
              [2, "Scan Mode"],
              [3, "Signed Scope"],
              [4, "Review & Start"]
            ].map(([n, lbl]: any) => (
              <li
                key={n}
                className={`p-2.5 rounded-xl border text-center font-semibold ${
                  step === n
                    ? "bg-[#090D16] text-white border-[#090D16]"
                    : step > n
                    ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                    : "bg-white text-slate-500 border-slate-200"
                }`}
              >
                <span className="font-mono mr-1.5">0{n}</span> {lbl}
              </li>
            ))}
          </ol>

          <div className="p-6 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-5 text-xs">
            {step === 1 && (
              <div className="space-y-4">
                <div>
                  <h3 className="text-base font-bold text-slate-900">Step 1 — Organisation &amp; Target Seed</h3>
                  <p className="text-slate-600 mt-0.5">
                    The root domain acts as the initial discovery seed. It does <b>not</b> automatically authorise probing every discovered IP, third-party host, or partner domain.
                  </p>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-org" className="block font-semibold text-slate-800">Organisation Name *</label>
                  <input
                    id="wizard-org"
                    type="text"
                    value={orgName}
                    onChange={(e) => { setOrgName(e.target.value); setFieldErrors((p) => ({ ...p, org: undefined })); }}
                    placeholder="e.g. Demo Financial Services"
                    className="w-full px-3 py-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 focus:bg-white focus:border-blue-600 focus:outline-none"
                  />
                  {fieldErrors.org && <p role="alert" className="text-rose-700 font-medium">{fieldErrors.org}</p>}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-domain" className="block font-semibold text-slate-800">Authorised Root Domain *</label>
                  <input
                    id="wizard-domain"
                    type="text"
                    value={rootDomain}
                    onChange={(e) => { setRootDomain(e.target.value); setFieldErrors((p) => ({ ...p, domain: undefined })); }}
                    placeholder="e.g. demobank.test"
                    className="w-full px-3 py-2 rounded-lg bg-slate-50 border border-slate-300 font-mono text-slate-900 focus:bg-white focus:border-blue-600 focus:outline-none"
                  />
                  {fieldErrors.domain && <p role="alert" className="text-rose-700 font-medium">{fieldErrors.domain}</p>}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-desc" className="block font-semibold text-slate-800">Assessment Context (Optional)</label>
                  <input
                    id="wizard-desc"
                    type="text"
                    value={orgDesc}
                    onChange={(e) => setOrgDesc(e.target.value)}
                    placeholder="e.g. Q4 external retail banking perimeter review"
                    className="w-full px-3 py-2 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 focus:bg-white focus:border-blue-600 focus:outline-none"
                  />
                </div>

                <div className="flex justify-end pt-2">
                  <button
                    onClick={() => { if (validateStep1()) setStep(2); }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#090D16] hover:bg-slate-800 text-white font-semibold"
                  >
                    Continue to Scan Mode <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            {step === 2 && (
              <div className="space-y-4">
                <div>
                  <h3 className="text-base font-bold text-slate-900">Step 2 — Choose Scan Mode</h3>
                  <p className="text-slate-600 mt-0.5">Select the collection technique boundary. Drishti never silently elevates passive scans into active probing.</p>
                </div>

                <div className="grid sm:grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => setScanMode("passive_live")}
                    className={`p-4 rounded-xl border text-left space-y-2 transition ${
                      scanMode === "passive_live" ? "border-blue-600 bg-blue-50/50 ring-1 ring-blue-600" : "border-slate-200 hover:border-slate-300"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-900 text-sm">Passive Live</span>
                      <StatusPill status="info" label="Passive Only" />
                    </div>
                    <p className="text-slate-600 leading-relaxed">
                      Discover publicly observable information about an authorised organisation&apos;s external attack surface using passive intelligence sources.
                    </p>
                    <div className="pt-1 text-[11px] text-slate-600 space-y-0.5">
                      <p><b>Implemented sources:</b> CT logs (crt.sh), DNS records, passive TLS/HTTP metadata, Shodan InternetDB (when scoped &amp; reachable), offline CVE/OSV/KEV caches.</p>
                      <p className="text-emerald-800 font-medium">Zero exploitation, brute force, credential testing, or unauthorised active port probing.</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setScanMode("lab")}
                    className={`p-4 rounded-xl border text-left space-y-2 transition ${
                      scanMode === "lab" ? "border-blue-600 bg-blue-50/50 ring-1 ring-blue-600" : "border-slate-200 hover:border-slate-300"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-900 text-sm">Demo Lab (Local)</span>
                      <ProvenanceTag kind="synthetic" />
                    </div>
                    <p className="text-slate-600 leading-relaxed">
                      Explore Drishti using its self-hosted demonstration environment and controlled synthetic banking environment (<code className="text-slate-800">demobank.test</code>).
                    </p>
                    <div className="pt-1 text-[11px] text-slate-600 space-y-0.5">
                      <p><b>Authorised lab pipeline:</b> Local CoreDNS zone transfer, nginx/Apache/SSH/mock-API lab containers on isolated Docker bridge <code className="text-slate-800">172.28.0.0/24</code>.</p>
                      <p className="text-amber-800 font-medium">Synthetic demonstration results — never real public bank exposures.</p>
                    </div>
                  </button>
                </div>

                <div className="flex justify-between pt-2">
                  <button onClick={() => setStep(1)} className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 font-semibold">Back</button>
                  <button onClick={() => setStep(3)} className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#090D16] hover:bg-slate-800 text-white font-semibold">
                    Continue to Signed Scope <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            {step === 3 && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-base font-bold text-slate-900">Step 3 — Cryptographic Authorisation &amp; Scope</h3>
                    <p className="text-slate-600 mt-0.5">
                      Verified directly by the backend <code className="text-slate-800">ScopeGuard</code> HMAC-SHA256 validator. Self-attestation checkboxes are never accepted.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => loadScopeValidation(showCustomManifest && customManifestText.trim() ? customManifestText : undefined)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 font-semibold"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${scopeLoading ? "animate-spin" : ""}`} /> Re-verify Scope
                  </button>
                </div>

                {scopeStatus && (
                  <div
                    data-testid="scope-validation-card"
                    className={`p-4 rounded-xl border space-y-2.5 ${
                      scopeStatus.valid ? "bg-emerald-50 border-emerald-200" : "bg-rose-50 border-rose-200"
                    }`}
                  >
                    <div className="flex items-center gap-2 font-bold text-sm">
                      {scopeStatus.valid ? (
                        <><ShieldCheck className="w-5 h-5 text-emerald-600" /><span className="text-emerald-900">Signed Scope Verified ({scopeStatus.source})</span></>
                      ) : (
                        <><ShieldAlert className="w-5 h-5 text-rose-600" /><span className="text-rose-900">Scope Validation Failed ({scopeStatus.status})</span></>
                      )}
                    </div>
                    {scopeStatus.error && <p className="text-rose-800 font-medium">{scopeStatus.error}</p>}
                    <div className="grid sm:grid-cols-2 gap-2 font-mono text-[11px] text-slate-800 bg-white/80 p-3 rounded-lg border border-slate-200">
                      <div><b>Org:</b> {scopeStatus.org || "—"}</div>
                      <div><b>Signature:</b> {scopeStatus.signature_present ? "HMAC-SHA256 present" : "Missing"}</div>
                      <div><b>Authorised Domains:</b> {(scopeStatus.domains || []).join(", ") || "None"}</div>
                      <div><b>Authorised CIDRs:</b> {(scopeStatus.cidrs || []).join(", ") || "None"}</div>
                      <div><b>Permitted Techniques:</b> {(scopeStatus.techniques || []).join(", ") || "None"}</div>
                      <div><b>Validity:</b> {scopeStatus.valid_from || "?"} → {scopeStatus.valid_to || "?"}</div>
                    </div>
                  </div>
                )}

                <div className="space-y-2">
                  <button
                    type="button"
                    onClick={() => setShowCustomManifest((v) => !v)}
                    className="text-blue-700 hover:underline font-semibold"
                  >
                    {showCustomManifest ? "Use server-configured scope.yaml instead" : "Validate a different pre-signed scope manifest YAML..."}
                  </button>
                  {showCustomManifest && (
                    <div className="space-y-2">
                      <textarea
                        rows={6}
                        value={customManifestText}
                        onChange={(e) => setCustomManifestText(e.target.value)}
                        placeholder="Paste a pre-signed scope.yaml manifest to test cryptographic validation..."
                        className="w-full p-3 rounded-lg bg-slate-50 border border-slate-300 font-mono text-[11px]"
                      />
                      <button
                        type="button"
                        onClick={() => loadScopeValidation(customManifestText)}
                        className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold"
                      >
                        Validate Submitted Manifest
                      </button>
                    </div>
                  )}
                </div>

                <div className="flex justify-between pt-2">
                  <button onClick={() => setStep(2)} className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 font-semibold">Back</button>
                  <button
                    disabled={!scopeStatus?.valid}
                    onClick={() => setStep(4)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#090D16] hover:bg-slate-800 disabled:opacity-40 text-white font-semibold"
                  >
                    Continue to Review <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            {step === 4 && (
              <div className="space-y-4">
                <div>
                  <h3 className="text-base font-bold text-slate-900">Step 4 — Review &amp; Start Authorised Scan</h3>
                  <p className="text-slate-600 mt-0.5">Confirm your configuration. Submitting creates a persisted scan record and opens the live 14-stage execution timeline.</p>
                </div>

                <div className="grid sm:grid-cols-2 gap-3 p-4 rounded-xl bg-slate-50 border border-slate-200 font-mono text-[11px]">
                  <div><span className="text-slate-500">Organisation:</span> <b className="text-slate-900">{orgName}</b></div>
                  <div><span className="text-slate-500">Root Domain:</span> <b className="text-blue-700">{rootDomain}</b></div>
                  <div><span className="text-slate-500">Scan Mode:</span> <b className="text-slate-900">{scanMode}</b></div>
                  <div><span className="text-slate-500">Scope Verification:</span> <b className="text-emerald-700">HMAC-SHA256 Verified</b></div>
                  <div><span className="text-slate-500">Techniques:</span> {(scopeStatus?.techniques || []).join(", ")}</div>
                  <div><span className="text-slate-500">Restrictions:</span> No exploitation / no unapproved egress</div>
                </div>

                {!canRunScans && (
                  <div role="alert" className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 flex items-center gap-2">
                    <Lock className="w-4 h-4 shrink-0 text-amber-600" />
                    <span>Starting scans requires the <b>admin</b> role on this backend.</span>
                  </div>
                )}

                {wizardError && (
                  <div role="alert" className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-900 flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
                    <span>{wizardError}</span>
                  </div>
                )}

                <div className="flex justify-between pt-2">
                  <button onClick={() => setStep(3)} className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 font-semibold">Back</button>
                  <button
                    disabled={startingScan || !canRunScans || !scopeStatus?.valid}
                    onClick={handleStartAuthorisedScan}
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white font-semibold shadow-sm"
                  >
                    {startingScan ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                    {startingScan ? "Starting Scan..." : "Start Authorised Scan"}
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* FLOW 2: DEDICATED SBOM INGESTION */}
      {flow === "sbom" && (
        <div className="max-w-3xl mx-auto space-y-5 text-xs">
          <div className="p-6 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="text-base font-bold text-slate-900">Upload Software Bill of Materials (SBOM)</h3>
                <p className="text-slate-600 mt-0.5">
                  Accepted formats: <b>CycloneDX 1.4/1.5 JSON</b> and <b>SPDX 2.3 JSON</b> · Maximum size: <b>2 MB / 500 components</b>.
                </p>
              </div>
              <button
                disabled={sbomBusy || !canIngestSbom}
                onClick={handleLoadCuratedDemoSbom}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-50 border border-amber-300 text-amber-900 hover:bg-amber-100 font-semibold disabled:opacity-50"
              >
                <FileCode className="w-3.5 h-3.5" /> Load Curated Demo SBOM
              </button>
            </div>

            <label className="block border-2 border-dashed border-slate-300 hover:border-blue-500 rounded-xl p-8 text-center cursor-pointer bg-slate-50/70 transition">
              <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
              <p className="font-semibold text-slate-800">Click to choose a CycloneDX or SPDX JSON file</p>
              <p className="text-[11px] text-slate-500 mt-0.5">Processed strictly offline against Drishti&apos;s OSV/CVE/license/typosquat engines.</p>
              <input
                type="file"
                accept=".json,application/json"
                className="sr-only"
                onChange={(e) => handleSbomFileChange(e.target.files?.[0] || null)}
              />
            </label>

            {sbomFile && (
              <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between font-mono text-[11px]">
                <span>Selected: <b>{sbomFile.name}</b> ({(sbomFile.size / 1024).toFixed(1)} KB)</span>
                {sbomFile.text && (
                  <button
                    disabled={sbomBusy || !canIngestSbom}
                    onClick={handleSbomSubmit}
                    className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white font-sans font-semibold"
                  >
                    {sbomBusy ? "Analysing..." : "Analyse SBOM"}
                  </button>
                )}
              </div>
            )}

            {sbomError && (
              <div role="alert" className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-900 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                <span>{sbomError}</span>
              </div>
            )}

            {sbomSuccess && (
              <div role="status" className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-bold flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4 text-emerald-600" /> SBOM Analysed: {sbomSuccess.name}</span>
                  <button onClick={onOpenSbomInventory} className="px-3 py-1 rounded-lg bg-emerald-700 hover:bg-emerald-800 text-white font-semibold">
                    Explore Components &amp; Blast Radius →
                  </button>
                </div>
                <div className="font-mono text-[11px] flex flex-wrap gap-4">
                  <span>Format: {sbomSuccess.sbom_format} {sbomSuccess.spec_version}</span>
                  <span>Components: <b>{sbomSuccess.component_count}</b></span>
                  <span>Vulnerable: <b>{sbomSuccess.vulnerable_count}</b></span>
                  <span>Policy/Typosquat Flags: <b>{sbomSuccess.policy_flag_count}</b></span>
                </div>
              </div>
            )}
          </div>

          <div className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-2.5">
            <div className="flex items-center justify-between">
              <h4 className="font-bold text-slate-900">Uploaded SBOM History ({sbomHistory.length})</h4>
              <span className="text-[11px] text-slate-500">Version diffing not yet implemented on backend</span>
            </div>
            {sbomHistory.length === 0 ? (
              <p className="text-slate-500">No SBOM documents have been ingested yet.</p>
            ) : (
              <div className="divide-y divide-slate-100">
                {sbomHistory.map((d) => (
                  <div key={d.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-slate-900">{d.name}</span>{" "}
                      <span className="font-mono text-[11px] text-slate-500">({d.sbom_format} {d.spec_version})</span>
                      {d.is_synthetic_fixture && <span className="ml-2"><ProvenanceTag kind="synthetic" /></span>}
                    </div>
                    <div className="font-mono text-[11px] text-slate-600 flex items-center gap-3">
                      <span>{d.component_count} pkgs · {d.vulnerable_count} vuln</span>
                      <button onClick={onOpenSbomInventory} className="text-blue-700 hover:underline font-sans font-semibold">Open</button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* FLOW 3: DEMO LAB LAUNCHPAD */}
      {flow === "lab" && (
        <div className="max-w-3xl mx-auto p-6 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-5 text-xs">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-base font-bold text-slate-900">Demo Bank Ltd — Synthetic Lab Launchpad</h3>
                <ProvenanceTag kind="synthetic" />
              </div>
              <p className="text-slate-600 mt-1">
                Isolated synthetic banking environment (<code className="text-slate-800">demobank.test</code>). Requires zero external API keys or public internet scanning.
              </p>
            </div>
            {labHealth?.database && (
              <StatusPill status="ok" label={`DB v${labHealth.database.schema_version} · ${labHealth.database.journal_mode.toUpperCase()}`} />
            )}
          </div>

          <div className="grid sm:grid-cols-2 gap-3 p-4 rounded-xl bg-slate-50 border border-slate-200">
            <div>
              <p className="font-bold text-slate-800 mb-1">Seeded Synthetic Estate</p>
              <ul className="text-slate-600 space-y-0.5 font-mono text-[11px]">
                <li>• www.demobank.test (Prod Web + jQuery 3.4.1)</li>
                <li>• netbanking.demobank.test (Login + Missing SRI)</li>
                <li>• legacy.demobank.test (Apache 2.4.49 KEV + /admin)</li>
                <li>• kyc-partner.demobank.test (Shadow IT)</li>
                <li>• ssh.demobank.test (Ubuntu Backport FP test)</li>
                <li>• api.demobank.test (Undocumented REST + GraphQL)</li>
              </ul>
            </div>
            <div>
              <p className="font-bold text-slate-800 mb-1">Scope &amp; Readiness</p>
              <p className="text-slate-600">
                Scope manifest: <b>{scopeStatus?.valid ? "HMAC-SHA256 Verified" : scopeStatus?.status || "Checking..."}</b>
              </p>
              <p className="text-slate-600 mt-1">
                Last completed scan: <b>{labHealth?.scans?.last_successful ? `#${labHealth.scans.last_successful.id} (${labHealth.scans.last_successful.mode})` : "None yet"}</b>
              </p>
              <p className="text-slate-600 mt-1">
                Audit chain: <b>{labHealth?.audit_chain?.valid ? `Valid (${labHealth.audit_chain.entries} entries)` : "Checked on scan"}</b>
              </p>
            </div>
          </div>

          {labError && (
            <div role="alert" className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-900">
              {labError}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              disabled={labBusy || !canRunScans}
              onClick={() => handleRunDemoLabScan("lab")}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#090D16] hover:bg-slate-800 disabled:opacity-50 text-white font-semibold"
            >
              {labBusy ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 text-blue-400" />}
              Run Demo Lab Scan (Docker Lab)
            </button>
            <button
              disabled={labBusy || !canRunScans}
              onClick={() => handleRunDemoLabScan("fixture")}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 text-slate-800 font-semibold"
            >
              Run Offline Fixture Scan (No Docker Needed)
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
