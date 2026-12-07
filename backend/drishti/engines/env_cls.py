import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from drishti.llm.gateway import LlmGateway

ENV_TOKEN_MAP = {
    "uat": "UAT",
    "preprod": "UAT",
    "stg": "UAT",
    "stage": "UAT",
    "staging": "UAT",
    "qa": "QA",
    "dev": "Development",
    "develop": "Development",
    "sit": "Testing",
    "test": "Testing",
    "tst": "Testing",
    "sandbox": "Sandbox",
    "sbx": "Sandbox",
    "demo": "Sandbox",
    "www": "Production",
    "prod": "Production",
    "netbanking": "Production",
    "secure": "Production",
    "api": "Production",
    "kyc": "Production",
    "legacy": "Production",
    "ssh": "Production",
    "docs": "Production",
    "promo": "Production",
}

_SYNTHETIC_HOST_TRAIN = [
    ("www.bank.test", "Production"),
    ("netbanking.bank.test", "Production"),
    ("portal.bank.test", "Production"),
    ("kyc-partner.bank.test", "Production"),
    ("api-v2.bank.test", "Production"),
    ("legacy-core.bank.test", "Production"),
    ("uat.bank.test", "UAT"),
    ("uat-payments.bank.test", "UAT"),
    ("staging-web.bank.test", "UAT"),
    ("preprod-api.bank.test", "UAT"),
    ("qa.bank.test", "QA"),
    ("qa-mobile.bank.test", "QA"),
    ("dev.bank.test", "Development"),
    ("dev-portal.bank.test", "Development"),
    ("sit.bank.test", "Testing"),
    ("test-gateway.bank.test", "Testing"),
    ("sandbox.bank.test", "Sandbox"),
    ("sbx-upi.bank.test", "Sandbox"),
]


class EnvironmentClassifier:
    """3-stage environment classifier: (A) Hostname token rules -> (B) TF-IDF char n-gram ML -> (C) LLM fallback."""

    def __init__(self):
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4))
        X = self.vec.fit_transform([h for h, _ in _SYNTHETIC_HOST_TRAIN])
        y = [lbl for _, lbl in _SYNTHETIC_HOST_TRAIN]
        self.clf = LogisticRegression(max_iter=300)
        self.clf.fit(X, y)

    def classify(self, fqdn: str, http_meta: dict, cert_info: dict, llm: "LlmGateway | None" = None) -> tuple[str, float, dict]:
        left_label = fqdn.lower().split(".")[0]
        tokens = [t for t in re.split(r"[-_0-9]+", left_label) if t]

        # Stage A: Deterministic token rule
        matched = {ENV_TOKEN_MAP[t] for t in tokens if t in ENV_TOKEN_MAP}
        signals = []
        headers = (http_meta or {}).get("headers") or {}
        title = str((http_meta or {}).get("title", ""))
        if "noindex" in str(headers.get("x-robots-tag", "")).lower():
            signals.append("x-robots-tag:noindex")
        if headers.get("x-debug-env"):
            signals.append(f"x-debug-env:{headers['x-debug-env']}")
        if cert_info.get("days_remaining") is not None and cert_info["days_remaining"] <= 30:
            signals.append("short_lived_nonprod_cert")
        if any(w in title.lower() for w in ("uat", "staging", "dev", "qa", "sandbox", "testing")):
            signals.append(f"title_hint:{title[:40]}")

        if len(matched) == 1:
            env = next(iter(matched))
            conf = 0.94 if signals and env != "Production" else 0.90
            return env, conf, {"stage": "A_token_rule", "tokens": tokens, "signals": signals}

        # Stage B: Char n-gram scikit-learn classifier
        probs = self.clf.predict_proba(self.vec.transform([fqdn.lower()]))[0]
        best_idx = int(probs.argmax())
        env = str(self.clf.classes_[best_idx])
        conf = round(float(probs[best_idx]), 3)
        if conf >= 0.60:
            return env, conf, {"stage": "B_tfidf_ml", "signals": signals, "raw_prob": conf}

        # Stage C: LLM fallback for ambiguous low-confidence hostnames
        if llm is not None:
            fallback = {"env": env if conf >= 0.4 else "Unknown", "reason": "Low confidence hostname; fallback to ML class."}
            resp, used_llm = llm.llm_json(
                system="Classify the asset environment into one of: Production, UAT, QA, Development, Testing, Sandbox, Unknown. Return JSON {env, reason}.",
                user=f"fqdn={fqdn}, title={title}, signals={signals}",
                fallback=fallback,
            )
            return resp.get("env", "Unknown"), min(0.70, max(0.50, conf)), {
                "stage": "C_llm" if used_llm else "C_fallback",
                "reason": resp.get("reason", ""),
                "signals": signals,
            }

        return env, conf, {"stage": "B_tfidf_ml", "signals": signals}
