import ipaddress
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.base import clone

FEATURE_NAMES = [
    "cert_org_match",
    "san_overlap",
    "same_subnet_24",
    "shared_analytics_id",
    "brand_in_content",
    "known_site_links",
    "hostname_domain_match",
    "tfidf_content_sim",
]


def extract_attribution_features(
    asset: dict,
    org_name: str,
    primary_domains: list[str],
    known_subnets: set[str],
    known_analytics: set[str],
    known_links: set[str],
    known_sans: set[str],
    centroid_sim: float = 0.0,
) -> list[float]:
    fqdn = asset.get("fqdn", "").lower()
    cert = asset.get("cert_info") or {}
    http = asset.get("http_meta") or {}
    ip = asset.get("ip") or ""

    cert_org = str(cert.get("subject_org", "")).lower()
    org_tokens = [t for t in org_name.lower().split() if len(t) > 2]
    cert_org_match = 1.0 if (cert_org and any(t in cert_org for t in org_tokens)) else 0.0

    asset_sans = {s.lower() for s in cert.get("sans", [])}
    san_overlap = 1.0 if (asset_sans & known_sans) else 0.0

    same_subnet = 0.0
    if ip:
        try:
            net24 = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            same_subnet = 1.0 if net24 in known_subnets else 0.0
        except ValueError:
            pass

    meta_analytics = str((http.get("meta") or {}).get("analytics-id", ""))
    shared_analytics = 1.0 if (meta_analytics and meta_analytics in known_analytics) else 0.0

    text = f"{http.get('title', '')} {http.get('body_snippet', '')}".lower()
    brand_hit = 1.0 if any(t in text for t in org_tokens) else 0.0

    linked = 1.0 if any(fqdn in lnk.lower() for lnk in known_links) else 0.0
    domain_match = 1.0 if any(fqdn == d or fqdn.endswith(f".{d}") for d in primary_domains) else 0.0

    return [
        cert_org_match,
        san_overlap,
        same_subnet,
        shared_analytics,
        brand_hit,
        linked,
        domain_match,
        round(float(centroid_sim), 4),
    ]


class AttributionModel:
    """Interpretable Logistic Regression attribution model trained on synthetic lab data
    with random feature dropout augmentation so the model never memorises exact hostnames.
    """

    def __init__(self, threshold: float = 0.65, seed: int = 42):
        self.threshold = threshold
        self.seed = seed
        self.clf = LogisticRegression(
            C=1.5, max_iter=500, random_state=seed, class_weight="balanced"
        )
        self.cv_metrics: dict = {}

    def fit_synthetic_and_evaluate(self, positive_features: list[list[float]]) -> dict:
        rng = np.random.default_rng(self.seed)
        X_rows: list[list[float]] = []
        y_rows: list[int] = []
        groups: list[int] = []

        # Positive samples with realistic feature dropout (simulating missing TLS/HTTP/DNS evidence)
        base_pos = positive_features if positive_features else [
            [1, 1, 1, 1, 1, 1, 1, 0.85],
            [1, 1, 1, 1, 1, 0, 1, 0.72],
            [1, 0, 1, 0, 1, 0, 1, 0.55],
            [0, 0, 1, 0, 0, 0, 1, 0.20],
        ]
        for base_idx, row in enumerate(base_pos):
            X_rows.append(list(row))
            y_rows.append(1)
            groups.append(base_idx)
            for _ in range(5):
                aug = np.array(row, dtype=float)
                mask = rng.random(len(aug)) > 0.25
                if mask.sum() >= 2:
                    aug = aug * mask
                aug[-1] = float(np.clip(aug[-1] + rng.normal(0, 0.08), 0.0, 1.0))
                X_rows.append(aug.tolist())
                y_rows.append(1)
                groups.append(base_idx)

        # Hard negative decoys (lookalikes, shared CDN hosts, unrelated parked domains)
        decoy_templates = [
            [0, 0, 0, 0, 0.0, 0, 0, 0.05],  # unrelated parked site
            [0, 0, 0, 0, 1.0, 0, 0, 0.35],  # brand-mentioning phishing lookalike
            [0, 0, 1, 0, 0.0, 0, 0, 0.08],  # unrelated tenant on same /24 CDN IP
            [0, 0, 0, 0, 0.0, 1, 0, 0.12],  # outbound third-party link
            [0, 0, 0, 0, 1.0, 0, 0, 0.20],  # lookalike blog mentioning bank
        ]
        negative_group_offset = len(base_pos)
        for decoy_idx, tmpl in enumerate(decoy_templates):
            for _ in range(max(4, len(base_pos))):
                aug = np.array(tmpl, dtype=float)
                aug[-1] = float(np.clip(aug[-1] + rng.normal(0, 0.07), 0.0, 1.0))
                X_rows.append(aug.tolist())
                y_rows.append(0)
                groups.append(negative_group_offset + decoy_idx)

        X = np.array(X_rows, dtype=float)
        y = np.array(y_rows, dtype=int)

        # All augmented variants of one seed example stay in the same fold.
        # This prevents near-duplicate leakage between train and validation data.
        cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=self.seed)
        oof_probs = np.zeros(len(y), dtype=float)
        fold_metrics = []
        fold_f1 = []
        for fold_index, (train_idx, test_idx) in enumerate(
            cv.split(X, y, groups=np.asarray(groups)), start=1
        ):
            fold_clf = clone(self.clf)
            fold_clf.fit(X[train_idx], y[train_idx])
            fold_probs = fold_clf.predict_proba(X[test_idx])[:, 1]
            oof_probs[test_idx] = fold_probs
            fold_preds = (fold_probs >= self.threshold).astype(int)

            fold_tp = int(((fold_preds == 1) & (y[test_idx] == 1)).sum())
            fold_fp = int(((fold_preds == 1) & (y[test_idx] == 0)).sum())
            fold_fn = int(((fold_preds == 0) & (y[test_idx] == 1)).sum())
            fold_tn = int(((fold_preds == 0) & (y[test_idx] == 0)).sum())
            fold_precision = fold_tp / max(1, fold_tp + fold_fp)
            fold_recall = fold_tp / max(1, fold_tp + fold_fn)
            fold_score = (
                2 * fold_precision * fold_recall
                / max(1e-9, fold_precision + fold_recall)
            )
            fold_f1.append(fold_score)
            fold_metrics.append({
                "fold": fold_index,
                "train_samples": int(len(train_idx)),
                "test_samples": int(len(test_idx)),
                "test_positive_samples": int(y[test_idx].sum()),
                "test_negative_samples": int((y[test_idx] == 0).sum()),
                "test_groups": sorted({int(groups[i]) for i in test_idx}),
                "confusion_matrix": {
                    "tn": fold_tn, "fp": fold_fp, "fn": fold_fn, "tp": fold_tp,
                },
                "precision": round(fold_precision, 4),
                "recall": round(fold_recall, 4),
                "f1": round(fold_score, 4),
            })
        oof_preds = (oof_probs >= self.threshold).astype(int)

        tp = int(((oof_preds == 1) & (y == 1)).sum())
        fp = int(((oof_preds == 1) & (y == 0)).sum())
        fn = int(((oof_preds == 0) & (y == 1)).sum())
        tn = int(((oof_preds == 0) & (y == 0)).sum())
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = 2 * prec * rec / max(1e-9, prec + rec)

        # Expected Calibration Error (10 bins)
        ece = 0.0
        bins_data = []
        for b in range(10):
            lo, hi = b / 10.0, (b + 1) / 10.0
            in_bin = (oof_probs >= lo) & (oof_probs <= hi if b == 9 else oof_probs < hi)
            if in_bin.any():
                avg_conf = float(oof_probs[in_bin].mean())
                avg_acc = float(y[in_bin].mean())
                ece += (in_bin.sum() / len(y)) * abs(avg_acc - avg_conf)
                bins_data.append({"bin": f"{lo:.1f}-{hi:.1f}", "confidence": round(avg_conf, 3), "accuracy": round(avg_acc, 3), "count": int(in_bin.sum())})

        # Fit final model on full synthetic set
        self.clf.fit(X, y)
        self.cv_metrics = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "ece": round(float(ece), 4),
            "threshold": self.threshold,
            "cv_strategy": "StratifiedGroupKFold",
            "cv_groups": len(set(groups)),
            "class_weight": "balanced",
            "sample_counts": {
                "total": int(len(y)),
                "positive": int(y.sum()),
                "negative": int((y == 0).sum()),
            },
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "fold_f1_mean": round(float(np.mean(fold_f1)), 4),
            "fold_f1_std": round(float(np.std(fold_f1)), 4),
            "fold_metrics": fold_metrics,
            "reliability_bins": bins_data,
            "synthetic_disclosure": "Trained and cross-validated on synthetic lab candidates + decoys with feature dropout.",
        }
        return self.cv_metrics

    def score_and_explain(self, features: list[float]) -> tuple[float, list[dict]]:
        x = np.array([features], dtype=float)
        prob = float(self.clf.predict_proba(x)[0, 1])
        coefs = self.clf.coef_[0]
        contribs = [
            {
                "feature": FEATURE_NAMES[i],
                "value": round(float(features[i]), 3),
                "contribution": round(float(coefs[i] * features[i]), 4),
            }
            for i in range(len(FEATURE_NAMES))
        ]
        contribs.sort(key=lambda d: d["contribution"], reverse=True)
        top3 = [c for c in contribs if c["value"] > 0][:3] or contribs[:3]
        return round(prob, 4), top3


def compute_tfidf_similarities(assets: list[dict], known_fqdns: set[str]) -> dict[str, float]:
    corpus = []
    fqdns = []
    for a in assets:
        http = a.get("http_meta") or {}
        text = f"{http.get('title', '')} {http.get('body_snippet', '')}".strip()
        corpus.append(text if text else a["fqdn"])
        fqdns.append(a["fqdn"])

    if len(corpus) < 2:
        return {f: 0.5 for f in fqdns}

    vec = TfidfVectorizer(max_features=300, stop_words="english")
    try:
        mat = vec.fit_transform(corpus)
    except ValueError:
        return {f: 0.0 for f in fqdns}

    known_idxs = [i for i, f in enumerate(fqdns) if f in known_fqdns]
    if not known_idxs:
        known_idxs = [0]
    centroid = np.asarray(mat[known_idxs].mean(axis=0))
    sims = cosine_similarity(mat, centroid).ravel()
    return {fqdns[i]: round(float(sims[i]), 4) for i in range(len(fqdns))}
