import hashlib
import ipaddress
import json
import numpy as np
from sklearn.base import clone
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity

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

# PRD Section 4 documented acceptance criteria (M2 Attribution F1 >= 0.90, M11 Calibration ECE <= 0.10)
PRD_MIN_ATTRIBUTION_F1 = 0.90
PRD_MAX_CALIBRATION_ECE = 0.10
MAX_ALLOWED_F1_REGRESSION = 0.02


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


def evaluate_candidate_for_promotion(
    candidate_metrics: dict,
    baseline_metrics: dict | None = None,
    *,
    min_f1: float = PRD_MIN_ATTRIBUTION_F1,
    max_ece: float = PRD_MAX_CALIBRATION_ECE,
    max_f1_drop: float = MAX_ALLOWED_F1_REGRESSION,
) -> dict:
    """Evaluates candidate model metrics against PRD acceptance criteria and active baseline.
    Never promotes a candidate that fails M2 (F1), M11 (ECE), or regresses materially vs baseline.
    """
    cand_f1 = float(candidate_metrics.get("f1", 0.0))
    cand_ece = float(candidate_metrics.get("ece", 1.0))
    reasons: list[str] = []

    if cand_f1 < min_f1:
        reasons.append(f"Candidate F1 {cand_f1:.4f} is below PRD M2 threshold {min_f1:.2f}")
    if cand_ece > max_ece:
        reasons.append(f"Candidate ECE {cand_ece:.4f} exceeds PRD M11 threshold {max_ece:.2f}")

    base_f1 = None
    base_ece = None
    if baseline_metrics and "f1" in baseline_metrics:
        base_f1 = float(baseline_metrics["f1"])
        base_ece = float(baseline_metrics.get("ece", 1.0))
        if cand_f1 < base_f1 - max_f1_drop:
            reasons.append(
                f"Candidate F1 {cand_f1:.4f} regressed by more than {max_f1_drop:.2f} vs baseline {base_f1:.4f}"
            )

    promoted = len(reasons) == 0
    return {
        "promoted": promoted,
        "status": "promoted" if promoted else "rejected",
        "rejection_reason": "; ".join(reasons),
        "thresholds": {
            "min_f1": min_f1,
            "max_ece": max_ece,
            "max_f1_drop": max_f1_drop,
        },
        "comparison": {
            "candidate_f1": round(cand_f1, 4),
            "baseline_f1": round(base_f1, 4) if base_f1 is not None else None,
            "f1_delta": round(cand_f1 - base_f1, 4) if base_f1 is not None else None,
            "candidate_ece": round(cand_ece, 4),
            "baseline_ece": round(base_ece, 4) if base_ece is not None else None,
            "ece_delta": round(cand_ece - base_ece, 4) if base_ece is not None else None,
        },
    }


def _compute_dataset_version(base_pos: list[list[float]], dedup_feedback: list[dict]) -> str:
    canonical = json.dumps(
        {
            "base_pos": [[round(float(v), 4) for v in row] for row in base_pos],
            "feedback": [
                {
                    "id": fb.get("id"),
                    "entity_key": fb.get("entity_key"),
                    "label": fb.get("label"),
                    "features": [round(float(v), 4) for v in fb.get("features", [])],
                }
                for fb in sorted(dedup_feedback, key=lambda x: str(x.get("entity_key", "")))
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return f"ds-{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]}"


def _find_best_group_fold(y_counts_per_fold, y_cnt, group_y_counts, n_splits):
    """Greedily picks the fold whose addition best preserves class proportions.

    Deterministic tie-breaking (fewer samples in the fold wins) matches the
    corrected scikit-learn >= 1.8 stratified group k-fold heuristic.
    """
    best_fold = None
    min_eval = np.inf
    min_samples_in_fold = np.inf
    for i in range(n_splits):
        y_counts_per_fold[i] += group_y_counts
        std_per_class = np.std(y_counts_per_fold / y_cnt.reshape(1, -1), axis=0)
        y_counts_per_fold[i] -= group_y_counts
        fold_eval = float(np.mean(std_per_class))
        samples_in_fold = float(np.sum(y_counts_per_fold[i]))
        if fold_eval < min_eval or (
            np.isclose(fold_eval, min_eval) and samples_in_fold < min_samples_in_fold
        ):
            min_eval = fold_eval
            min_samples_in_fold = samples_in_fold
            best_fold = i
    return best_fold


def deterministic_stratified_group_folds(y, groups, n_splits: int, seed: int):
    """Version-independent stratified group k-fold split owned by Drishti.

    Whole groups are kept inside a single fold (no group leakage across train/test)
    and folds are greedily balanced by class proportion. Group ordering is permuted
    with a legacy MT19937 ``RandomState(seed)`` stream (whose stream is stable
    across NumPy releases) and groups are processed in descending class-distribution
    variance.

    This is implemented locally instead of delegating to scikit-learn's internal
    ``StratifiedGroupKFold`` because its shuffle implementation changed in
    scikit-learn 1.8.0 (groups_inv was previously not remapped after shuffling
    class-count rows), which silently changed fold membership and benchmark
    metrics between dependency versions. Owning the splitter keeps the benchmark
    protocol deterministic for every supported scikit-learn version.
    """
    y_arr = np.asarray(y)
    groups_arr = np.asarray(groups)
    _, y_inv, y_cnt = np.unique(y_arr, return_inverse=True, return_counts=True)
    _, groups_inv, groups_cnt = np.unique(groups_arr, return_inverse=True, return_counts=True)
    n_groups = len(groups_cnt)
    n_classes = len(y_cnt)
    if n_splits < 2:
        raise ValueError("n_splits must be at least 2.")
    if n_splits > n_groups:
        raise ValueError(f"n_splits={n_splits} cannot exceed number of groups={n_groups}.")

    y_counts_per_group = np.zeros((n_groups, n_classes))
    for class_idx, group_idx in zip(y_inv, groups_inv):
        y_counts_per_group[group_idx, class_idx] += 1

    rng = np.random.RandomState(seed)
    perm = np.arange(n_groups)
    rng.shuffle(perm)
    y_counts_per_group = y_counts_per_group[perm]
    inv_perm = np.empty_like(perm)
    inv_perm[perm] = np.arange(perm.size)
    groups_inv = inv_perm[groups_inv]

    sorted_groups_idx = np.argsort(-np.std(y_counts_per_group, axis=1), kind="stable")
    y_counts_per_fold = np.zeros((n_splits, n_classes))
    groups_per_fold = [set() for _ in range(n_splits)]
    for group_idx in sorted_groups_idx:
        group_y_counts = y_counts_per_group[group_idx]
        best_fold = _find_best_group_fold(y_counts_per_fold, y_cnt, group_y_counts, n_splits)
        y_counts_per_fold[best_fold] += group_y_counts
        groups_per_fold[best_fold].add(int(group_idx))

    splits = []
    for i in range(n_splits):
        test_mask = np.isin(groups_inv, np.fromiter(groups_per_fold[i], dtype=int))
        test_idx = np.flatnonzero(test_mask)
        train_idx = np.flatnonzero(~test_mask)
        splits.append((train_idx, test_idx))
    return splits


class AttributionModel:
    """Interpretable Logistic Regression attribution model trained deterministically on
    synthetic lab data plus validated, entity-isolated approved analyst feedback.
    """

    def __init__(self, threshold: float = 0.65, seed: int = 42, c_param: float = 1.5):
        self.threshold = threshold
        self.seed = seed
        self.c_param = c_param
        self.clf = LogisticRegression(
            C=c_param, max_iter=500, random_state=seed, class_weight="balanced"
        )
        self.cv_metrics: dict = {}

    def fit_synthetic_and_evaluate(
        self,
        positive_features: list[list[float]],
        feedback_samples: list[dict] | None = None,
        positive_keys: list[str] | None = None,
    ) -> dict:
        """Fits and cross-validates on synthetic positives, hard negative decoys
        and approved analyst feedback.

        ``positive_keys`` supplies the entity identity (e.g. FQDN) for each
        synthetic positive. When an analyst has labelled that same entity, the
        synthetic exemplar is superseded by the authoritative feedback row so a
        record is never trained with contradictory labels.
        """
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

        # Approved binary analyst feedback only (excludes pending_review, rejected_review, superseded, uncertain, malformed)
        base_synthetic_count = len(X_rows)
        used_feedback_ids: list[int] = []
        excluded_feedback_count = 0
        dedup_by_entity: dict[str, dict] = {}
        if feedback_samples:
            for fb in feedback_samples:
                if fb.get("status") != "approved":
                    excluded_feedback_count += 1
                    continue
                label_str = str(fb.get("label", "")).lower()
                feats = fb.get("features") or []
                if label_str not in ("confirmed", "rejected") or len(feats) != len(FEATURE_NAMES):
                    excluded_feedback_count += 1
                    continue
                try:
                    vec = [float(v) for v in feats]
                except (TypeError, ValueError):
                    excluded_feedback_count += 1
                    continue
                if any(not np.isfinite(v) or v < 0.0 or v > 1.0 for v in vec):
                    excluded_feedback_count += 1
                    continue
                key = str(fb.get("entity_key") or fb.get("id")).strip().lower()
                if key in dedup_by_entity:
                    excluded_feedback_count += 1
                dedup_by_entity[key] = {**fb, "features": vec}

            # Analyst-labelled entities supersede their synthetic positive
            # exemplars. Without this, a "rejected" decision would be trained
            # simultaneously as a positive (synthetic pool) and a negative
            # (feedback row), producing contradictory labels that corrupt
            # calibration and exaggerate the real class distribution.
            # Matching is by identity (entity key), never by feature value,
            # because distinct assets can legitimately share a feature vector.
            if positive_keys is not None and dedup_by_entity:
                labelled_keys = set(dedup_by_entity)
                superseded: set[int] = set()
                key_list = [str(k).strip().lower() for k in positive_keys]
                for base_idx in range(len(base_pos)):
                    if base_idx < len(key_list) and key_list[base_idx] in labelled_keys:
                        superseded.add(base_idx)
                if superseded:
                    keep_mask = []
                    for idx, group_id in enumerate(groups):
                        if y_rows[idx] == 1 and group_id in superseded:
                            keep_mask.append(False)
                            continue
                        keep_mask.append(True)
                    X_rows = [row for row, keep in zip(X_rows, keep_mask) if keep]
                    y_rows = [label for label, keep in zip(y_rows, keep_mask) if keep]
                    groups = [grp for grp, keep in zip(groups, keep_mask) if keep]

            fb_group_offset = negative_group_offset + len(decoy_templates)
            for fb_idx, fb in enumerate(dedup_by_entity.values()):
                y_val = 1 if str(fb["label"]).lower() == "confirmed" else 0
                X_rows.append(fb["features"])
                y_rows.append(y_val)
                groups.append(fb_group_offset + fb_idx)
                if fb.get("id") is not None:
                    used_feedback_ids.append(int(fb["id"]))

        used_feedback_rows = len(dedup_by_entity)
        dataset_version = _compute_dataset_version(base_pos, list(dedup_by_entity.values()))

        X = np.array(X_rows, dtype=float)
        y = np.array(y_rows, dtype=int)
        group_arr = np.asarray(groups)

        pos_group_count = len(set(group_arr[y == 1].tolist()))
        neg_group_count = len(set(group_arr[y == 0].tolist()))
        total_groups = len(set(groups))

        oof_probs = np.zeros(len(y), dtype=float)
        fold_metrics = []
        fold_f1 = []

        if pos_group_count >= 2 and neg_group_count >= 2:
            n_splits = min(5, total_groups)
            splits = deterministic_stratified_group_folds(y, group_arr, n_splits, self.seed)
            if any(len(np.unique(y[tr])) < 2 for tr, _ in splits):
                n_splits = min(pos_group_count, neg_group_count)
                splits = deterministic_stratified_group_folds(y, group_arr, n_splits, self.seed)

            for fold_index, (train_idx, test_idx) in enumerate(splits, start=1):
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
        else:
            self.clf.fit(X, y)
            oof_probs = self.clf.predict_proba(X)[:, 1]
            fold_f1 = [0.0]

        oof_preds = (oof_probs >= self.threshold).astype(int)
        tp = int(((oof_preds == 1) & (y == 1)).sum())
        fp = int(((oof_preds == 1) & (y == 0)).sum())
        fn = int(((oof_preds == 0) & (y == 1)).sum())
        tn = int(((oof_preds == 0) & (y == 0)).sum())
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = 2 * prec * rec / max(1e-9, prec + rec)

        ece = 0.0
        bins_data = []
        for b in range(10):
            lo, hi = b / 10.0, (b + 1) / 10.0
            in_bin = (oof_probs >= lo) & (oof_probs <= hi if b == 9 else oof_probs < hi)
            if in_bin.any():
                avg_conf = float(oof_probs[in_bin].mean())
                avg_acc = float(y[in_bin].mean())
                ece += (in_bin.sum() / len(y)) * abs(avg_acc - avg_conf)
                bins_data.append({
                    "bin": f"{lo:.1f}-{hi:.1f}",
                    "confidence": round(avg_conf, 3),
                    "accuracy": round(avg_acc, 3),
                    "count": int(in_bin.sum()),
                })

        self.clf.fit(X, y)
        self.cv_metrics = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "ece": round(float(ece), 4),
            "threshold": self.threshold,
            "cv_strategy": "StratifiedGroupKFold",
            "cv_implementation": "drishti_deterministic_stratified_group_kfold_v1",
            "cv_groups": total_groups,
            "class_weight": "balanced",
            "dataset_version": dataset_version,
            "training_params": {
                "model": "LogisticRegression",
                "C": self.c_param,
                "max_iter": 500,
                "class_weight": "balanced",
                "seed": self.seed,
                "threshold": self.threshold,
            },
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
            "training_provenance": {
                "dataset_version": dataset_version,
                "base_synthetic_count": base_synthetic_count,
                "feedback_row_count": used_feedback_rows,
                "excluded_feedback_count": excluded_feedback_count,
                "feedback_ids": used_feedback_ids,
                "approved_feedback_only": True,
                "leakage_prevention": "entity-isolated StratifiedGroupKFold groups",
            },
            "synthetic_disclosure": (
                "Trained and cross-validated on synthetic lab candidates + decoys with feature dropout"
                + (f" plus {used_feedback_rows} approved analyst feedback sample(s)." if used_feedback_rows else ".")
            ),
        }
        return self.cv_metrics

    def to_artifact_dict(self) -> dict:
        """Serialises fitted logistic parameters as plain JSON (never pickle)."""
        return {
            "format": "drishti_lr_json_v1",
            "feature_names": list(FEATURE_NAMES),
            "coef": [round(float(c), 8) for c in self.clf.coef_[0].tolist()],
            "intercept": round(float(self.clf.intercept_[0]), 8),
            "classes": [0, 1],
            "threshold": float(self.threshold),
            "class_weight": "balanced",
            "seed": int(self.seed),
            "C": float(self.c_param),
        }

    @classmethod
    def from_artifact_dict(cls, artifact: dict) -> "AttributionModel":
        """Reconstructs a fitted AttributionModel safely from validated JSON parameters."""
        if artifact.get("format") != "drishti_lr_json_v1":
            raise ValueError(f"Unsupported attribution artifact format: {artifact.get('format')!r}")
        if artifact.get("feature_names") != FEATURE_NAMES:
            raise ValueError("Attribution artifact feature_names mismatch.")
        coef = artifact.get("coef")
        if not isinstance(coef, list) or len(coef) != len(FEATURE_NAMES):
            raise ValueError("Attribution artifact coef length mismatch.")

        model = cls(
            threshold=float(artifact.get("threshold", 0.65)),
            seed=int(artifact.get("seed", 42)),
            c_param=float(artifact.get("C", 1.5)),
        )
        model.clf.classes_ = np.array([0, 1], dtype=int)
        model.clf.coef_ = np.array([[float(c) for c in coef]], dtype=float)
        model.clf.intercept_ = np.array([float(artifact["intercept"])], dtype=float)
        model.clf.n_features_in_ = len(FEATURE_NAMES)
        return model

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
