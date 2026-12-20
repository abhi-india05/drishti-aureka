from drishti.engines.attribution import (
    AttributionModel,
    deterministic_stratified_group_folds,
)


def test_attribution_uses_grouped_cross_validation():
    positives = [
        [1, 1, 1, 1, 1, 1, 1, 0.85],
        [1, 1, 1, 0, 1, 0, 1, 0.65],
        [0, 1, 1, 0, 1, 0, 1, 0.45],
        [0, 0, 1, 0, 0, 0, 1, 0.20],
    ]
    metrics = AttributionModel().fit_synthetic_and_evaluate(positives)
    assert metrics["cv_strategy"] == "StratifiedGroupKFold"
    assert metrics["cv_groups"] == len(positives) + 5
    assert metrics["sample_counts"] == {
        "total": 44,
        "positive": 24,
        "negative": 20,
    }
    assert sum(fold["test_samples"] for fold in metrics["fold_metrics"]) == 44


def test_balanced_attribution_meets_lab_cv_targets():
    lab_positive_features = [
        [0, 0, 1, 0, 1, 0, 1, 0.2968],
        [1, 1, 1, 0, 1, 0, 1, 0.5393],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [0, 0, 1, 0, 0, 0, 1, 0.4696],
        [1, 1, 1, 1, 1, 1, 1, 0.5463],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.5899],
        [0, 0, 1, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.4874],
        [1, 1, 1, 1, 1, 0, 1, 0.6548],
    ]

    metrics = AttributionModel().fit_synthetic_and_evaluate(lab_positive_features)

    assert metrics["class_weight"] == "balanced"
    assert metrics["f1"] >= 0.90
    assert metrics["ece"] <= 0.10
    assert metrics["sample_counts"] == {
        "total": 110,
        "positive": 60,
        "negative": 50,
    }
    assert metrics["confusion_matrix"]["fp"] == 0
    assert len(metrics["fold_metrics"]) == 5


def test_lab_benchmark_is_deterministic_with_golden_dataset_and_folds():
    """Locks the deterministic benchmark protocol owned by Drishti.

    HISTORY / CORRECTION (2026-12-20): the previous golden values (F1 0.9286,
    ECE 0.0961, folds [0,1,7] / [4,8,9] / [5,10,11] / [2,3,13] / [6,12,14])
    depended on scikit-learn < 1.8.0's StratifiedGroupKFold, whose shuffle branch
    permuted the class-count rows without remapping `groups_inv`. That produced
    non-stratified folds (two folds with zero negative samples). scikit-learn
    1.8.0 fixed the shuffle; on the corrected, properly stratified folds the same
    deterministic dataset/model produce F1 0.9381 and ECE 0.1512.

    Drishti now owns the fold assignment (`deterministic_stratified_group_folds`)
    so these values are identical for every supported scikit-learn version. The
    golden ECE value 0.1512 is above the PRD M11 threshold (<= 0.10); that
    acceptance failure is surfaced honestly by
    `test_balanced_attribution_meets_lab_cv_targets` and is NOT masked here.
    """
    lab_positive_features = [
        [0, 0, 1, 0, 1, 0, 1, 0.2968],
        [1, 1, 1, 0, 1, 0, 1, 0.5393],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [0, 0, 1, 0, 0, 0, 1, 0.4696],
        [1, 1, 1, 1, 1, 1, 1, 0.5463],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.5899],
        [0, 0, 1, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.4874],
        [1, 1, 1, 1, 1, 0, 1, 0.6548],
    ]
    first = AttributionModel().fit_synthetic_and_evaluate(lab_positive_features)
    second = AttributionModel().fit_synthetic_and_evaluate(lab_positive_features)

    assert first["dataset_version"] == "ds-84b21e6d2a7f84d8"
    assert first["cv_strategy"] == "StratifiedGroupKFold"
    assert first["cv_implementation"] == "drishti_deterministic_stratified_group_kfold_v1"
    assert first["cv_groups"] == 15
    assert first["sample_counts"] == {"total": 110, "positive": 60, "negative": 50}
    assert first["f1"] == 0.9381
    assert first["precision"] == 1.0
    assert first["recall"] == 0.8833
    assert first["ece"] == 0.1512
    assert first["confusion_matrix"] == {"tn": 50, "fp": 0, "fn": 7, "tp": 53}
    assert [fold["test_groups"] for fold in first["fold_metrics"]] == [
        [1, 9, 11],
        [4, 5, 14],
        [7, 8, 10],
        [0, 3, 13],
        [2, 6, 12],
    ]
    # Repeated executions must be bit-identical.
    for key in (
        "dataset_version", "f1", "ece", "precision", "recall",
        "confusion_matrix", "fold_metrics", "reliability_bins",
    ):
        assert second[key] == first[key], f"{key} drifted between repeated runs"


LAB_POSITIVE_FEATURES = [
    [0, 0, 1, 0, 1, 0, 1, 0.2968],
    [1, 1, 1, 0, 1, 0, 1, 0.5393],
    [0, 0, 0, 0, 0, 0, 1, 0.4599],
    [0, 0, 1, 0, 0, 0, 1, 0.4696],
    [1, 1, 1, 1, 1, 1, 1, 0.5463],
    [0, 0, 0, 0, 0, 0, 1, 0.4599],
    [1, 1, 1, 0, 1, 0, 1, 0.5899],
    [0, 0, 1, 0, 0, 0, 1, 0.4599],
    [1, 1, 1, 0, 1, 0, 1, 0.4874],
    [1, 1, 1, 1, 1, 0, 1, 0.6548],
]


def test_lab_benchmark_group_and_fold_invariants():
    """Dataset identity, group isolation, fold coverage and metric arithmetic."""
    metrics = AttributionModel().fit_synthetic_and_evaluate(LAB_POSITIVE_FEATURES)

    # Dataset identity & composition (10 positive seed groups x 6 rows + 5 decoy groups x 10 rows)
    assert metrics["dataset_version"] == "ds-84b21e6d2a7f84d8"
    assert metrics["sample_counts"] == {"total": 110, "positive": 60, "negative": 50}
    assert metrics["cv_groups"] == 15
    folds = metrics["fold_metrics"]
    assert len(folds) == 5

    # Fold purity: every group appears in exactly one test fold; test sets cover all groups
    all_test_groups = [g for f in folds for g in f["test_groups"]]
    assert len(all_test_groups) == len(set(all_test_groups)) == 15
    assert set(all_test_groups) == set(range(15))
    for f in folds:
        assert f["test_groups"] == sorted(f["test_groups"])
        # 5 evenly balanced folds: 12 positives + 10 negatives each
        assert f["test_positive_samples"] == 12
        assert f["test_negative_samples"] == 10
        assert f["test_samples"] == 22
        assert f["train_samples"] == 88
        cm = f["confusion_matrix"]
        assert cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"] == f["test_samples"]
    assert sum(f["test_samples"] for f in folds) == 110
    assert sum(f["train_samples"] for f in folds) == 5 * 88

    # Aggregate confusion matrix must equal the sum of fold confusion matrices
    agg = {k: sum(f["confusion_matrix"][k] for f in folds) for k in ("tn", "fp", "fn", "tp")}
    assert metrics["confusion_matrix"] == agg

    # F1 recomputed from the aggregate confusion matrix
    cm = metrics["confusion_matrix"]
    precision = cm["tp"] / max(1, cm["tp"] + cm["fp"])
    recall = cm["tp"] / max(1, cm["tp"] + cm["fn"])
    f1 = 2 * precision * recall / max(1e-9, precision + recall)
    assert metrics["precision"] == round(precision, 4)
    assert metrics["recall"] == round(recall, 4)
    assert metrics["f1"] == round(f1, 4)

    # ECE recomputed from the reliability bins (rounded bin values -> small tolerance)
    bins = metrics["reliability_bins"]
    assert sum(b["count"] for b in bins) == 110
    ece_from_bins = sum(
        b["count"] / 110.0 * abs(b["accuracy"] - b["confidence"]) for b in bins
    )
    assert abs(ece_from_bins - metrics["ece"]) <= 0.001


def test_deterministic_group_folds_are_group_pure_and_seeded():
    y = [1] * 12 + [0] * 10
    groups = [0] * 6 + [1] * 6 + [2] * 5 + [3] * 5
    first = deterministic_stratified_group_folds(y, groups, n_splits=4, seed=42)
    second = deterministic_stratified_group_folds(y, groups, n_splits=4, seed=42)
    assert len(first) == 4
    assert [t.tolist() for _, t in first] == [t.tolist() for _, t in second]
    seen = []
    for train_idx, test_idx in first:
        train_groups = {groups[i] for i in train_idx}
        test_groups = {groups[i] for i in test_idx}
        assert train_groups.isdisjoint(test_groups)  # no group spans train/test
        seen.extend(test_groups)
    assert sorted(seen) == [0, 1, 2, 3]  # every group held out exactly once
