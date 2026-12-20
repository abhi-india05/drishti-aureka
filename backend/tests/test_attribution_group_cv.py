from drishti.engines.attribution import AttributionModel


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
    """Locks the benchmark construction so environment/stream drift fails explicitly.

    The golden values below were verified identical across scikit-learn 1.1.3-1.7.2,
    numpy 1.23.5-2.4.3, scipy 1.11.4-1.17.1, Python 3.11/3.13, Windows host and the
    Linux Docker container. If a future environment changes any of these values, the
    dataset/split/RNG source must be investigated rather than accepting a silent drift.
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
    assert first["f1"] == 0.9286
    assert first["precision"] == 1.0
    assert first["recall"] == 0.8667
    assert first["ece"] == 0.0961
    assert first["confusion_matrix"] == {"tn": 50, "fp": 0, "fn": 8, "tp": 52}
    assert [fold["test_groups"] for fold in first["fold_metrics"]] == [
        [0, 1, 7],
        [4, 8, 9],
        [5, 10, 11],
        [2, 3, 13],
        [6, 12, 14],
    ]
    # Repeated executions must be bit-identical.
    for key in (
        "dataset_version", "f1", "ece", "precision", "recall",
        "confusion_matrix", "fold_metrics", "reliability_bins",
    ):
        assert second[key] == first[key], f"{key} drifted between repeated runs"
