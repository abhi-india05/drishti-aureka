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
