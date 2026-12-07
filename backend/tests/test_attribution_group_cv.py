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
