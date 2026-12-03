"""AI/ML engine unit tests and labelled benchmark evaluation (Precision, Recall, F1, FPR)."""

from pathlib import Path
from app.ml.anomaly_engine import WearableAnomalyEngine
from app.ml.feature_extractor import FEATURE_NAMES, extract_feature_matrix
from app.services.parser_service import extract_raw_records, normalize_records

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "sample_datasets"


def test_ml_engine_all_algorithms_and_labelled_evaluation(tmp_path):
    raw_bytes = (SAMPLES_DIR / "wearable_labelled_eval.csv").read_bytes()
    raw_records, cols = extract_raw_records("wearable_labelled_eval.csv", raw_bytes)
    events, _ = normalize_records(raw_records, cols)

    X, df = extract_feature_matrix(events)
    assert X.shape == (len(events), len(FEATURE_NAMES))
    assert list(df.columns) == FEATURE_NAMES

    engine = WearableAnomalyEngine(bundle_path=tmp_path / "test_bundle.joblib")
    scored, metrics = engine.score_events(
        events,
        sensitivity_threshold=0.52,
        retrain_unsupervised_on_batch=True,
    )

    assert len(scored) == len(events)
    assert engine.autoencoder is not None  # >= 40 samples activates Autoencoder
    sample_algos = scored[0]["algorithm_scores"]
    for required_algo in (
        "Isolation Forest",
        "Local Outlier Factor",
        "Random Forest",
        "Statistical Anomaly",
        "Autoencoder",
    ):
        assert required_algo in sample_algos

    # Check explainable phrasing never states definitive cyberattack certainty
    suspicious_items = [s for s in scored if s["is_suspicious"]]
    assert len(suspicious_items) >= 8
    for item in suspicious_items:
        assert "requiring investigation" in item["reason_for_detection"].lower()
        assert "definitely a cyberattack" not in item["reason_for_detection"].lower()

    assert metrics is not None
    assert metrics["precision"] >= 0.80
    assert metrics["recall"] >= 0.80
    assert metrics["f1_score"] >= 0.80
    assert metrics["false_positive_rate"] <= 0.15
