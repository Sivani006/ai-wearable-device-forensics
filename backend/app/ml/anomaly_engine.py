"""Multi-model AI/ML Anomaly Detection Engine for Wearable Device Forensics.

Implements:
1. Isolation Forest (unsupervised global anomaly detection)
2. Local Outlier Factor (unsupervised local density deviation)
3. Random Forest Classifier (supervised classification when labelled data is available)
4. Statistical Anomaly Detection (Z-score & MAD volume/timing/failure burst analysis)
5. Optional Neural Autoencoder (MLPRegressor bottleneck reconstruction error)
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import RobustScaler

from app.config import MODEL_STORE_DIR
from app.ml.evaluator import evaluate_predictions
from app.ml.feature_extractor import FEATURE_NAMES, extract_feature_matrix


MODEL_BUNDLE_PATH = MODEL_STORE_DIR / "wearforensics_bundle.joblib"


def _minmax_norm(values: np.ndarray) -> np.ndarray:
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return arr
    lo = float(np.min(arr))
    hi = float(np.max(arr))
    if hi - lo < 1e-9:
        return np.zeros_like(arr)
    return np.clip((arr - lo) / (hi - lo), 0.0, 1.0)


def _generate_synthetic_baseline(n_normal: int = 180, n_suspicious: int = 30) -> Tuple[np.ndarray, np.ndarray]:
    """Bootstrap initial Random Forest prior on realistic wearable telemetry distributions.

    Used ONLY when no user-uploaded labelled training data exists yet; replaced immediately
    when labelled training data is provided.
    """
    rng = np.random.default_rng(42)
    # Normal events: daytime hours, low/moderate volume, no auth/conn failures, known device
    normal = np.zeros((n_normal, len(FEATURE_NAMES)), dtype=float)
    hours = rng.uniform(7, 22, size=n_normal)
    normal[:, 0] = np.sin(2 * np.pi * hours / 24.0)
    normal[:, 1] = np.cos(2 * np.pi * hours / 24.0)
    normal[:, 2] = 0.0
    normal[:, 3] = rng.normal(7.2, 0.9, size=n_normal).clip(3.0, 10.5)
    normal[:, 4] = rng.normal(0.0, 0.6, size=n_normal).clip(-2.0, 1.8)
    normal[:, 5] = 0.0
    normal[:, 6] = 0.0
    normal[:, 7] = 0.0
    normal[:, 8] = 0.0
    normal[:, 9] = 0.0
    normal[:, 10] = rng.choice([0.0, 1.0], size=n_normal, p=[0.4, 0.6])
    normal[:, 11] = 0.0
    normal[:, 12] = rng.uniform(0.1, 0.75, size=n_normal)
    normal[:, 13] = rng.normal(4.5, 1.1, size=n_normal).clip(1.0, 8.0)
    normal[:, 14] = rng.choice([0.2, 0.4, 0.55, 0.7], size=n_normal)

    # Suspicious patterns: auth streaks, unexpected BLE, huge volume spikes, night activity, unknown devices
    susp = np.zeros((n_suspicious, len(FEATURE_NAMES)), dtype=float)
    for i in range(n_suspicious):
        pattern = i % 5
        h = rng.uniform(1, 4) if pattern in (0, 3) else rng.uniform(0, 23)
        susp[i, 0] = np.sin(2 * np.pi * h / 24.0)
        susp[i, 1] = np.cos(2 * np.pi * h / 24.0)
        susp[i, 2] = 1.0 if 1 <= int(h) <= 4 else 0.0
        susp[i, 3] = rng.uniform(12.5, 16.5) if pattern == 1 else rng.normal(8.0, 1.2)
        susp[i, 4] = rng.uniform(3.2, 7.5) if pattern == 1 else rng.normal(0.5, 1.0)
        susp[i, 5] = 1.0 if pattern == 0 else 0.0
        susp[i, 6] = 1.0 if pattern == 4 else 0.0
        susp[i, 7] = rng.integers(1, 8) if pattern == 0 else 0.0
        susp[i, 8] = rng.integers(1, 7) if pattern == 4 else 0.0
        susp[i, 9] = 1.0 if pattern == 2 else 0.0
        susp[i, 10] = 1.0 if pattern == 2 else 0.5
        susp[i, 11] = 1.0 if pattern == 3 else 0.0
        susp[i, 12] = rng.uniform(0.85, 0.99) if pattern in (2, 3) else rng.uniform(0.4, 0.9)
        susp[i, 13] = rng.uniform(0.4, 2.0)
        susp[i, 14] = 0.85 if pattern == 0 else (0.4 if pattern == 4 else 0.7)

    X = np.vstack([normal, susp])
    y = np.concatenate([np.zeros(n_normal, dtype=int), np.ones(n_suspicious, dtype=int)])
    return X, y


class WearableAnomalyEngine:
    """Orchestrates training, inference, explainability, and evaluation."""

    def __init__(self, bundle_path: Path = MODEL_BUNDLE_PATH):
        self.bundle_path = bundle_path
        self.scaler: Optional[RobustScaler] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.lof: Optional[LocalOutlierFactor] = None
        self.random_forest: Optional[RandomForestClassifier] = None
        self.autoencoder: Optional[MLPRegressor] = None
        self.ae_threshold: float = 1.0
        self.contamination: float = 0.12
        self.metadata: Dict[str, Any] = {
            "status": "INITIALIZED",
            "last_trained_at": None,
            "training_samples": 0,
            "autoencoder_enabled": False,
            "random_forest_source": "baseline_prior",
            "last_metrics": None,
            "feature_importances": {},
        }
        self._load_or_bootstrap()

    def _load_or_bootstrap(self) -> None:
        if self.bundle_path.exists():
            try:
                bundle = joblib.load(self.bundle_path)
                self.scaler = bundle["scaler"]
                self.iso_forest = bundle["iso_forest"]
                self.lof = bundle["lof"]
                self.random_forest = bundle["random_forest"]
                self.autoencoder = bundle.get("autoencoder")
                self.ae_threshold = bundle.get("ae_threshold", 1.0)
                self.contamination = bundle.get("contamination", 0.12)
                self.metadata = bundle.get("metadata", self.metadata)
                return
            except Exception:
                pass
        X_boot, y_boot = _generate_synthetic_baseline()
        self.train(X_boot, y_boot, contamination=0.12, enable_autoencoder=True, source_tag="baseline_prior")

    def save(self) -> None:
        self.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "iso_forest": self.iso_forest,
                "lof": self.lof,
                "random_forest": self.random_forest,
                "autoencoder": self.autoencoder,
                "ae_threshold": self.ae_threshold,
                "contamination": self.contamination,
                "metadata": self.metadata,
            },
            self.bundle_path,
        )

    def train(
        self,
        X: np.ndarray,
        y: Optional[np.ndarray] = None,
        *,
        contamination: float = 0.12,
        enable_autoencoder: bool = True,
        source_tag: str = "dataset_training",
    ) -> Dict[str, Any]:
        """Fit Isolation Forest, LOF, optional Autoencoder, and Random Forest (if labels available)."""
        if X.shape[0] < 10:
            raise ValueError("At least 10 events are required to train anomaly detection models.")

        self.contamination = float(contamination)
        self.scaler = RobustScaler()
        X_scaled = self.scaler.fit_transform(X)

        self.iso_forest = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=42,
        )
        self.iso_forest.fit(X_scaled)

        n_neighbors = min(20, max(5, X_scaled.shape[0] // 4))
        self.lof = LocalOutlierFactor(
            n_neighbors=n_neighbors,
            contamination=self.contamination,
            novelty=True,
        )
        self.lof.fit(X_scaled)

        # Optional Autoencoder via symmetric MLP bottleneck when >= 40 samples exist
        # Train strictly on clean/normal subset so anomalous bursts are not memorized
        ae_active = False
        if enable_autoencoder and X_scaled.shape[0] >= 40:
            if y is not None and np.sum(y == 0) >= 25:
                ae_input = X_scaled[y == 0]
            else:
                iso_raw_fit = -self.iso_forest.decision_function(X_scaled)
                cutoff = np.percentile(iso_raw_fit, 78)
                ae_input = X_scaled[iso_raw_fit <= cutoff]
            self.autoencoder = MLPRegressor(
                hidden_layer_sizes=(8, 4, 8),
                activation="tanh",
                solver="adam",
                alpha=0.05,
                max_iter=500,
                tol=1e-3,
                random_state=42,
            )
            self.autoencoder.fit(ae_input, ae_input)
            recon = self.autoencoder.predict(ae_input)
            mse = np.mean((ae_input - recon) ** 2, axis=1)
            self.ae_threshold = float(np.percentile(mse, 92)) + 1e-6
            ae_active = True
        else:
            self.autoencoder = None

        rf_metrics = None
        feature_importances: Dict[str, float] = {}
        rf_source = self.metadata.get("random_forest_source", "baseline_prior")

        if y is not None and len(set(y.tolist())) > 1 and X_scaled.shape[0] >= 20:
            X_tr, X_te, y_tr, y_te = train_test_split(
                X_scaled, y, test_size=0.25, random_state=42, stratify=y
            )
            self.random_forest = RandomForestClassifier(
                n_estimators=160,
                max_depth=10,
                class_weight="balanced",
                random_state=42,
            )
            self.random_forest.fit(X_tr, y_tr)
            probs = self.random_forest.predict_proba(X_te)[:, 1]
            preds = (probs >= 0.5).astype(int)
            rf_metrics = evaluate_predictions(y_te.tolist(), preds.tolist(), probs.tolist())
            # Refit on full labelled dataset after holdout evaluation
            self.random_forest.fit(X_scaled, y)
            rf_source = source_tag
        elif self.random_forest is None or rf_source == "baseline_prior":
            X_b, y_b = _generate_synthetic_baseline()
            X_b_scaled = self.scaler.transform(X_b)
            self.random_forest = RandomForestClassifier(
                n_estimators=140, max_depth=8, class_weight="balanced", random_state=42
            )
            self.random_forest.fit(X_b_scaled, y_b)
            rf_source = "baseline_prior"

        if self.random_forest is not None:
            feature_importances = {
                name: round(float(imp), 4)
                for name, imp in zip(FEATURE_NAMES, self.random_forest.feature_importances_)
            }

        self.metadata = {
            "status": "READY",
            "last_trained_at": datetime.now(timezone.utc).isoformat(),
            "training_samples": int(X.shape[0]),
            "contamination": self.contamination,
            "autoencoder_enabled": ae_active,
            "random_forest_source": rf_source,
            "last_metrics": rf_metrics,
            "feature_importances": dict(
                sorted(feature_importances.items(), key=lambda kv: kv[1], reverse=True)
            ),
        }
        self.save()
        return self.metadata

    def _statistical_scores(self, X: np.ndarray) -> np.ndarray:
        """Statistical Z-score + burst + timing anomaly score in [0, 1]."""
        scores = np.zeros(X.shape[0], dtype=float)
        for i in range(X.shape[0]):
            is_night = X[i, 2]
            vol_z = max(0.0, X[i, 4])
            auth_fail = X[i, 5]
            conn_fail = X[i, 6]
            auth_streak = X[i, 7]
            conn_streak = X[i, 8]
            unexp_bt = X[i, 9]
            unknown_dev = X[i, 11]
            rarity = X[i, 12]

            raw = (
                0.28 * min(vol_z / 4.0, 1.0)
                + 0.28 * min(auth_streak / 2.0, 1.0)
                + 0.24 * min(conn_streak / 2.0, 1.0)
                + 0.18 * unexp_bt
                + 0.14 * unknown_dev
                + 0.12 * is_night
                + 0.10 * auth_fail
                + 0.10 * conn_fail
                + 0.06 * max(0.0, rarity - 0.85) * 4.0
            )
            scores[i] = float(np.clip(raw, 0.0, 1.0))
        return scores

    def _explain_event(
        self,
        ev: Dict[str, Any],
        feat_row: np.ndarray,
        algo_scores: Dict[str, float],
        ensemble_score: float,
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """Generate explainable forensic justification without claiming certainty of attack."""
        reasons: List[str] = []
        contributions: List[Dict[str, Any]] = []

        if feat_row[7] >= 2 or feat_row[5] > 0.5:
            streak = int(feat_row[7])
            msg = (
                f"Repeated authentication failures detected (streak={streak})"
                if streak >= 2
                else "Failed authentication attempt observed"
            )
            reasons.append(msg)
            contributions.append({"factor": "Authentication Failures", "impact": round(min(1.0, 0.4 + 0.15 * streak), 2)})

        if feat_row[4] >= 2.0 or float(ev.get("data_volume_bytes") or 0.0) > 100_000:
            mb = float(ev.get("data_volume_bytes") or 0.0) / (1024 * 1024)
            reasons.append(f"Unusual data transfer volume ({mb:.2f} MB, z-score={feat_row[4]:.2f})")
            contributions.append({"factor": "Data Transfer Volume", "impact": round(min(1.0, feat_row[4] / 5.0), 2)})

        if feat_row[9] > 0.5:
            reasons.append(
                f"Unexpected Bluetooth activity ({ev.get('bluetooth_event') or 'UNEXPECTED_BLE'})"
            )
            contributions.append({"factor": "Bluetooth Anomaly", "impact": 0.85})

        if feat_row[11] > 0.5 or feat_row[12] >= 0.92:
            reasons.append(f"Unrecognized or rarely observed device identifier ({ev.get('device_id')})")
            contributions.append({"factor": "Device Novelty", "impact": 0.78})

        if feat_row[8] >= 2 or feat_row[6] > 0.5:
            c_streak = int(feat_row[8])
            reasons.append(f"Repeated connection failures (streak={max(1, c_streak)})")
            contributions.append({"factor": "Connection Stability", "impact": round(min(1.0, 0.35 + 0.15 * c_streak), 2)})

        if feat_row[2] > 0.5:
            ts = ev.get("event_timestamp")
            hour_str = ts.strftime("%H:%M UTC") if isinstance(ts, datetime) else "early morning"
            reasons.append(f"Activity at unusual off-peak time ({hour_str})")
            contributions.append({"factor": "Unusual Timing", "impact": 0.55})

        if not reasons:
            top_algo = max(algo_scores.items(), key=lambda kv: kv[1])[0]
            reasons.append(
                f"Multivariate behavioral deviation flagged by {top_algo} (score={ensemble_score:.2f})"
            )
            contributions.append({"factor": f"{top_algo} Multivariate Deviation", "impact": round(ensemble_score, 2)})

        explanation_text = (
            "Suspicious activity requiring investigation: " + "; ".join(reasons) + "."
        )
        contributions.sort(key=lambda c: c["impact"], reverse=True)
        return explanation_text, contributions[:5]

    def score_events(
        self,
        events: List[Dict[str, Any]],
        *,
        sensitivity_threshold: float = 0.52,
        retrain_unsupervised_on_batch: bool = True,
    ) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Run all ML models on normalized events and return enriched forensic results + eval metrics."""
        if not events:
            return [], None

        X, _ = extract_feature_matrix(events)

        # Fit batch unsupervised models when batch has enough context (>= 15 events),
        # otherwise use persisted scaler/models for single/small live streaming events!
        if retrain_unsupervised_on_batch and X.shape[0] >= 15:
            y_labels = [e.get("label") for e in events]
            has_full_labels = all(lbl in (0, 1) for lbl in y_labels) and len(set(y_labels)) > 1
            y_arr = np.asarray(y_labels, dtype=int) if has_full_labels else None
            self.train(
                X,
                y_arr,
                contamination=self.contamination,
                enable_autoencoder=True,
                source_tag="batch_labelled" if has_full_labels else "batch_unsupervised",
            )

        X_scaled = self.scaler.transform(X)

        # 1. Isolation Forest (decision_function: negative => more anomalous)
        iso_raw = -self.iso_forest.decision_function(X_scaled)
        iso_scores = _minmax_norm(iso_raw) if X.shape[0] > 3 else np.clip(0.5 + iso_raw, 0.0, 1.0)

        # 2. Local Outlier Factor
        lof_raw = -self.lof.decision_function(X_scaled)
        lof_scores = _minmax_norm(lof_raw) if X.shape[0] > 3 else np.clip(0.5 + lof_raw * 0.25, 0.0, 1.0)

        # 3. Random Forest probability of suspicious class
        rf_scores = self.random_forest.predict_proba(X_scaled)[:, 1]

        # 4. Statistical Anomaly Detection
        stat_scores = self._statistical_scores(X)

        # 5. Optional Autoencoder reconstruction error
        if self.autoencoder is not None:
            recon = self.autoencoder.predict(X_scaled)
            mse = np.mean((X_scaled - recon) ** 2, axis=1)
            ae_scores = np.clip(mse / (self.ae_threshold * 1.5), 0.0, 1.0)
        else:
            ae_scores = np.zeros(X.shape[0], dtype=float)

        enriched: List[Dict[str, Any]] = []
        y_true_eval: List[int] = []
        y_pred_eval: List[int] = []
        y_prob_eval: List[float] = []

        for idx, ev in enumerate(events):
            s_iso = float(iso_scores[idx])
            s_lof = float(lof_scores[idx])
            s_rf = float(rf_scores[idx])
            s_stat = float(stat_scores[idx])
            s_ae = float(ae_scores[idx])

            if self.autoencoder is not None:
                ensemble = 0.25 * s_iso + 0.17 * s_lof + 0.28 * s_rf + 0.20 * s_stat + 0.10 * s_ae
                top_signals = sorted([s_iso, s_lof, s_rf, s_stat, s_ae], reverse=True)[:2]
            else:
                ensemble = 0.28 * s_iso + 0.18 * s_lof + 0.32 * s_rf + 0.22 * s_stat
                top_signals = sorted([s_iso, s_lof, s_rf, s_stat], reverse=True)[:2]

            # Fuse global ensemble with top-2 detector consensus so burst anomalies
            # flagged by RF/IF/Statistical aren't diluted by density-based LOF
            top2_mean = float(np.mean(top_signals))
            final_score = float(np.clip(0.50 * ensemble + 0.50 * top2_mean, 0.0, 1.0))

            algo_map = {
                "Isolation Forest": round(s_iso, 4),
                "Local Outlier Factor": round(s_lof, 4),
                "Random Forest": round(s_rf, 4),
                "Statistical Anomaly": round(s_stat, 4),
            }
            if self.autoencoder is not None:
                algo_map["Autoencoder"] = round(s_ae, 4)

            is_suspicious = final_score >= sensitivity_threshold or s_stat >= 0.65

            if not is_suspicious:
                severity = "Normal"
                reason = "Activity aligns with baseline wearable behavioral patterns."
                contributions = []
            else:
                if final_score >= 0.85:
                    severity = "Critical"
                elif final_score >= 0.72:
                    severity = "High"
                elif final_score >= 0.58:
                    severity = "Medium"
                else:
                    severity = "Low"
                reason, contributions = self._explain_event(ev, X[idx], algo_map, final_score)

            # Confidence increases with agreement among algorithms
            score_vals = list(algo_map.values())
            agreement = 1.0 - float(np.std(score_vals))
            confidence = float(np.clip(0.55 * final_score + 0.45 * agreement, 0.35, 0.99))

            primary_algo = max(algo_map.items(), key=lambda kv: kv[1])[0]

            if ev.get("label") in (0, 1):
                y_true_eval.append(int(ev["label"]))
                y_pred_eval.append(1 if is_suspicious else 0)
                y_prob_eval.append(final_score)

            enriched.append(
                {
                    **ev,
                    "is_suspicious": bool(is_suspicious),
                    "anomaly_score": round(final_score, 4),
                    "confidence": round(confidence, 4),
                    "severity": severity,
                    "detection_algorithm": f"Ensemble ({primary_algo} lead)",
                    "algorithm_scores": algo_map,
                    "reason_for_detection": reason,
                    "explainability": contributions,
                }
            )

        eval_metrics = None
        if len(y_true_eval) >= 5 and len(set(y_true_eval)) > 1:
            eval_metrics = evaluate_predictions(y_true_eval, y_pred_eval, y_prob_eval)
            self.metadata["last_metrics"] = eval_metrics
            self.save()

        return enriched, eval_metrics


# Global singleton engine
ml_engine = WearableAnomalyEngine()
