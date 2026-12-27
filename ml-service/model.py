#!/usr/bin/env python3
"""
Model handling for ThreatTrace ML Service
Isolation Forest anomaly scoring with robust baselines for explanations.
"""

import os
import joblib
import numpy as np
from typing import Dict, List, Any, Optional
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# Floors for z-score calculation (per audit report) - order matches feature_names
FLOORS = {
    "failedLogins": 1.0,
    "successLogins": 1.0,
    "failedRatio": 0.25,
    "distinctHosts": 1.0,
    "distinctSrcIps": 1.0,
    "dbRowsTotal": 50.0,
    "web404Count": 1.0,
    "offHours": 1.0,
}

MODEL_PATH = "model/isolation_forest.joblib"
SCALER_PATH = "model/scaler.joblib"
BASELINES_PATH = "model/baselines.joblib"


class ThreatTraceModel:
    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.baselines: Dict[str, Dict[str, Dict[str, float]]] = {}  # entity -> feature -> {median, mad}
        self.global_baseline: Dict[str, Dict[str, float]] = {}  # feature -> {median, mad} for fallback
        self.feature_names = [
            "failedLogins",
            "successLogins",
            "failedRatio",
            "distinctHosts",
            "distinctSrcIps",
            "dbRowsTotal",
            "web404Count",
            "offHours"
        ]
        self.is_loaded = False

    def _compute_robust_stats(self, values: List[float]) -> Dict[str, float]:
        """Compute median and MAD (median absolute deviation) for robust baseline."""
        if not values:
            return {"median": 0.0, "mad": 0.0}
        arr = np.array(values)
        median = float(np.median(arr))
        mad = float(np.median(np.abs(arr - median)))
        return {"median": median, "mad": mad}

    def train(self, X_train: np.ndarray, entity_windows: List[Dict[str, Any]]) -> None:
        """Train the Isolation Forest model and compute per-entity robust baselines."""
        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_train)

        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=200,
            max_samples="auto",
            n_jobs=-1
        )
        self.model.fit(X_scaled)

        # Compute per-entity robust baselines (median + MAD) for benign windows
        entity_features = {}
        all_benign_features = {name: [] for name in self.feature_names}

        for row in entity_windows:
            if row.get("isAttack", False):
                continue
            entity = row["entity"]
            if entity not in entity_features:
                entity_features[entity] = {name: [] for name in self.feature_names}
            for name in self.feature_names:
                val = row["features"][name]
                entity_features[entity][name].append(val)
                all_benign_features[name].append(val)

        # Per-entity baselines
        for entity, features in entity_features.items():
            self.baselines[entity] = {}
            for name, values in features.items():
                stats = self._compute_robust_stats(values)
                floor = FLOORS.get(name, 1.0)
                self.baselines[entity][name] = {
                    "median": stats["median"],
                    "mad": max(stats["mad"], floor / 1.4826)  # MAD floor scaled
                }

        # Global fallback baselines (median of all benign)
        for name, values in all_benign_features.items():
            stats = self._compute_robust_stats(values)
            floor = FLOORS.get(name, 1.0)
            self.global_baseline[name] = {
                "median": stats["median"],
                "mad": max(stats["mad"], floor / 1.4826)
            }

        self.is_loaded = True
        print(f"Model trained on {len(X_train)} benign samples")
        print(f"Baselines computed for {len(self.baselines)} entities")
        for name in self.feature_names:
            g = self.global_baseline[name]
            print(f"  Global {name}: median={g['median']:.2f}, mad={g['mad']:.2f}")

    def save(self, model_dir: str = "model") -> None:
        """Save model, scaler, and baselines to disk."""
        os.makedirs(model_dir, exist_ok=True)
        joblib.dump(self.model, os.path.join(model_dir, "isolation_forest.joblib"))
        joblib.dump(self.scaler, os.path.join(model_dir, "scaler.joblib"))
        joblib.dump({"entity": self.baselines, "global": self.global_baseline},
                    os.path.join(model_dir, "baselines.joblib"))
        print(f"Model saved to {model_dir}/")

    def load(self, model_dir: str = "model") -> bool:
        """Load model, scaler, and baselines from disk."""
        try:
            self.model = joblib.load(os.path.join(model_dir, "isolation_forest.joblib"))
            self.scaler = joblib.load(os.path.join(model_dir, "scaler.joblib"))
            baselines_data = joblib.load(os.path.join(model_dir, "baselines.joblib"))
            self.baselines = baselines_data.get("entity", {})
            self.global_baseline = baselines_data.get("global", {})
            self.is_loaded = True
            print(f"Model loaded from {model_dir}/")
            print(f"Baselines for {len(self.baselines)} entities")
            return True
        except Exception as e:
            print(f"Failed to load model: {e}")
            self.is_loaded = False
            return False

    def _z_score(self, features: Dict[str, float], entity: str) -> float:
        """
        Compute max robust z-score across features.
        z = max(0, (observed - median) / max(1.4826 * MAD, floor))
        Returns max_z / 8 capped at 1.0
        """
        if entity in self.baselines:
            baseline = self.baselines[entity]
        else:
            baseline = self.global_baseline

        max_z = 0.0
        for name in self.feature_names:
            observed = features[name]
            b = baseline.get(name, {"median": 0.0, "mad": FLOORS.get(name, 1.0) / 1.4826})
            median = b["median"]
            mad = b["mad"]
            floor = FLOORS.get(name, 1.0)
            scale = max(1.4826 * mad, floor)
            if scale > 0:
                z = max(0.0, (observed - median) / scale)  # Only positive deviations
                if z > max_z:
                    max_z = z

        # Divide by 8 (num features), cap at 1.0
        return min(1.0, max_z / 8.0)

    def _normalize_isolation_forest_scores(self, raw_scores: np.ndarray) -> np.ndarray:
        """Normalize the fitted Isolation Forest's anomalous-side margin to [0, 1]."""
        if self.model is None or not hasattr(self.model, "offset_"):
            raise RuntimeError("Isolation Forest decision threshold is unavailable")

        offset = float(self.model.offset_)
        if not np.isfinite(offset) or offset <= -1.0 or offset >= 0.0:
            raise RuntimeError("Isolation Forest decision threshold is outside its score range")

        raw_scores = np.asarray(raw_scores, dtype=float)
        if not np.all(np.isfinite(raw_scores)):
            raise RuntimeError("Isolation Forest returned a non-finite score")

        # score_samples is in [-1, 0], and lower values are more anomalous.
        # The fitted offset is the model's contamination-derived decision boundary.
        return np.clip((offset - raw_scores) / (offset + 1.0), 0.0, 1.0)

    def score(self, features: Dict[str, float], entity: str) -> Dict[str, Any]:
        """
        Score a single entity-window using Isolation Forest inference.
        The normalized score is a threshold-relative anomaly index, not a probability.
        """
        if not self.is_loaded or self.model is None or self.scaler is None:
            raise RuntimeError("Model not loaded")

        X = np.array([[features[name] for name in self.feature_names]])
        X_scaled = self.scaler.transform(X)
        raw_score = float(self.model.score_samples(X_scaled)[0])
        score = float(self._normalize_isolation_forest_scores(np.array([raw_score]))[0])
        baseline_score = self._z_score(features, entity)

        # These baseline deviations are explanations, not Isolation Forest attributions.
        top_features = self._get_top_features(features, entity)

        return {
            "score": score,
            "rawScore": raw_score,
            "baselineScore": baseline_score,
            "topFeatures": top_features,
            "zScore": baseline_score,
            "scoringMethod": "ISOLATION_FOREST",
            "topFeaturesSource": "ROBUST_BASELINE"
        }

    def _get_top_features(self, features: Dict[str, float], entity: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Get top-k features with highest positive z-score deviation from baseline."""
        if entity in self.baselines:
            baseline = self.baselines[entity]
        else:
            baseline = self.global_baseline

        feature_scores = []
        for name in self.feature_names:
            observed = features[name]
            b = baseline.get(name, {"median": 0.0, "mad": FLOORS.get(name, 1.0) / 1.4826})
            median = b["median"]
            mad = b["mad"]
            floor = FLOORS.get(name, 1.0)
            scale = max(1.4826 * mad, floor)

            # Only include if observed > median (higher than normal)
            if observed > median and scale > 0:
                z_score = (observed - median) / scale
            else:
                z_score = 0.0

            feature_scores.append({
                "name": name,
                "observed": observed,
                "baseline": median,
                "zScore": z_score
            })

        # Sort by z-score descending
        feature_scores.sort(key=lambda x: x["zScore"], reverse=True)
        # Only return features with z > 0
        return [f for f in feature_scores[:top_k] if f["zScore"] > 0]

    def batch_score(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Score multiple entity-windows at once (vectorized)."""
        if not self.is_loaded or self.model is None or self.scaler is None:
            raise RuntimeError("Model not loaded")

        n = len(items)
        if n == 0:
            return []

        # Build feature matrix
        X = np.array([[item["features"][name] for name in self.feature_names] for item in items])
        X_scaled = self.scaler.transform(X)

        raw_scores = self.model.score_samples(X_scaled)
        scores = self._normalize_isolation_forest_scores(raw_scores)

        results = []
        for i, item in enumerate(items):
            entity = item["entity"]
            window_start = item["windowStart"]

            baseline_score = self._z_score(item["features"], entity)
            top_features = self._get_top_features(item["features"], entity)

            results.append({
                "entity": entity,
                "windowStart": window_start,
                "score": float(scores[i]),
                "rawScore": float(raw_scores[i]),
                "baselineScore": baseline_score,
                "topFeatures": top_features,
                "zScore": baseline_score,
                "scoringMethod": "ISOLATION_FOREST",
                "topFeaturesSource": "ROBUST_BASELINE"
            })

        return results


def create_model(contamination: float = 0.05) -> ThreatTraceModel:
    """Factory function to create a new model instance."""
    return ThreatTraceModel(contamination=contamination)


if __name__ == "__main__":
    model = ThreatTraceModel()
    print("Model class created successfully")
    print(f"Feature names: {model.feature_names}")