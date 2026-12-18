#!/usr/bin/env python3
"""
Model handling for ThreatTrace ML Service
Isolation Forest anomaly detection with per-entity z-score baselines for explanations.
"""

import os
import joblib
import numpy as np
from typing import Dict, List, Any, Optional
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

MODEL_PATH = "model/isolation_forest.joblib"
SCALER_PATH = "model/scaler.joblib"
BASELINES_PATH = "model/baselines.joblib"

class ThreatTraceModel:
    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.baselines: Dict[str, Dict[str, Dict[str, float]]] = {}  # entity -> feature -> {mean, std}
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

    def train(self, X_train: np.ndarray, entity_windows: List[Dict[str, Any]]) -> None:
        """Train the Isolation Forest model and compute per-entity baselines."""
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

        # Compute per-entity z-score baselines for explanations
        # Group benign windows by entity
        entity_features = {}
        for row in entity_windows:
            if row.get("isAttack", False):
                continue
            entity = row["entity"]
            if entity not in entity_features:
                entity_features[entity] = {name: [] for name in self.feature_names}
            for name in self.feature_names:
                entity_features[entity][name].append(row["features"][name])

        # Calculate mean and std per entity per feature
        for entity, features in entity_features.items():
            self.baselines[entity] = {}
            for name, values in features.items():
                if len(values) > 1:
                    self.baselines[entity][name] = {
                        "mean": float(np.mean(values)),
                        "std": float(np.std(values)) if np.std(values) > 0 else 1.0
                    }
                else:
                    self.baselines[entity][name] = {
                        "mean": float(values[0]) if values else 0.0,
                        "std": 1.0
                    }

        self.is_loaded = True
        print(f"Model trained on {len(X_train)} benign samples")
        print(f"Baselines computed for {len(self.baselines)} entities")

    def save(self, model_dir: str = "model") -> None:
        """Save model, scaler, and baselines to disk."""
        os.makedirs(model_dir, exist_ok=True)
        joblib.dump(self.model, os.path.join(model_dir, "isolation_forest.joblib"))
        joblib.dump(self.scaler, os.path.join(model_dir, "scaler.joblib"))
        joblib.dump(self.baselines, os.path.join(model_dir, "baselines.joblib"))
        print(f"Model saved to {model_dir}/")

    def load(self, model_dir: str = "model") -> bool:
        """Load model, scaler, and baselines from disk."""
        try:
            self.model = joblib.load(os.path.join(model_dir, "isolation_forest.joblib"))
            self.scaler = joblib.load(os.path.join(model_dir, "scaler.joblib"))
            self.baselines = joblib.load(os.path.join(model_dir, "baselines.joblib"))
            self.is_loaded = True
            print(f"Model loaded from {model_dir}/")
            return True
        except Exception as e:
            print(f"Failed to load model: {e}")
            self.is_loaded = False
            return False

    def score(self, features: Dict[str, float], entity: str) -> Dict[str, Any]:
        """
        Score a single entity-window.
        Returns anomaly score (0-1) and top contributing features.
        """
        if not self.is_loaded or self.model is None or self.scaler is None:
            raise RuntimeError("Model not loaded")

        # Build feature vector
        X = np.array([[features[name] for name in self.feature_names]])
        X_scaled = self.scaler.transform(X)

        # Get anomaly score (Isolation Forest returns -1 for anomaly, 1 for normal)
        # Convert to 0-1 scale where higher = more anomalous
        raw_score = self.model.decision_function(X_scaled)[0]
        # decision_function: higher = more normal, lower = more anomalous
        # Convert to 0-1 anomaly score
        anomaly_score = 1.0 / (1.0 + np.exp(raw_score))  # Sigmoid transformation

        # Get top contributing features using z-score against entity baseline
        top_features = self._get_top_features(features, entity)

        return {
            "score": float(anomaly_score),
            "topFeatures": top_features
        }

    def _get_top_features(self, features: Dict[str, float], entity: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Get top-k features with highest z-score deviation from entity baseline."""
        if entity not in self.baselines:
            # Fallback to global baseline (mean=0, std=1 for all features after scaling)
            # Use unscaled features with a default baseline
            baseline = {name: {"mean": 0.0, "std": 1.0} for name in self.feature_names}
        else:
            baseline = self.baselines[entity]

        feature_scores = []
        for name in self.feature_names:
            observed = features[name]
            mean = baseline.get(name, {}).get("mean", 0.0)
            std = baseline.get(name, {}).get("std", 1.0)
            if std > 0:
                z_score = abs(observed - mean) / std
            else:
                z_score = 0.0
            feature_scores.append({
                "name": name,
                "observed": observed,
                "baseline": mean,
                "zScore": z_score
            })

        # Sort by z-score descending
        feature_scores.sort(key=lambda x: x["zScore"], reverse=True)
        return feature_scores[:top_k]

    def batch_score(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Score multiple entity-windows at once."""
        results = []
        for item in items:
            entity = item["entity"]
            window_start = item["windowStart"]
            features = item["features"]

            try:
                score_result = self.score(features, entity)
                results.append({
                    "entity": entity,
                    "windowStart": window_start,
                    "score": score_result["score"],
                    "topFeatures": score_result["topFeatures"]
                })
            except Exception as e:
                results.append({
                    "entity": entity,
                    "windowStart": window_start,
                    "score": 0.0,
                    "topFeatures": [],
                    "error": str(e)
                })
        return results


def create_model(contamination: float = 0.05) -> ThreatTraceModel:
    """Factory function to create a new model instance."""
    return ThreatTraceModel(contamination=contamination)


if __name__ == "__main__":
    # Quick test
    model = ThreatTraceModel()
    print("Model class created successfully")
    print(f"Feature names: {model.feature_names}")