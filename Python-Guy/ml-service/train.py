#!/usr/bin/env python3
"""
Training script for ThreatTrace ML Service
Trains Isolation Forest model on benign behavioral data from run.json.
"""

import os
import sys
import json
import numpy as np

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from features import prepare_training_data, extract_features_from_run_json
from model import ThreatTraceModel

def main():
    run_json_path = "../simulator/data/run.json"

    if not os.path.exists(run_json_path):
        print(f"ERROR: {run_json_path} not found. Run build_run.py first.")
        sys.exit(1)

    print(f"Loading training data from {run_json_path}...")

    # Prepare training data (benign windows only)
    X_train, feature_names, benign_rows = prepare_training_data(run_json_path)

    print(f"Training samples: {len(X_train)}")
    print(f"Features: {feature_names}")

    # Get all entity-windows for baseline computation
    all_rows = extract_features_from_run_json(run_json_path)

    # Train model
    print("\nTraining Isolation Forest model...")
    model = ThreatTraceModel(contamination=0.05, random_state=42)
    model.train(np.array(X_train), all_rows)

    # Save model
    print("\nSaving model...")
    model.save("model")

    # Quick validation: score a few attack windows
    print("\nValidation - scoring attack windows:")
    attack_rows = [r for r in all_rows if r["isAttack"]]
    for row in attack_rows[:5]:
        result = model.score(row["features"], row["entity"])
        print(f"  {row['entity']} @ {row['windowStart']} (stage={row['stage']}): score={result['score']:.4f}")
        for tf in result["topFeatures"]:
            print(f"    {tf['name']}: observed={tf['observed']:.1f}, baseline={tf['baseline']:.1f}, z={tf['zScore']:.2f}")

    # Score benign windows for comparison
    print("\nValidation - scoring benign windows (sample):")
    benign_sample = [r for r in all_rows if not r["isAttack"]][:5]
    for row in benign_sample:
        result = model.score(row["features"], row["entity"])
        print(f"  {row['entity']} @ {row['windowStart']}: score={result['score']:.4f}")

    print("\nTraining complete! Model saved to model/")

if __name__ == "__main__":
    main()