#!/usr/bin/env python3
"""
Training script for ThreatTrace ML Service
Trains Isolation Forest model on benign behavioral data from run.json.
Uses train/validation/test split for honest evaluation.
"""

import os
import sys
import json
import numpy as np

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from features import extract_features_from_run_json
from model import ThreatTraceModel


def main():
    run_json_path = "../simulator/data/run.json"

    if not os.path.exists(run_json_path):
        print(f"ERROR: {run_json_path} not found. Run build_run.py first.")
        sys.exit(1)

    print(f"Loading training data from {run_json_path}...")

    # Extract all features
    all_rows = extract_features_from_run_json(run_json_path)

    print(f"Total entity-windows: {len(all_rows)}")
    attack_rows = [r for r in all_rows if r["isAttack"]]
    benign_rows = [r for r in all_rows if not r["isAttack"]]
    print(f"Attack windows: {len(attack_rows)}")
    print(f"Benign windows: {len(benign_rows)}")

    # TRAIN/VALIDATION/TEST SPLIT: 60/20/20 temporal split
    benign_rows.sort(key=lambda x: x["windowStart"])
    n = len(benign_rows)
    train_end = int(n * 0.6)
    val_end = int(n * 0.8)
    train_rows = benign_rows[:train_end]
    val_rows = benign_rows[train_end:val_end]
    test_rows = benign_rows[val_end:]

    print(f"\nTrain benign windows: {len(train_rows)}")
    print(f"Validation benign windows: {len(val_rows)}")
    print(f"Test benign windows: {len(test_rows)}")

    # Build training feature matrix
    X_train = np.array([[row["features"][name] for name in
        ["failedLogins", "successLogins", "failedRatio", "distinctHosts",
         "distinctSrcIps", "dbRowsTotal", "web404Count", "offHours"]]
        for row in train_rows])

    # Train model on training benign only
    print("\nTraining model...")
    model = ThreatTraceModel(contamination=0.05, random_state=42)
    model.train(X_train, train_rows)

    # Save model
    print("\nSaving model...")
    model.save("model")

    # Evaluate on validation benign (hold-out during training)
    print("\nValidation on validation benign windows:")
    val_scores = []
    val_outliers = []
    for row in val_rows:
        result = model.score(row["features"], row["entity"])
        val_scores.append(result["score"])
        is_outlier = result["rawScore"] < model.model.offset_
        val_outliers.append(is_outlier)
        if is_outlier:
            print(f"  FALSE ALARM: {row['entity']} @ {row['windowStart']}: score={result['score']:.4f}")

    val_fp = sum(val_outliers)
    print(f"Validation IF outliers: {val_fp}/{len(val_rows)} ({val_fp/len(val_rows)*100:.1f}%)")
    print(f"Validation score range: {min(val_scores):.4f} - {max(val_scores):.4f}")

    # Evaluate on test benign (final hold-out)
    print("\nTest on test benign windows:")
    test_scores = []
    test_outliers = []
    for row in test_rows:
        result = model.score(row["features"], row["entity"])
        test_scores.append(result["score"])
        is_outlier = result["rawScore"] < model.model.offset_
        test_outliers.append(is_outlier)
        if is_outlier:
            print(f"  FALSE ALARM: {row['entity']} @ {row['windowStart']}: score={result['score']:.4f}")

    test_fp = sum(test_outliers)
    print(f"Test IF outliers: {test_fp}/{len(test_rows)} ({test_fp/len(test_rows)*100:.1f}%)")
    print(f"Test score range: {min(test_scores):.4f} - {max(test_scores):.4f}")

    # Evaluate on attack windows
    print("\nScoring attack windows:")
    attack_scores = []
    attack_detected = 0
    for row in attack_rows:
        result = model.score(row["features"], row["entity"])
        attack_scores.append(result["score"])
        is_outlier = result["rawScore"] < model.model.offset_
        attack_detected += int(is_outlier)
        detected = "DETECTED" if is_outlier else "MISSED"
        print(f"  {detected}: {row['entity']} @ {row['windowStart']} (stage={row['stage']}): score={result['score']:.4f}")
        for tf in result["topFeatures"]:
            print(f"    {tf['name']}: observed={tf['observed']:.1f}, baseline={tf['baseline']:.1f}, z={tf['zScore']:.2f}")

    print(f"\nAttack windows detected: {attack_detected}/{len(attack_rows)} ({attack_detected/len(attack_rows)*100:.1f}%)")
    print(f"Attack score range: {min(attack_scores):.4f} - {max(attack_scores):.4f}")

    # Score gap
    all_val_scores = val_scores + test_scores
    if all_val_scores and attack_scores:
        gap = min(attack_scores) - max(all_val_scores)
        print(f"\nScore gap (min attack - max benign): {gap:.4f}")

    # Sample some training benign for comparison
    print("\nSample training benign threshold-relative scores:")
    train_sample = np.random.choice(train_rows, size=min(5, len(train_rows)), replace=False)
    for row in train_sample:
        result = model.score(row["features"], row["entity"])
        print(f"  {row['entity']} @ {row['windowStart']}: score={result['score']:.4f}")

    print("\nTraining complete! Model saved to model/")

    # Summary metrics for README
    print("\n" + "="*60)
    print("SUMMARY METRICS (Hold-out Test Set)")
    print("="*60)
    print(f"Train benign windows: {len(train_rows)}")
    print(f"Validation benign windows: {len(val_rows)}")
    print(f"Test benign windows: {len(test_rows)}")
    print(f"Test benign IF outliers: {test_fp} ({test_fp/len(test_rows)*100:.1f}%)")
    print(f"Attack windows: {len(attack_rows)}")
    print(f"Attack windows detected: {attack_detected} ({attack_detected/len(attack_rows)*100:.1f}%)")
    print(f"Score gap: {min(attack_scores) - max(all_val_scores) if all_val_scores and attack_scores else 'N/A':.4f}")


if __name__ == "__main__":
    main()