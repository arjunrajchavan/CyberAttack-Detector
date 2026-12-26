#!/usr/bin/env python3
"""
Evaluation script for ThreatTrace ML Service
Computes precision, recall, and false positive rate on the attack scenario.
Uses test set for honest evaluation.
"""

import os
import sys
import json
import numpy as np
from typing import List, Dict, Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from features import extract_features_from_run_json
from model import ThreatTraceModel


def evaluate_model(run_json_path: str = "../simulator/data/run.json") -> Dict[str, Any]:
    """Evaluate the model on the attack scenario with test set."""

    # Load model
    model = ThreatTraceModel()
    if not model.load("model"):
        print("ERROR: Could not load model. Run train.py first.")
        sys.exit(1)

    # Extract all feature rows with ground truth
    print(f"Loading data from {run_json_path}...")
    all_rows = extract_features_from_run_json(run_json_path)

    # Separate attack and benign windows
    attack_rows = [r for r in all_rows if r["isAttack"]]
    benign_rows = [r for r in all_rows if not r["isAttack"]]

    print(f"Total windows: {len(all_rows)}")
    print(f"Attack windows: {len(attack_rows)}")
    print(f"Benign windows: {len(benign_rows)}")

    # Use the same 60/20/20 split as training
    benign_rows.sort(key=lambda x: x["windowStart"])
    n = len(benign_rows)
    test_start = int(n * 0.8)
    test_rows = benign_rows[test_start:]

    # Evaluate on test benign + attack windows
    eval_rows = test_rows + attack_rows

    print(f"\nTest evaluation: {len(test_rows)} benign + {len(attack_rows)} attack windows")
    print(f"Isolation Forest decision offset: {model.model.offset_:.6f}")

    # Score all evaluation windows
    print("\nScoring windows...")
    y_true = []
    y_pred = []
    scores = []

    for row in eval_rows:
        result = model.score(row["features"], row["entity"])
        score = result["score"]
        is_attack = row["isAttack"]

        y_true.append(1 if is_attack else 0)
        is_outlier = result["rawScore"] < model.model.offset_
        y_pred.append(1 if is_outlier else 0)
        scores.append(score)

        if is_attack or is_outlier:
            print(f"  {row['entity']} @ {row['windowStart']} (stage={row['stage']}): score={score:.4f}, pred={'OUTLIER' if is_outlier else 'INLIER'}, true={'ATTACK' if is_attack else 'BENIGN'} (baseline={result['baselineScore']:.4f})")

    # Compute metrics
    y_true = np.array(y_true)
    y_pred = np.array(y_pred)

    tp = np.sum((y_true == 1) & (y_pred == 1))
    fp = np.sum((y_true == 0) & (y_pred == 1))
    tn = np.sum((y_true == 0) & (y_pred == 0))
    fn = np.sum((y_true == 1) & (y_pred == 0))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    # Per-stage detection
    stage_results = {}
    for row in attack_rows:
        result = model.score(row["features"], row["entity"])
        stage = row["stage"]
        if stage not in stage_results:
            stage_results[stage] = {"detected": 0, "total": 0}
        stage_results[stage]["total"] += 1
        if result["rawScore"] < model.model.offset_:
            stage_results[stage]["detected"] += 1

    print("\n" + "="*60)
    print("EVALUATION RESULTS (Test Set)")
    print("="*60)
    print(f"Isolation Forest decision offset: {model.model.offset_:.6f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    print(f"Accuracy:  {accuracy:.4f}")
    print(f"FPR:       {fpr:.4f}")
    print(f"\nConfusion Matrix:")
    print(f"  TP={tp}  FP={fp}")
    print(f"  FN={fn}  TN={tn}")

    print("\nPer-Stage Detection:")
    for stage, res in sorted(stage_results.items()):
        rate = res["detected"] / res["total"] if res["total"] > 0 else 0
        print(f"  {stage}: {res['detected']}/{res['total']} ({rate:.1%})")

    # Count main attack stages detected
    main_stages = ["RECONNAISSANCE", "CREDENTIAL_ACCESS", "INITIAL_ACCESS",
                   "PRIVILEGE_ESCALATION", "LATERAL_MOVEMENT", "DISCOVERY", "EXFILTRATION"]
    detected_main = sum(1 for s in main_stages if stage_results.get(s, {}).get("detected", 0) > 0)
    print(f"\nMain attack stages detected: {detected_main}/7")

    # Score ranges
    val_scores = [s for i, s in enumerate(scores) if not y_true[i]]
    atk_scores = [s for i, s in enumerate(scores) if y_true[i]]
    if val_scores and atk_scores:
        print(f"\nBenign score range: {min(val_scores):.4f} - {max(val_scores):.4f}")
        print(f"Attack score range: {min(atk_scores):.4f} - {max(atk_scores):.4f}")
        print(f"Score gap (min attack - max benign): {min(atk_scores) - max(val_scores):.4f}")

    # Generate metrics table for README
    print("\n" + "="*60)
    print("README METRICS TABLE (Markdown)")
    print("="*60)
    print("| Metric | Value |")
    print("|--------|-------|")
    print(f"| Precision | {precision:.2%} |")
    print(f"| Recall | {recall:.2%} |")
    print(f"| F1 Score | {f1:.2%} |")
    print(f"| Accuracy | {accuracy:.2%} |")
    print(f"| False Positive Rate | {fpr:.2%} |")
    print(f"| Attack Stages Detected | {detected_main}/7 |")
    print()
    print("| Stage | Detected / Total | Rate |")
    print("|-------|------------------|------|")
    for stage in main_stages:
        res = stage_results.get(stage, {"detected": 0, "total": 0})
        rate = res["detected"] / res["total"] if res["total"] > 0 else 0
        print(f"| {stage} | {res['detected']}/{res['total']} | {rate:.0%} |")
    # Decoy
    res = stage_results.get("DECOY", {"detected": 0, "total": 0})
    rate = res["detected"] / res["total"] if res["total"] > 0 else 0
    print(f"| DECOY (msmith) | {res['detected']}/{res['total']} | {rate:.0%} |")

    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "fpr": fpr,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "stages_detected": detected_main,
        "stage_results": stage_results
    }


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-json", default="../simulator/data/run.json")
    args = ap.parse_args()

    evaluate_model(args.run_json)