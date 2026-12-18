#!/usr/bin/env python3
"""
Feature Extraction for ThreatTrace ML Service
Computes the 8 behavioral features per entity per 1-hour window.
"""

import json
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from typing import Dict, List, Any

FEATURE_NAMES = [
    "failedLogins",
    "successLogins",
    "failedRatio",
    "distinctHosts",
    "distinctSrcIps",
    "dbRowsTotal",
    "web404Count",
    "offHours"
]

def parse_timestamp(line: str) -> datetime:
    """Extract and parse timestamp from a log line."""
    parts = line.split()
    if not parts:
        return datetime.min.replace(tzinfo=timezone.utc)

    source = parts[0]

    if source == "AUTH":
        ts_str = parts[1]
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))

    elif source == "WEB":
        for part in parts:
            if part.startswith("["):
                ts_str = part[1:]
                end_idx = ts_str.find("]")
                if end_idx > 0:
                    ts_str = ts_str[:end_idx]
                    return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return datetime.min.replace(tzinfo=timezone.utc)

    elif source in ("DATABASE", "ENDPOINT", "CLOUD"):
        ts_str = f"{parts[1]} {parts[2]}"
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

    return datetime.min.replace(tzinfo=timezone.utc)


def extract_entity_and_ip(line: str) -> tuple:
    """Extract entity (username or srcIp) and source IP from a log line."""
    parts = line.split()
    if not parts:
        return None, None

    source = parts[0]

    if source == "AUTH":
        # AUTH timestamp host sshd[pid]: Failed password for USER from IP port ...
        # AUTH timestamp host sshd[pid]: Accepted password for USER from IP port ...
        user = None
        ip = None
        for i, part in enumerate(parts):
            if part == "for" and i + 1 < len(parts):
                user = parts[i + 1]
            if part == "from" and i + 1 < len(parts):
                ip = parts[i + 1]
        return user, ip

    elif source == "WEB":
        # WEB IP - - [timestamp] "METHOD PATH HTTP/1.1" STATUS ...
        ip = parts[1]
        return ip, ip  # For web, entity is srcIp

    elif source == "DATABASE":
        # DATABASE timestamp DB_USER=user QUERY=... STATUS=... ROWS=...
        user = None
        for part in parts:
            if part.startswith("DB_USER="):
                user = part.split("=")[1]
        return user, None

    elif source == "ENDPOINT":
        # ENDPOINT timestamp HOST=host USER=user PROCESS=proc ACTION=...
        user = None
        host = None
        for part in parts:
            if part.startswith("USER="):
                user = part.split("=")[1]
            if part.startswith("HOST="):
                host = part.split("=")[1]
        return user, host

    elif source == "CLOUD":
        # CLOUD timestamp CLOUD_USER=user ACTION=... RESOURCE=... STATUS=...
        user = None
        for part in parts:
            if part.startswith("CLOUD_USER="):
                user = part.split("=")[1]
        return user, None

    return None, None


def parse_log_fields(line: str) -> dict:
    """Parse relevant fields from a log line."""
    parts = line.split()
    if not parts:
        return {}

    source = parts[0]
    result = {"source": source}

    if source == "AUTH":
        # Determine outcome
        if "Failed password" in line:
            result["outcome"] = "FAILED"
        elif "Accepted password" in line:
            result["outcome"] = "SUCCESS"

    elif source == "WEB":
        # Extract status code
        for i, part in enumerate(parts):
            if part.isdigit() and len(part) == 3 and i > 5:  # status code position
                result["statusCode"] = int(part)
                break

    elif source == "DATABASE":
        # Extract rows count
        for part in parts:
            if part.startswith("ROWS="):
                result["rowsCount"] = int(part.split("=")[1])
                break

    elif source == "ENDPOINT":
        # Extract host, process, action
        for part in parts:
            if part.startswith("HOST="):
                result["host"] = part.split("=")[1]
            elif part.startswith("PROCESS="):
                result["process"] = part.split("=")[1]
            elif part.startswith("ACTION="):
                result["action"] = part.split("=")[1]

    elif source == "CLOUD":
        # Extract action, resource
        for part in parts:
            if part.startswith("ACTION="):
                result["action"] = part.split("=")[1]
            elif part.startswith("RESOURCE="):
                result["resource"] = part.split("=")[1]

    return result


def compute_features_for_window(window_logs: List[str], window_start: datetime) -> Dict[str, float]:
    """Compute the 8 features for a single entity's 1-hour window."""
    features = {name: 0.0 for name in FEATURE_NAMES}

    # Off-hours: 1 if hour < 6 or hour >= 22 (UTC)
    hour = window_start.hour
    features["offHours"] = 1.0 if hour < 6 or hour >= 22 else 0.0

    distinct_hosts = set()
    distinct_src_ips = set()
    db_rows_total = 0
    web_404_count = 0

    for line in window_logs:
        entity, src_ip = extract_entity_and_ip(line)
        fields = parse_log_fields(line)

        if entity:
            distinct_src_ips.add(src_ip) if src_ip else None

        if fields.get("source") == "AUTH":
            if fields.get("outcome") == "FAILED":
                features["failedLogins"] += 1
            elif fields.get("outcome") == "SUCCESS":
                features["successLogins"] += 1

        elif fields.get("source") == "WEB":
            if fields.get("statusCode") == 404:
                web_404_count += 1

        elif fields.get("source") == "ENDPOINT":
            host = fields.get("host")
            if host:
                distinct_hosts.add(host)

        elif fields.get("source") == "DATABASE":
            rows = fields.get("rowsCount")
            if rows:
                db_rows_total += rows

    features["distinctHosts"] = float(len(distinct_hosts))
    features["distinctSrcIps"] = float(len(distinct_src_ips))
    features["dbRowsTotal"] = float(db_rows_total)
    features["web404Count"] = float(web_404_count)

    # Failed ratio
    total_logins = features["failedLogins"] + features["successLogins"]
    if total_logins > 0:
        features["failedRatio"] = features["failedLogins"] / total_logins
    else:
        features["failedRatio"] = 0.0

    return features


def extract_features_from_run_json(run_json_path: str) -> List[Dict[str, Any]]:
    """
    Extract feature vectors from run.json ground truth file.
    Returns list of {entity, windowStart, features, isAttack, stage}
    """
    # First, parse all logs and group by entity and 1-hour window
    entity_windows = defaultdict(lambda: defaultdict(list))  # entity -> window_start -> [lines]

    with open(run_json_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            record = json.loads(line)
            log_line = record["line"]
            ts = parse_timestamp(log_line)
            if ts == datetime.min:
                continue

            # Floor to 1-hour window
            window_start = ts.replace(minute=0, second=0, microsecond=0)

            entity, _ = extract_entity_and_ip(log_line)
            if entity:
                entity_windows[entity][window_start].append(log_line)

    # Compute features for each entity-window
    feature_rows = []
    for entity, windows in entity_windows.items():
        for window_start, logs in windows.items():
            features = compute_features_for_window(logs, window_start)

            # Determine if this window contains attack activity
            is_attack = any(
                json.loads(line)["isAttack"]
                for line in open(run_json_path, "r", encoding="utf-8")
                if json.loads(line).get("entity") == entity and
                parse_timestamp(json.loads(line)["line"]) >= window_start and
                parse_timestamp(json.loads(line)["line"]) < window_start + timedelta(hours=1)
            )

            # Get stage if attack
            stage = "BENIGN"
            for line in open(run_json_path, "r", encoding="utf-8"):
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("entity") == entity:
                    ts = parse_timestamp(record["line"])
                    if ts >= window_start and ts < window_start + timedelta(hours=1) and record["isAttack"]:
                        stage = record["stage"]
                        break

            feature_rows.append({
                "entity": entity,
                "windowStart": window_start.isoformat() + "Z",
                "features": features,
                "isAttack": is_attack,
                "stage": stage
            })

    return feature_rows


def prepare_training_data(run_json_path: str) -> tuple:
    """
    Prepare training data (benign only) for Isolation Forest.
    Returns (X_train, feature_names, benign_rows)
    """
    feature_rows = extract_features_from_run_json(run_json_path)

    # Filter only benign windows for training
    benign_rows = [r for r in feature_rows if not r["isAttack"]]

    if not benign_rows:
        raise ValueError("No benign windows found for training")

    # Build feature matrix
    X_train = []
    for row in benign_rows:
        feature_vector = [row["features"][name] for name in FEATURE_NAMES]
        X_train.append(feature_vector)

    return X_train, FEATURE_NAMES, benign_rows


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        run_json = sys.argv[1]
    else:
        run_json = "../simulator/data/run.json"

    rows = extract_features_from_run_json(run_json)
    print(f"Extracted {len(rows)} entity-windows")
    for row in rows[:5]:
        print(f"  {row['entity']} @ {row['windowStart']}: {row['features']} (attack={row['isAttack']}, stage={row['stage']})")