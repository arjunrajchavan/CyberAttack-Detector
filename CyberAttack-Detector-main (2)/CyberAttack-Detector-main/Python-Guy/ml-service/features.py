#!/usr/bin/env python3
"""
Feature Extraction for ThreatTrace ML Service
Computes the 8 behavioral features per entity per 1-hour window.
Works with log lines WITHOUT source prefix.
"""

import json
import re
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

# Regex for web timestamp: [09/Dec/2026:01:12:05 +0000]
WEB_TS = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?: ?([+-]\d{4}))?\s*\]")


def parse_timestamp(line: str):
    """Extract and parse timestamp from a log line (no source prefix).
    Returns None on parse failure (caller should skip the line)."""
    line = line.strip()
    if not line:
        return None

    # AUTH format: 2026-12-09T01:41:07Z vpn-gw sshd[...
    if line.startswith("2026-") and "T" in line and "sshd" in line:
        ts_str = line.split()[0]
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except ValueError:
            return None

    # WEB format: IP - - [09/Dec/2026:01:12:05 +0000] ...
    if line[0].isdigit() and " - - [" in line:
        m = WEB_TS.search(line)
        if m:
            try:
                dt = datetime.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S")
                offset = datetime.strptime(m.group(2), "%z").tzinfo if m.group(2) else timezone.utc
                return dt.replace(tzinfo=offset)
            except ValueError:
                return None
        return None

    # DATABASE, ENDPOINT, CLOUD: 2026-12-09 03:30:12 DB_USER=...
    if line.startswith("2026-") and len(line) > 19 and line[10] == " " and line[13] == ":":
        ts_str = line[:19]
        try:
            return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    return None


def detect_source(line: str) -> str:
    """Detect log source from format (no prefix)."""
    if line.startswith("2026-") and "T" in line and "sshd" in line:
        return "AUTH"
    elif line[0].isdigit() and " - - [" in line:
        return "WEB"
    elif line.startswith("2026-") and "DB_USER=" in line:
        return "DATABASE"
    elif line.startswith("2026-") and "HOST=" in line:
        return "ENDPOINT"
    elif line.startswith("2026-") and "CLOUD_USER=" in line:
        return "CLOUD"
    return "UNKNOWN"


def extract_entity_and_ip(line: str) -> tuple:
    """Extract entity (username or srcIp) and source IP from a log line (no prefix)."""
    source = detect_source(line)

    if source == "AUTH":
        # 2026-12-09T01:41:07Z vpn-gw sshd[pid]: Failed password for USER from IP port ...
        parts = line.split()
        user = None
        ip = None
        for i, part in enumerate(parts):
            if part == "for" and i + 1 < len(parts):
                user = parts[i + 1]
            if part == "from" and i + 1 < len(parts):
                ip = parts[i + 1]
        return user, ip

    elif source == "WEB":
        # IP - - [timestamp] "METHOD PATH HTTP/1.1" STATUS ...
        ip = line.split()[0]
        return ip, ip  # For web, entity is srcIp

    elif source == "DATABASE":
        # 2026-12-09 03:30:12 DB_USER=user QUERY=... STATUS=... ROWS=...
        for part in line.split():
            if part.startswith("DB_USER="):
                return part.split("=")[1], None
        return None, None

    elif source == "ENDPOINT":
        # 2026-12-09 02:55:10 HOST=host USER=user PROCESS=proc ACTION=...
        user = None
        host = None
        for part in line.split():
            if part.startswith("USER="):
                user = part.split("=")[1]
            if part.startswith("HOST="):
                host = part.split("=")[1]
        return user, host

    elif source == "CLOUD":
        # 2026-12-09 02:21:44 CLOUD_USER=user ACTION=... RESOURCE=... STATUS=...
        for part in line.split():
            if part.startswith("CLOUD_USER="):
                return part.split("=")[1], None
        return None, None

    return None, None


def parse_log_fields(line: str) -> dict:
    """Parse relevant fields from a log line (no prefix)."""
    source = detect_source(line)
    result = {"source": source}

    if source == "AUTH":
        if "Failed password" in line:
            result["outcome"] = "FAILED"
        elif "Accepted password" in line:
            result["outcome"] = "SUCCESS"

    elif source == "WEB":
        # Extract status code - it's the number after the request line
        # Format: IP - - [ts] "METHOD PATH HTTP/1.1" STATUS SIZE ...
        parts = line.split('"')
        if len(parts) >= 3:
            after_request = parts[2].strip().split()
            if after_request and after_request[0].isdigit() and len(after_request[0]) == 3:
                result["statusCode"] = int(after_request[0])

    elif source == "DATABASE":
        for part in line.split():
            if part.startswith("ROWS="):
                result["rowsCount"] = int(part.split("=")[1])
                break

    elif source == "ENDPOINT":
        for part in line.split():
            if part.startswith("HOST="):
                result["host"] = part.split("=")[1]
            elif part.startswith("PROCESS="):
                result["process"] = part.split("=")[1]
            elif part.startswith("ACTION="):
                result["action"] = part.split("=")[1]

    elif source == "CLOUD":
        for part in line.split():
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

        # distinctSrcIps: only from AUTH (from IP) and WEB (client IP)
        # ENDPOINT host goes to distinctHosts, not distinctSrcIps
        if fields.get("source") == "AUTH" and src_ip:
            distinct_src_ips.add(src_ip)
        elif fields.get("source") == "WEB" and entity:
            distinct_src_ips.add(entity)  # For WEB, entity IS the srcIp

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
    entity_windows = defaultdict(lambda: defaultdict(list))  # entity -> window_start -> [lines]

    # Load all run.json records once for efficient lookup
    run_records = []
    with open(run_json_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            record = json.loads(line)
            run_records.append(record)

    # Build lookup by line
    line_to_record = {r["line"]: r for r in run_records}

    for record in run_records:
        log_line = record["line"]
        if detect_source(log_line) == "CLOUD":
            continue

        ts = parse_timestamp(log_line)
        if ts is None:
            continue

        # Match the backend's Instant.truncatedTo(HOURS) UTC windowing.
        ts = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        window_start = ts.replace(minute=0, second=0, microsecond=0)

        entity, _ = extract_entity_and_ip(log_line)
        if entity:
            entity_windows[entity][window_start].append(log_line)

    # Compute features for each entity-window
    feature_rows = []
    for entity, windows in entity_windows.items():
        for window_start, logs in windows.items():
            features = compute_features_for_window(logs, window_start)

            # Get isAttack and stages from run.json records (may have multiple stages per window)
            is_attack = False
            stages = []
            for record_line in logs:
                r = line_to_record.get(record_line)
                if r:
                    if r.get("isAttack", False):
                        is_attack = True
                        stage_val = r.get("stage", "ATTACK")
                        if stage_val not in stages:
                            stages.append(stage_val)

            feature_rows.append({
                "entity": entity,
                "windowStart": window_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "features": features,
                "isAttack": is_attack,
                "stage": stages[0] if stages else "BENIGN",
                "stages": stages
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
    for row in rows[:10]:
        print(f"  {row['entity']} @ {row['windowStart']}: {row['features']} (attack={row['isAttack']}, stage={row['stage']})")