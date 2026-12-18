#!/usr/bin/env python3
"""
Build Run - Combines benign and attack logs, sorts by timestamp,
writes data/run.txt and data/run.json (ground truth).
"""

import json
import random
from datetime import datetime, timezone

SEED = 42
random.seed(SEED)

def parse_timestamp(line: str) -> datetime:
    """Extract and parse timestamp from a log line."""
    parts = line.split()
    if not parts:
        return datetime.min.replace(tzinfo=timezone.utc)

    source = parts[0]

    if source == "AUTH":
        # AUTH 2026-12-09T01:41:07Z vpn-gw ...
        ts_str = parts[1]
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))

    elif source == "WEB":
        # WEB 203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] ...
        # Two formats:
        # 1. Attack: parts[4]=[09/Dec/2026:01:12:05, parts[5]=+0000]
        # 2. Benign: parts[4]=[09/Dec/2026:08:03:49, parts[5]=]
        if len(parts) > 5 and parts[4].startswith("["):
            # Find the timestamp part with timezone
            for part in parts[4:]:
                if part.startswith("["):
                    ts_part = part[1:]  # remove [
                    # Check if next part has timezone
                    idx = parts.index(part)
                    if idx + 1 < len(parts):
                        next_part = parts[idx + 1]
                        if next_part.endswith("]") and ("+" in next_part or "-" in next_part[-5:]):
                            # Format: [timestamp +tz]
                            ts_str = ts_part + " " + next_part[:-1]
                            return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
                        elif next_part == "]":
                            # Format: [timestamp ] - need to look further for timezone
                            # This shouldn't happen with proper nginx logs but handle anyway
                            pass
            # Fallback: try to parse from parts[4] and parts[5]
            ts_str = parts[4][1:] + " " + parts[5].rstrip("]")
            if ts_str.endswith(" "):
                ts_str = ts_str.rstrip() + " +0000"
            try:
                return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                pass
        return datetime.min.replace(tzinfo=timezone.utc)

    elif source in ("DATABASE", "ENDPOINT", "CLOUD"):
        # DATABASE 2026-12-09 03:30:12 DB_USER=...
        # ENDPOINT 2026-12-09 02:55:10 HOST=...
        # CLOUD 2026-12-09 02:21:44 CLOUD_USER=...
        ts_str = f"{parts[1]} {parts[2]}"
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

    return datetime.min.replace(tzinfo=timezone.utc)


def classify_log(line: str) -> dict:
    """Classify a log line as attack/benign and identify stage."""
    parts = line.split()
    if not parts:
        return {"isAttack": False, "stage": "BENIGN", "entity": None}

    source = parts[0]

    # Check for attack indicators
    if "jdoe" in line or "203.0.113.45" in line:
        # Determine stage based on timestamp/content
        ts = parse_timestamp(line)
        hour = ts.hour
        minute = ts.minute

        if hour == 1 and 12 <= minute <= 16:
            return {"isAttack": True, "stage": "RECONNAISSANCE", "entity": "jdoe"}
        elif hour == 1 and 35 <= minute <= 47:
            return {"isAttack": True, "stage": "CREDENTIAL_ACCESS", "entity": "jdoe"}
        elif hour == 2 and minute == 3:
            return {"isAttack": True, "stage": "INITIAL_ACCESS", "entity": "jdoe"}
        elif hour == 2 and minute == 21:
            return {"isAttack": True, "stage": "PRIVILEGE_ESCALATION", "entity": "jdoe"}
        elif hour == 2 and 40 <= minute <= 43:
            return {"isAttack": True, "stage": "LATERAL_MOVEMENT", "entity": "jdoe"}
        elif hour == 2 and 55 <= minute <= 58:
            return {"isAttack": True, "stage": "DISCOVERY", "entity": "jdoe"}
        elif hour == 3 and minute in (30, 34):
            return {"isAttack": True, "stage": "EXFILTRATION", "entity": "jdoe"}
        else:
            return {"isAttack": True, "stage": "ATTACK", "entity": "jdoe"}

    elif "msmith" in line or "10.0.4.21" in line:
        return {"isAttack": True, "stage": "DECOY", "entity": "msmith"}

    return {"isAttack": False, "stage": "BENIGN", "entity": None}


def main():
    # Load benign logs
    with open("data/benign.txt", "r", encoding="utf-8") as f:
        benign_logs = [line.strip() for line in f if line.strip()]

    # Load attack logs
    with open("data/attack.txt", "r", encoding="utf-8") as f:
        attack_logs = [line.strip() for line in f if line.strip()]

    # Combine and sort by timestamp
    all_logs = benign_logs + attack_logs
    all_logs.sort(key=parse_timestamp)

    # Build ground truth
    ground_truth = []
    for line in all_logs:
        classification = classify_log(line)
        ground_truth.append({
            "line": line,
            "source": line.split()[0] if line.split() else "UNKNOWN",
            "isAttack": classification["isAttack"],
            "stage": classification["stage"],
            "entity": classification["entity"]
        })

    # Write run.txt (raw lines sorted)
    with open("data/run.txt", "w", encoding="utf-8") as f:
        for line in all_logs:
            f.write(line + "\n")

    # Write run.json (ground truth, one JSON per line)
    with open("data/run.json", "w", encoding="utf-8") as f:
        for record in ground_truth:
            f.write(json.dumps(record) + "\n")

    # Statistics
    sources = {}
    attack_stages = {}
    for record in ground_truth:
        src = record["source"]
        sources[src] = sources.get(src, 0) + 1
        if record["isAttack"]:
            stage = record["stage"]
            attack_stages[stage] = attack_stages.get(stage, 0) + 1

    print(f"Total lines: {len(all_logs)}")
    print(f"Benign: {sum(1 for r in ground_truth if not r['isAttack'])}")
    print(f"Attack: {sum(1 for r in ground_truth if r['isAttack'])}")
    print("\nBy source:")
    for src, count in sorted(sources.items()):
        print(f"  {src}: {count}")
    print("\nAttack stages:")
    for stage, count in sorted(attack_stages.items()):
        print(f"  {stage}: {count}")

if __name__ == "__main__":
    main()