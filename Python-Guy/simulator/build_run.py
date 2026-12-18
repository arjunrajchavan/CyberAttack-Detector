#!/usr/bin/env python3
"""
Build Run - Combines benign and attack logs, sorts by timestamp,
writes data/run.txt and data/run.json (ground truth).
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

SEED = 42

# Regex to extract timestamp from web log format
WEB_TS = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?: ?([+-]\d{4}))?\s*\]")


def parse_timestamp(line: str) -> datetime:
    """Extract and parse timestamp from a log line (no source prefix)."""
    line = line.strip()
    if not line:
        return datetime.min.replace(tzinfo=timezone.utc)

    # Check for AUTH format: 2026-12-09T01:41:07Z vpn-gw sshd[...
    if line.startswith("2026-") and "T" in line and "sshd" in line:
        ts_str = line.split()[0]
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))

    # Check for WEB format: IP - - [09/Dec/2026:01:12:05 +0000] ...
    if line[0].isdigit() and " - - [" in line:
        m = WEB_TS.search(line)
        if m:
            dt = datetime.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S")
            return dt.replace(tzinfo=timezone.utc)
        return datetime.min.replace(tzinfo=timezone.utc)

    # DATABASE, ENDPOINT, CLOUD: 2026-12-09 03:30:12 DB_USER=...
    # Format: 2026-12-09 03:30:12 ... (space at pos 10, time starts at pos 11)
    if line.startswith("2026-") and len(line) > 19 and line[10] == " " and line[13] == ":":
        ts_str = line[:19]  # "2026-12-09 03:30:12"
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

    return datetime.min.replace(tzinfo=timezone.utc)


def window_start_str(ts: datetime) -> str:
    """Format window start as ISO UTC with Z suffix (no offset)."""
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    data_dir = Path(__file__).parent / "data"

    # Load benign logs
    with open(data_dir / "benign.txt", "r", encoding="utf-8") as f:
        benign_logs = [line.strip() for line in f if line.strip()]

    # Load attack logs (now with stage/entity info)
    attack_entries = []
    with open(data_dir / "attack.txt", "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # The attack.txt now only contains raw log lines (no stage info)
            # We'll classify them based on known patterns/timestamps
            attack_entries.append(line)

    # For attack logs, we need to reconstruct stage/entity from the attack scenario
    # Since attack_scenario.py now generates raw lines only, we re-parse with stage info
    # Better approach: re-run the attack scenario generator to get stage/entity
    # But for simplicity, let's import and use the generator

    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from attack_scenario import generate_attack_logs

    attack_logs_with_meta = generate_attack_logs()
    attack_logs = [entry[0] for entry in attack_logs_with_meta]

    # Build ground truth by matching lines
    attack_meta_map = {}
    for log, stage, entity in attack_logs_with_meta:
        attack_meta_map[log] = {"stage": stage, "entity": entity}

    # Combine and sort by timestamp
    all_logs = benign_logs + attack_logs
    all_logs.sort(key=parse_timestamp)

    # Build ground truth
    ground_truth = []
    for line in all_logs:
        ts = parse_timestamp(line)
        window_start = ts.replace(minute=0, second=0, microsecond=0)

        if line in attack_meta_map:
            meta = attack_meta_map[line]
            ground_truth.append({
                "line": line,
                "source": detect_source(line),
                "isAttack": True,
                "stage": meta["stage"],
                "entity": meta["entity"],
                "windowStart": window_start_str(window_start)
            })
        else:
            entity = extract_entity(line)
            ground_truth.append({
                "line": line,
                "source": detect_source(line),
                "isAttack": False,
                "stage": "BENIGN",
                "entity": entity,
                "windowStart": window_start_str(window_start)
            })

    # Write run.txt (raw lines sorted)
    with open(data_dir / "run.txt", "w", encoding="utf-8") as f:
        for line in all_logs:
            f.write(line + "\n")

    # Write run.json (ground truth, one JSON per line)
    with open(data_dir / "run.json", "w", encoding="utf-8") as f:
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


def detect_source(line: str) -> str:
    """Detect log source from format."""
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


def extract_entity(line: str) -> str:
    """Extract entity (user or IP) from a log line."""
    # AUTH: ... for USER from IP ...
    if "sshd" in line:
        parts = line.split()
        for i, part in enumerate(parts):
            if part == "for" and i + 1 < len(parts):
                return parts[i + 1]
    # WEB: IP - - [...]
    elif line[0].isdigit() and " - - [" in line:
        return line.split()[0]
    # DATABASE: DB_USER=user
    elif "DB_USER=" in line:
        for part in line.split():
            if part.startswith("DB_USER="):
                return part.split("=")[1]
    # ENDPOINT: USER=user
    elif "HOST=" in line:
        for part in line.split():
            if part.startswith("USER="):
                return part.split("=")[1]
    # CLOUD: CLOUD_USER=user
    elif "CLOUD_USER=" in line:
        for part in line.split():
            if part.startswith("CLOUD_USER="):
                return part.split("=")[1]
    return "unknown"


if __name__ == "__main__":
    main()