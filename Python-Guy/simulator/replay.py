#!/usr/bin/env python3
"""
Replay Script - Sends the complete run to the Java Spring Boot backend
in a single POST request with a unique runId.
"""

import argparse
import datetime
import json
import requests
import sys

def main():
    ap = argparse.ArgumentParser(description="Replay security logs to ThreatTrace backend")
    ap.add_argument("--file", default="data/run.txt", help="Path to run.txt file")
    ap.add_argument("--base", default="http://localhost:8080/api/v1", help="Backend base URL")
    ap.add_argument("--run-id", default=None, help="Run ID (auto-generated if not provided)")
    a = ap.parse_args()

    # Generate unique runId if not provided
    run_id = a.run_id or "demo-" + datetime.datetime.now(datetime.timezone.utc).strftime("%m%d-%H%M%S")

    # Read log lines
    with open(a.file, "r", encoding="utf-8") as f:
        lines = [l.rstrip("\n") for l in f if l.strip()]

    print(f"Sending {len(lines)} lines with runId={run_id} to {a.base}/ingest/raw/batch")

    # Send batch request
    try:
        r = requests.post(
            f"{a.base}/ingest/raw/batch",
            json={"runId": run_id, "rawLogs": lines},
            timeout=300
        )
        r.raise_for_status()
        body = r.json()

        # Handle both old and new response formats
        alerts = body.get("alerts", [])
        alerts_count = len(alerts) if isinstance(alerts, list) else alerts
        skipped = body.get("skipped", 0)
        stored = body.get("stored", "n/a")
        incidents = body.get("incidents", "n/a")

        print(f"runId={run_id} sent={len(lines)} skipped={skipped} alerts={alerts_count}")
        print(f"stored={stored} incidents={incidents}")

        if skipped > 0:
            print(f"WARNING: {skipped} logs were skipped (parser rejection)")
            sys.exit(1)

    except requests.exceptions.ConnectionError:
        print(f"ERROR: Could not connect to backend at {a.base}")
        print("Make sure the Spring Boot backend is running on port 8080")
        sys.exit(1)
    except requests.exceptions.HTTPError as e:
        print(f"ERROR: HTTP {e.response.status_code}: {e.response.text}")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()