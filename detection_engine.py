#!/usr/bin/env python3
"""Detect SSH brute force: 5 or more failed logins from one source IP."""
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "processed" / "parsed_events.json"
OUTPUT = ROOT / "alerts" / "security_alerts.json"
THRESHOLD = 5


def detect(events):
    failed = defaultdict(list)
    succeeded = defaultdict(list)
    for event in events:
        if event["event_type"] == "FAILED_LOGIN":
            failed[event["source_ip"]].append(event)
        elif event["event_type"] == "SUCCESSFUL_LOGIN":
            succeeded[event["source_ip"]].append(event)

    alerts = []
    for ip, attempts in failed.items():
        if len(attempts) < THRESHOLD:
            continue
        first_failure = attempts[0]["line_number"]
        alerts.append({
            "alert_type": "SSH_BRUTE_FORCE",
            "source_ip": ip,
            "failed_attempts": len(attempts),
            "severity": "HIGH",
            "status": "NEW",
            "usernames": sorted({a["username"] for a in attempts}),
            "first_seen": attempts[0]["timestamp"],
            "last_seen": attempts[-1]["timestamp"],
            "successful_login_after_failures": any(
                s["line_number"] > first_failure for s in succeeded.get(ip, [])
            ),
        })
    return alerts


def main():
    if not INPUT.is_file():
        sys.exit(f"Error: {INPUT} not found. Run log_parser.py first.")

    alerts = detect(json.loads(INPUT.read_text(encoding="utf-8")))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    print(f"Generated {len(alerts)} alert(s) -> {OUTPUT}")


if __name__ == "__main__":
    main()
