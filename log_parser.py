#!/usr/bin/env python3
"""Parse SSH events from a Linux auth.log into JSON."""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "processed" / "parsed_events.json"

# Handles "Dec 29 15:01:02" and ISO timestamps such as "2026-12-29T15:01:02+05:30"
LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?(?:\[\d+\])?:\s+(?P<message>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[\s*(.*?)\]$")

# Patterns are anchored at both ends so a crafted username cannot fake the source IP
PATTERNS = [
    ("FAILED_LOGIN", "MEDIUM", re.compile(
        r"^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?"
        r"(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?::.*)?$")),
    ("SUCCESSFUL_LOGIN", "INFO", re.compile(
        r"^Accepted (?:password|publickey|keyboard-interactive/pam) for "
        r"(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?::.*)?$")),
    ("INVALID_USER", "LOW", re.compile(
        r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?$")),
]


def parse_line(line, number):
    """Return a list of events for one log line (empty if not relevant)."""
    match = LINE.match(line.strip())
    if not match:
        return []

    message, count = match["message"], 1
    repeated = REPEATED.match(message)
    if repeated:
        count, message = int(repeated[1]), repeated[2]

    for event_type, severity, pattern in PATTERNS:
        found = pattern.match(message)
        if not found:
            continue
        try:
            ip = str(ipaddress.ip_address(found["ip"]))
        except ValueError:
            return []
        event = {
            "timestamp": match["timestamp"],
            "host": match["host"],
            "event_type": event_type,
            "username": found["user"],
            "source_ip": ip,
            "severity": severity,
            "line_number": number,
        }
        return [dict(event) for _ in range(count)]
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path)
    args = parser.parse_args()

    if not args.logfile.is_file():
        sys.exit(f"Error: log file not found: {args.logfile}")

    events = []
    with args.logfile.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            events.extend(parse_line(line, number))

    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(json.dumps(events, indent=2), encoding="utf-8")
    print(f"Parsed {len(events)} events -> {OUTPUT}")


if __name__ == "__main__":
    main()
