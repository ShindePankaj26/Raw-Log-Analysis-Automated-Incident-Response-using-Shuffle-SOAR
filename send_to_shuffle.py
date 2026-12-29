#!/usr/bin/env python3
"""Send alerts to a Shuffle webhook (URL taken from SHUFFLE_WEBHOOK_URL)."""
import argparse
import json
import os
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALERTS = ROOT / "alerts" / "security_alerts.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alerts_file", nargs="?", type=Path, default=DEFAULT_ALERTS)
    args = parser.parse_args()

    if not args.alerts_file.is_file():
        sys.exit(f"Error: {args.alerts_file} not found.")
    alerts = json.loads(args.alerts_file.read_text(encoding="utf-8"))
    if isinstance(alerts, dict):
        alerts = [alerts]
    if not alerts:
        print("No alerts to send.")
        return

    url = os.environ.get("SHUFFLE_WEBHOOK_URL")
    if not url:
        sys.exit("Error: set SHUFFLE_WEBHOOK_URL first.")

    # Shuffle's default certificate is self-signed. Point SHUFFLE_CA_BUNDLE at
    # your certificate file instead of turning verification off.
    verify = os.environ.get("SHUFFLE_CA_BUNDLE") or True

    failures = 0
    for alert in alerts:
        try:
            response = requests.post(url, json=alert, timeout=10, verify=verify)
            response.raise_for_status()
            print(f"Sent alert for {alert['source_ip']} (HTTP {response.status_code})")
        except requests.RequestException as error:
            failures += 1
            # The message can contain the secret webhook URL, so print the type only
            print(f"Failed to send alert for {alert['source_ip']}: "
                  f"{type(error).__name__}", file=sys.stderr)
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
