"""MFA push-velocity and device-change check.

The burst detector counts pushes in a 10-minute window; this check looks at
*rate* and *context* instead. A human approving a genuine sign-in generates
one push, maybe two after a typo. Five pushes inside 60 seconds is a script
or an attacker hammering the prompt (MITRE ATT&CK T1621 Multi-Factor
Authentication Request Generation), and pushes suddenly arriving for a
device the user has never used before deserve the same scrutiny.

Input rows: timestamp, user, event, ip, and optionally device_id. The first
device seen per user is the baseline; pushes for a different device are
flagged as device-change pushes. Defensive analysis of your own logs only.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta


def _parse(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def detect_velocity(rows, max_per_minute=4):
    """Flag users whose push rate or device changes look automated/hostile."""
    pushes = defaultdict(list)
    for row in rows:
        if row.get("event") == "mfa_push_sent":
            pushes[row["user"]].append(row)
    findings = []
    for user, reqs in pushes.items():
        reqs.sort(key=lambda x: _parse(x["timestamp"]))
        times = [_parse(x["timestamp"]) for x in reqs]
        peak = 0
        for t in times:
            peak = max(peak, sum(1 for x in times if t <= x < t + timedelta(seconds=60)))
        devices = [x.get("device_id") for x in reqs if x.get("device_id")]
        baseline = devices[0] if devices else None
        new_device_pushes = sum(1 for d in devices if baseline and d != baseline)
        if peak <= max_per_minute and new_device_pushes == 0:
            continue
        if peak > max_per_minute and new_device_pushes:
            severity = "CRITICAL"
        elif peak > max_per_minute or new_device_pushes >= 3:
            severity = "HIGH"
        else:
            severity = "MEDIUM"
        findings.append({
            "user": user, "peak_pushes_per_minute": peak,
            "total_pushes": len(reqs), "baseline_device": baseline,
            "new_device_pushes": new_device_pushes, "severity": severity,
            "mitre": "T1621",
        })
    findings.sort(key=lambda f: f["peak_pushes_per_minute"], reverse=True)
    return findings


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Detect MFA push velocity / device-change anomalies.")
    p.add_argument("csv", help="CSV with timestamp,user,event,ip[,device_id]")
    args = p.parse_args(argv)
    with open(args.csv, newline="") as fh:
        rows = list(csv.DictReader(fh))
    findings = detect_velocity(rows)
    for f in findings:
        print(json.dumps(f))
    return 1 if any(f["severity"] in ("HIGH", "CRITICAL") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
