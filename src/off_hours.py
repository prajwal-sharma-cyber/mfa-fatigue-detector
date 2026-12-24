"""Off-hours MFA push detection.

Push-bombing (MITRE ATT&CK T1621) usually happens when the victim is
asleep: a burst of MFA prompts at 2am is far more likely to get a tired
"Approve" than one at 10am. The main detector counts bursts whenever
they happen; this companion check adds *when* they happen.

An MFA push outside expected working hours is MEDIUM on its own (people
do occasionally work late), HIGH when a user gets 3+ off-hours pushes
in one local day, and CRITICAL when an off-hours approval follows
repeated off-hours pushes -- that pattern is a user giving in to stop
the prompts, so treat it as account compromise.

Timestamps must carry a UTC offset (e.g. 2026-12-24T02:11:00+11:00);
the local hour is read from the timestamp as written, so export logs in
the user's timezone. Tune --business-start/--business-end per team:
shift workers and on-call rosters need wider hours or an allowlist.
Standard library only.
"""

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime

PUSH = "mfa_push_sent"
APPROVED = "mfa_approved"


def _parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def is_off_hours(moment, business_start=7, business_end=19):
    """True when the local hour falls outside [start, end)."""
    return not (business_start <= moment.hour < business_end)


def detect_off_hours(rows, business_start=7, business_end=19, high_threshold=3):
    """Return findings for off-hours MFA activity, grouped per user/day."""
    groups = defaultdict(lambda: {"pushes": [], "approvals": [], "ips": set()})
    for row in rows:
        if row.get("event") not in (PUSH, APPROVED):
            continue
        moment = _parse(row["timestamp"])
        if not is_off_hours(moment, business_start, business_end):
            continue
        key = (row["user"], moment.date().isoformat())
        bucket = groups[key]
        bucket["ips"].add(row.get("ip", ""))
        if row["event"] == PUSH:
            bucket["pushes"].append(moment)
        else:
            bucket["approvals"].append(moment)

    findings = []
    for (user, day), bucket in sorted(groups.items()):
        pushes = sorted(bucket["pushes"])
        if not pushes:
            continue  # an approval with no push is a different problem
        approved = bool(bucket["approvals"])
        if approved and len(pushes) >= high_threshold:
            severity = "CRITICAL"
            action = ("Approved after repeated off-hours pushes: treat as "
                      "compromise - revoke sessions, reset password, contact user now")
        elif len(pushes) >= high_threshold:
            severity = "HIGH"
            action = ("Repeated off-hours pushes: likely push-bombing in "
                      "progress - contact user, consider blocking source IP")
        elif approved:
            severity = "HIGH"
            action = "Off-hours approval: verify with the user that it was them"
        else:
            severity = "MEDIUM"
            action = "Single off-hours push: verify with user if unexpected"
        findings.append({
            "user": user,
            "date": day,
            "severity": severity,
            "off_hours_pushes": len(pushes),
            "approved_off_hours": approved,
            "first_push": pushes[0].isoformat(),
            "source_ips": sorted(ip for ip in bucket["ips"] if ip),
            "technique": "T1621 MFA Request Generation",
            "action": action,
        })
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("csv_file", help="auth log CSV: timestamp,user,event,ip")
    parser.add_argument("--business-start", type=int, default=7)
    parser.add_argument("--business-end", type=int, default=19)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    with open(args.csv_file, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    findings = detect_off_hours(rows, args.business_start, args.business_end)

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No off-hours MFA activity found.")
    for f in findings:
        print(f"[{f['severity']}] {f['user']}: {f['off_hours_pushes']} off-hours "
              f"MFA push(es) on {f['date']} from {', '.join(f['source_ips'])} "
              f"starting {f['first_push']} ({f['technique']})")
        print(f"  -> {f['action']}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
