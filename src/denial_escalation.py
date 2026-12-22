"""Denial-escalation detection for MFA fatigue attacks.

The main detector flags bursts of ``mfa_push_sent`` events. This companion
module looks at the other half of the story: what the user did with those
pushes. A user who taps *Deny* several times in a short window and then
suddenly approves is a classic fatigue pattern (MITRE ATT&CK T1621) - the
attacker kept pushing until the user gave in to make the prompts stop.

It also flags repeated denials with no approval, which usually means an
attack is in progress but has not succeeded yet - the right moment to
contact the user and check whether their password is compromised.

Reads the same CSV auth log as ``detector.py``
(``timestamp,user,event,ip``). Defensive analysis of your own logs only.

Usage:
    python src/denial_escalation.py data/sample_denial_escalation.csv
    python src/denial_escalation.py data/sample_denial_escalation.csv --json
"""
import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta


def parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def detect_denial_escalation(rows, denial_threshold=3, window_minutes=30):
    """Flag users with repeated MFA denials, escalating if approval follows.

    Returns one finding per user: the first window containing at least
    ``denial_threshold`` denials. Severity is CRITICAL when an approval
    lands inside the window or within 10 minutes after it closes (treat as
    likely compromise), otherwise HIGH (attack likely in progress).
    """
    denials = defaultdict(list)
    approvals = defaultdict(list)
    for row in sorted(rows, key=lambda r: parse(r["timestamp"])):
        if row["event"] == "mfa_denied":
            denials[row["user"]].append(row)
        elif row["event"] == "mfa_approved":
            approvals[row["user"]].append(parse(row["timestamp"]))

    findings = []
    for user, events in denials.items():
        times = [parse(r["timestamp"]) for r in events]
        for start in times:
            window_end = start + timedelta(minutes=window_minutes)
            in_window = [t for t in times if start <= t <= window_end]
            if len(in_window) < denial_threshold:
                continue
            approved_after = any(
                start <= a <= window_end + timedelta(minutes=10)
                for a in approvals.get(user, [])
            )
            findings.append({
                "user": user,
                "denials_in_window": len(in_window),
                "window_minutes": window_minutes,
                "first_denial": start.isoformat(),
                "source_ips": sorted({r["ip"] for r in events}),
                "approved_after_denials": approved_after,
                "severity": "CRITICAL" if approved_after else "HIGH",
                "mitre": "T1621 MFA Request Generation",
                "action": (
                    "User denied repeatedly then approved: treat as account "
                    "compromise - revoke sessions, reset password, contact user now"
                    if approved_after else
                    "Repeated denials with no approval: attack may be in "
                    "progress - contact user, check password compromise, "
                    "consider blocking the source IP"
                ),
            })
            break
    return sorted(findings, key=lambda f: -f["denials_in_window"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="CSV auth log")
    parser.add_argument("--threshold", type=int, default=3,
                        help="denials in the window needed to flag (default 3)")
    parser.add_argument("--window", type=int, default=30,
                        help="window in minutes (default 30)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    with open(args.log, newline="") as f:
        rows = list(csv.DictReader(f))
    findings = detect_denial_escalation(rows, args.threshold, args.window)

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No denial-escalation patterns found.")
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['user']}: {f['denials_in_window']} MFA denials "
                  f"in {f['window_minutes']} min from {', '.join(f['source_ips'])} "
                  f"starting {f['first_denial']} ({f['mitre']})")
            print(f"  -> {f['action']}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
