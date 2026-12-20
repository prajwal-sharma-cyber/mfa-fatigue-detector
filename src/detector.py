"""MFA fatigue (push-bombing) detector.

Reads authentication logs (CSV: timestamp,user,event,ip) where event is one of
mfa_push_sent / mfa_approved / mfa_denied / login_success / login_failed, and
flags users bombarded with push requests - a hallmark of MFA fatigue attacks
(MITRE ATT&CK T1621). Defensive analysis of your own logs only.
"""
import argparse, csv, json, sys
from collections import defaultdict
from datetime import datetime, timedelta

def parse(ts): return datetime.fromisoformat(ts.replace("Z", "+00:00"))

def detect(rows, threshold=5, window_minutes=10):
    pushes = defaultdict(list); approved_after = {}
    events = sorted(rows, key=lambda r: parse(r["timestamp"]))
    for r in events:
        if r["event"] == "mfa_push_sent": pushes[r["user"]].append(r)
        if r["event"] == "mfa_approved": approved_after.setdefault(r["user"], []).append(parse(r["timestamp"]))
    findings = []
    for user, reqs in pushes.items():
        times = [parse(r["timestamp"]) for r in reqs]
        for i, t in enumerate(times):
            burst = [x for x in times if t <= x <= t + timedelta(minutes=window_minutes)]
            if len(burst) >= threshold:
                approved = any(t <= a <= t + timedelta(minutes=window_minutes + 5) for a in approved_after.get(user, []))
                findings.append({
                    "user": user, "pushes_in_window": len(burst), "window_minutes": window_minutes,
                    "first_push": t.isoformat(), "source_ips": sorted({r["ip"] for r in reqs}),
                    "approved_during_burst": approved,
                    "severity": "CRITICAL" if approved else "HIGH",
                    "mitre": "T1621 MFA Request Generation",
                    "action": ("Approved during burst: treat as account compromise - revoke sessions, reset password, contact user now"
                               if approved else "Contact user, check password compromise, enable number matching, consider blocking source")})
                break
    return sorted(findings, key=lambda f: -f["pushes_in_window"])

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", help="CSV auth log")
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--window", type=int, default=10, help="window in minutes")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    with open(a.log, newline="") as f: rows = list(csv.DictReader(f))
    findings = detect(rows, a.threshold, a.window)
    if a.json: print(json.dumps(findings, indent=2))
    elif not findings: print("No MFA fatigue patterns found.")
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['user']}: {f['pushes_in_window']} MFA pushes in {f['window_minutes']} min "
                  f"from {', '.join(f['source_ips'])} starting {f['first_push']} ({f['mitre']})")
            print(f"  -> {f['action']}")
    return 1 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
