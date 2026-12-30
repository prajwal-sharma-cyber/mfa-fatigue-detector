"""Dormant-account MFA reactivation check (defensive, offline).

A long-dormant account that suddenly passes MFA is a classic takeover /
insider-misuse signal (MITRE T1078 Valid Accounts). Flags first MFA success
after a long gap, escalating when the device or country is also new.
"""
def check_reactivation(events, dormant_days=90):
    """events: dicts with user, days_since_previous_signin, mfa_result,
    new_device (bool), new_country (bool). Returns findings for successes
    after >= dormant_days."""
    findings = []
    for e in events:
        if str(e.get("mfa_result", "")).lower() not in {"success", "approved"}:
            continue
        gap = e.get("days_since_previous_signin") or 0
        if gap < dormant_days:
            continue
        score, reasons = 40, [f"first MFA success after {gap} dormant days"]
        if e.get("new_device"):
            score += 25; reasons.append("new device")
        if e.get("new_country"):
            score += 25; reasons.append("new country")
        severity = "CRITICAL" if score >= 90 else "HIGH" if score >= 65 else "MEDIUM"
        findings.append({"user": e.get("user"), "severity": severity,
                         "score": score, "mitre": "T1078", "reasons": reasons})
    return findings

if __name__ == "__main__":
    demo = [{"user": "a.lee", "days_since_previous_signin": 180, "mfa_result": "success",
             "new_device": True, "new_country": True},
            {"user": "j.smith", "days_since_previous_signin": 2, "mfa_result": "success"}]
    for f in check_reactivation(demo):
        print(f["severity"], f["user"], "-", "; ".join(f["reasons"]))
