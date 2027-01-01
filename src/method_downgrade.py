"""MFA method-downgrade check (defensive, offline).

Attackers who steal a password often steer the victim/account toward a
weaker second factor: authenticator app or FIDO2 replaced by SMS/voice,
which are phishable and SIM-swap prone (MITRE T1556.006 Modify
Authentication Process: Multi-Factor Authentication, and T1621 context).
Flags a strong-to-weak method change, escalating when it is followed by a
successful sign-in from a new device or country.
"""
import sys
STRONG = {"authenticator_app", "fido2", "windows_hello", "hardware_token"}
WEAK = {"sms", "voice_call", "email_otp"}

def check_downgrades(events):
    findings = []
    for e in events:
        old, new = e.get("old_method", ""), e.get("new_method", "")
        if old in STRONG and new in WEAK:
            sev = "HIGH"
            if e.get("signin_after") == "success" and (e.get("new_device") or e.get("new_country")):
                sev = "CRITICAL"
            findings.append({"user": e["user"], "from": old, "to": new,
                             "severity": sev, "mitre": "T1556.006"})
    return findings

SAMPLE = [{"user": "a.lee", "old_method": "authenticator_app", "new_method": "sms",
           "signin_after": "success", "new_device": True},
          {"user": "j.smith", "old_method": "sms", "new_method": "authenticator_app"},
          {"user": "m.kaur", "old_method": "fido2", "new_method": "voice_call"}]

if __name__ == "__main__":
    hits = check_downgrades(SAMPLE)
    if not hits:
        print("No MFA method downgrades detected.")
    for f in hits:
        print(f"{f['severity']} {f['user']} MFA downgrade {f['from']} -> {f['to']} (MITRE {f['mitre']})")
