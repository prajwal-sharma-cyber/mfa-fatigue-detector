import sys; sys.path.insert(0, "src")
from denial_escalation import detect_denial_escalation


def rows(denials, approved=False, user="u1"):
    r = [{"timestamp": f"2026-12-22T02:{10 + i * 2:02d}:00+11:00", "user": user,
          "event": "mfa_denied", "ip": "203.0.113.9"} for i in range(denials)]
    if approved:
        r.append({"timestamp": "2026-12-22T02:20:00+11:00", "user": user,
                  "event": "mfa_approved", "ip": "203.0.113.9"})
    return r


def test_repeated_denials_flagged_high():
    f = detect_denial_escalation(rows(4))
    assert len(f) == 1 and f[0]["severity"] == "HIGH"
    assert f[0]["approved_after_denials"] is False


def test_denials_then_approval_is_critical():
    f = detect_denial_escalation(rows(3, approved=True))
    assert f[0]["severity"] == "CRITICAL" and f[0]["approved_after_denials"] is True


def test_single_denial_is_clean():
    # One accidental deny is normal user behaviour, not an attack signal.
    assert detect_denial_escalation(rows(1, approved=True)) == []


def test_denials_spread_out_are_clean():
    spread = [{"timestamp": f"2026-12-22T{9 + i * 3:02d}:00:00+11:00", "user": "u1",
               "event": "mfa_denied", "ip": "198.51.100.3"} for i in range(3)]
    assert detect_denial_escalation(spread) == []
