import sys; sys.path.insert(0, "src")
from detector import detect

def rows(n, approved=False):
    r = [{"timestamp": f"2026-12-20T02:{10+i:02d}:00+11:00", "user": "u1", "event": "mfa_push_sent", "ip": "203.0.113.1"} for i in range(n)]
    if approved: r.append({"timestamp": "2026-12-20T02:16:00+11:00", "user": "u1", "event": "mfa_approved", "ip": "203.0.113.1"})
    return r

def test_burst_flagged_high():
    f = detect(rows(6)); assert len(f) == 1 and f[0]["severity"] == "HIGH"

def test_approved_burst_critical():
    assert detect(rows(6, approved=True))[0]["severity"] == "CRITICAL"

def test_normal_use_clean():
    assert detect(rows(2)) == []
