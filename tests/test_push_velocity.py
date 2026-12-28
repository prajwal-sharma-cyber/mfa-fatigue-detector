import sys; sys.path.insert(0, "src")
from push_velocity import detect_velocity

def row(sec, user="u1", device="phone-a"):
    return {"timestamp": f"2026-12-28T02:00:{sec:02d}+11:00", "user": user,
            "event": "mfa_push_sent", "ip": "203.0.113.9", "device_id": device}

def test_normal_single_push_is_clean():
    assert detect_velocity([row(0), row(30)]) == []

def test_machine_speed_burst_is_high():
    f = detect_velocity([row(s) for s in (0, 5, 10, 15, 20, 25)])
    assert f[0]["severity"] == "HIGH" and f[0]["peak_pushes_per_minute"] == 6

def test_new_device_pushes_flagged_medium():
    rows = [row(0), {"timestamp": "2026-12-28T09:00:00+11:00", "user": "u1",
                      "event": "mfa_push_sent", "ip": "203.0.113.9", "device_id": "phone-b"}]
    f = detect_velocity(rows)
    assert f[0]["severity"] == "MEDIUM" and f[0]["new_device_pushes"] == 1

def test_fast_burst_on_new_device_is_critical():
    rows = [row(0)] + [row(s, device="phone-b") for s in (5, 10, 15, 20, 25, 30)]
    f = detect_velocity(rows)
    assert f[0]["severity"] == "CRITICAL" and f[0]["mitre"] == "T1621"

def test_users_tracked_independently():
    rows = [row(0, user="alice")] + [row(s, user="bob") for s in (0, 5, 10, 15, 20, 25)]
    f = detect_velocity(rows)
    assert [x["user"] for x in f] == ["bob"]
