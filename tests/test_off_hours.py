import sys; sys.path.insert(0, "src")
from off_hours import detect_off_hours, is_off_hours
from datetime import datetime


def row(ts, event="mfa_push_sent", user="u1"):
    return {"timestamp": ts, "user": user, "event": event, "ip": "203.0.113.9"}


def test_business_hours_boundaries():
    assert is_off_hours(datetime.fromisoformat("2026-12-24T02:00:00+11:00"))
    assert is_off_hours(datetime.fromisoformat("2026-12-24T19:00:00+11:00"))
    assert not is_off_hours(datetime.fromisoformat("2026-12-24T07:00:00+11:00"))
    assert not is_off_hours(datetime.fromisoformat("2026-12-24T12:00:00+11:00"))


def test_daytime_push_is_clean():
    assert detect_off_hours([row("2026-12-24T10:15:00+11:00"),
                             row("2026-12-24T10:15:20+11:00", "mfa_approved")]) == []


def test_single_off_hours_push_is_medium():
    f = detect_off_hours([row("2026-12-24T23:40:00+11:00")])
    assert len(f) == 1 and f[0]["severity"] == "MEDIUM"
    assert f[0]["off_hours_pushes"] == 1 and not f[0]["approved_off_hours"]


def test_repeated_off_hours_pushes_are_high():
    rows = [row(f"2026-12-24T02:{10 + i * 2:02d}:00+11:00") for i in range(4)]
    f = detect_off_hours(rows)
    assert f[0]["severity"] == "HIGH" and f[0]["off_hours_pushes"] == 4


def test_approval_after_repeated_off_hours_pushes_is_critical():
    rows = [row(f"2026-12-24T02:{10 + i * 2:02d}:00+11:00") for i in range(3)]
    rows.append(row("2026-12-24T02:17:00+11:00", "mfa_approved"))
    f = detect_off_hours(rows)
    assert f[0]["severity"] == "CRITICAL" and f[0]["approved_off_hours"]


def test_users_and_days_are_grouped_separately():
    rows = [row("2026-12-24T02:00:00+11:00", user="a"),
            row("2026-12-25T02:00:00+11:00", user="a"),
            row("2026-12-24T02:05:00+11:00", user="b")]
    assert len(detect_off_hours(rows)) == 3
