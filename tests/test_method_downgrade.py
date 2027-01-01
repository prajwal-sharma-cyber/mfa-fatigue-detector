import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from method_downgrade import check_downgrades, SAMPLE

def test_sample_downgrades():
    hits = check_downgrades(SAMPLE)
    assert [(h["user"], h["severity"]) for h in hits] == [("a.lee", "CRITICAL"), ("m.kaur", "HIGH")]

def test_upgrade_not_flagged():
    assert check_downgrades([{"user": "j", "old_method": "sms",
                              "new_method": "authenticator_app"}]) == []

def test_strong_to_strong_not_flagged():
    assert check_downgrades([{"user": "j", "old_method": "authenticator_app",
                              "new_method": "fido2"}]) == []

def test_downgrade_without_signin_is_high():
    hits = check_downgrades([{"user": "j", "old_method": "hardware_token", "new_method": "email_otp"}])
    assert hits[0]["severity"] == "HIGH" and hits[0]["mitre"] == "T1556.006"
