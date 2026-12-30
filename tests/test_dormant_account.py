import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from dormant_account import check_reactivation

def test_dormant_new_device_country_critical():
    f = check_reactivation([{"user": "a.lee", "days_since_previous_signin": 180,
                             "mfa_result": "success", "new_device": True, "new_country": True}])
    assert f and f[0]["severity"] == "CRITICAL"

def test_active_user_not_flagged():
    assert check_reactivation([{"user": "j.smith", "days_since_previous_signin": 2,
                                "mfa_result": "success"}]) == []

def test_failed_mfa_not_flagged():
    assert check_reactivation([{"user": "x", "days_since_previous_signin": 365,
                                "mfa_result": "denied"}]) == []
