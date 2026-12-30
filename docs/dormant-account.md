# Dormant-account reactivation

`src/dormant_account.py` flags the first MFA success after 90+ dormant
days, escalating for a new device/country (MITRE T1078). Verify with the
user's manager/HR before assuming compromise — return from leave is the
common benign cause.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector.git
cd mfa-fatigue-detector
python3 src/dormant_account.py
python3 -m pytest tests/test_dormant_account.py -q
```
Sample output: `CRITICAL a.lee - first MFA success after 180 dormant days; new device; new country`
