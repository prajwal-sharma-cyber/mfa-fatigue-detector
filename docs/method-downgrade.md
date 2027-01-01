# MFA method-downgrade check (T1556.006)

`src/method_downgrade.py` flags accounts whose second factor moves from a
strong method (authenticator app, FIDO2, Windows Hello, hardware token) to
a weak one (SMS, voice call, email OTP). Weak factors are phishable and
SIM-swap prone, so a downgrade followed by a successful sign-in from a new
device or country is CRITICAL; a downgrade alone is HIGH and worth a
helpdesk verification call.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector.git
cd mfa-fatigue-detector
python3 src/method_downgrade.py
python3 -m pytest tests/test_method_downgrade.py
```

Sample output:
`CRITICAL a.lee MFA downgrade authenticator_app -> sms (MITRE T1556.006)`

Defensive pairing: require phishing-resistant MFA for admins, alert on
authentication-method changes in Entra ID / Okta, and re-proof identity
before any method change is approved. Sample users are fictional.
