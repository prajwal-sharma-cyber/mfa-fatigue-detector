# MFA Fatigue Detector

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

Detects **MFA fatigue / push-bombing attacks** (MITRE ATT&CK **T1621**) in authentication logs: an attacker who already has a password spams MFA push notifications at 2am until a tired user taps *Approve*.

## How to access this project

**Who it's for:** SOC/identity analysts investigating MFA push-bombing (ATT&CK T1621), and learners studying identity attacks.

**You need:** Python 3.10+; standard library only (pytest only for tests).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector.git
cd mfa-fatigue-detector
python src/detector.py data/sample_auth_log.csv
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## How it works
- Reads a CSV auth log (`timestamp,user,event,ip`) — synthetic sample included
- Sliding-window count of `mfa_push_sent` per user (default: 5+ pushes in 10 minutes)
- **HIGH** for a push burst; **CRITICAL** if an approval lands during the burst (treat as account compromise)
- Reports source IPs, burst start, and the exact analyst next step
- Exit code 1 on findings, JSON mode for pipelines; standard library only

## Quick start
```bash
git clone https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector.git
cd mfa-fatigue-detector
python src/detector.py data/sample_auth_log.csv
python src/detector.py data/sample_auth_log.csv --threshold 3 --window 5 --json
python -m pytest -q
```

## Sample output
```text
[CRITICAL] a.nguyen: 6 MFA pushes in 10 min from 203.0.113.45 starting 2026-12-20T02:11:00+11:00 (T1621 MFA Request Generation)
  -> Approved during burst: treat as account compromise - revoke sessions, reset password, contact user now
```

## Denial escalation

The companion check in `src/denial_escalation.py` looks at the user's side of
the attack: 3+ `mfa_denied` events in 30 minutes is **HIGH** (attack likely in
progress), and an approval after repeated denials is **CRITICAL** (the user
gave in to stop the prompts - treat as compromise). See
[`docs/denial-escalation.md`](docs/denial-escalation.md).

```bash
python src/denial_escalation.py data/sample_denial_escalation.csv
```

## Off-hours pushes

Push-bombing works because the victim is half asleep, so
`src/off_hours.py` scores MFA pushes outside expected working hours
(default 07:00-19:00 local) even when there are too few to trip the
burst threshold: a single off-hours push is MEDIUM, 3+ in a day is
HIGH, and an approval after repeated off-hours pushes is CRITICAL.
See [`docs/off-hours-pushes.md`](docs/off-hours-pushes.md).

```bash
python src/off_hours.py data/sample_off_hours.csv
```

## Push velocity & device change

Flag machine-speed push bursts (>4 pushes/minute) and pushes to a device
the user has never used before (MITRE T1621):

```bash
python3 src/push_velocity.py data/sample_push_velocity.csv
```

Sample output:

```json
{"user": "a.analyst", "peak_pushes_per_minute": 6, "new_device_pushes": 5, "severity": "CRITICAL", "mitre": "T1621"}
```

See [docs/push-velocity.md](docs/push-velocity.md).

## Defensive notes
Pair detection with number matching, sign-in risk policies, and user education: *never approve a push you didn't just trigger.*

## Skills demonstrated
Identity security · log analysis · sliding-window detection · ATT&CK mapping · Python testing

## Author
Prajwal Sharma — Master of Computing (Cyber Security), Southern Cross University (2026) · Melbourne, Australia · [LinkedIn](https://www.linkedin.com/in/prajwal-sharma-503435175)

## Dormant-account reactivation (new)
`src/dormant_account.py` flags first MFA success after 90+ dormant days,
escalating with new device/country (MITRE T1078). Run
`python3 src/dormant_account.py`. See [docs/dormant-account.md](docs/dormant-account.md).

## MFA method-downgrade check (new)
`src/method_downgrade.py` flags strong-to-weak second-factor changes
(authenticator/FIDO2 to SMS/voice/email OTP, MITRE T1556.006), CRITICAL
when a new-device/country sign-in follows. Run
`python3 src/method_downgrade.py`. See
[docs/method-downgrade.md](docs/method-downgrade.md).
