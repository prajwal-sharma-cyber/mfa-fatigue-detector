# Denial escalation: the deny, deny, deny, approve pattern

The push-burst detector answers "is someone spamming this user with MFA
pushes?" This companion check answers "is the user starting to give in?"

## Why denials matter

In a real MFA fatigue attack (MITRE ATT&CK **T1621**) the sequence in the
logs is usually:

1. `mfa_push_sent` from an unfamiliar IP, often outside business hours
2. `mfa_denied` — the user correctly rejects a prompt they did not trigger
3. More pushes, more denials, sometimes a phone call pretending to be IT
4. `mfa_approved` — the user approves just to make the prompts stop

Step 4 after repeated denials is a much stronger compromise signal than an
approval on its own. Steps 2–3 without an approval are still worth an alert:
the attacker already has the password, and the next attempt may succeed.

## How the check works

`src/denial_escalation.py` reads the same CSV auth log as the main detector
(`timestamp,user,event,ip`) and flags any user with **3 or more
`mfa_denied` events in 30 minutes** (both values are configurable):

- **HIGH** — repeated denials, no approval yet. Contact the user, confirm
  they did not trigger the prompts, check for password compromise, and
  consider blocking the source IP.
- **CRITICAL** — an `mfa_approved` lands in the window or within 10 minutes
  after it. Treat as account compromise: revoke sessions, reset the
  password, and contact the user immediately.

```bash
python src/denial_escalation.py data/sample_denial_escalation.csv
python src/denial_escalation.py data/sample_denial_escalation.csv --threshold 2 --window 15 --json
```

The sample log contains one CRITICAL case (three denials then an approval),
one HIGH case (three denials, no approval) and one normal sign-in.

## Tuning notes

- A single denial is normal — people tap the wrong button. That is why the
  default threshold is 3, not 1.
- Users who travel or use a new device may deny a legitimate prompt once;
  they rarely deny three in half an hour.
- Correlate with the push-burst detector and with source IP reputation
  before paging anyone at 2am. Denials from a known corporate egress IP
  deserve a lower severity than denials from a residential proxy abroad.
- The durable fix is not detection alone: number matching, sign-in risk
  policies and "never approve a push you didn't just trigger" training
  remove most of the attack's value.
