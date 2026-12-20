# MFA fatigue response checklist

When this detector fires:

- [ ] Contact the user out-of-band (phone/Teams) — did they approve a push they did not trigger?
- [ ] If approved during burst: revoke refresh tokens/sessions, force password reset, re-register MFA if needed.
- [ ] Review sign-ins from the burst source IP and any new mailbox rules, forwarding, or app consents.
- [ ] Check whether the password was phished/reused; search for the same IP targeting other users.
- [ ] Enable number matching and sign-in risk policies; brief the user: never approve a push you did not just trigger.
- [ ] Document timeline: first push, approval, containment time.

## Tuning
Legitimate bursts happen during MFA re-enrolment or helpdesk resets. Allow-list maintenance windows, not users.
