# Off-hours MFA pushes

Push-bombing works because the victim is half asleep. This check adds
timing to the burst detection in `src/detector.py`: MFA pushes outside
expected working hours (default 07:00-19:00 local) are scored on their
own, even when there are too few of them to trip the burst threshold.

| Pattern | Severity | Why |
|---|---|---|
| 1 off-hours push, not approved | MEDIUM | Could be late work; worth a check |
| Off-hours push approved | HIGH | Verify it was really the user |
| 3+ off-hours pushes in a day | HIGH | Push-bombing likely in progress |
| Approval after 3+ off-hours pushes | CRITICAL | User gave in to stop the prompts - treat as compromise |

## Run it

```bash
python src/off_hours.py data/sample_off_hours.csv
python src/off_hours.py data/sample_off_hours.csv --business-start 6 --business-end 22 --json
```

Exit code 1 when anything is flagged, so it can gate a pipeline or cron
job over a nightly auth-log export.

## Tuning notes

- Timestamps must carry a UTC offset, and the local hour is read as
  written - export logs in each user's timezone, or a Melbourne user
  logged in UTC looks like a 2am attacker every morning.
- Shift workers, on-call rosters and global teams need wider business
  hours or a per-user allowlist; a noisy MEDIUM that everyone ignores
  is worse than no alert.
- Grouping is per user per local calendar day, so a burst spanning
  midnight splits across two findings. The burst detector still catches
  the full sequence; this check is the timing signal, not a replacement.
- Pair with number matching and sign-in risk policies: detection tells
  you it happened, those controls make the tired "Approve" much harder.
