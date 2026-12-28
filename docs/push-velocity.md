# Push velocity & device change

Counts alone miss the *rate* signal. `src/push_velocity.py` flags:

- **Velocity**: more than 4 pushes in any 60-second window — faster than a
  human retrying a genuine sign-in (MITRE ATT&CK T1621 MFA Request
  Generation).
- **Device change**: pushes for a `device_id` different from the first
  (baseline) device seen for that user.

Both together = CRITICAL; velocity alone or 3+ new-device pushes = HIGH;
a lone new-device push = MEDIUM (new phone? verify, don't panic).

```bash
python3 src/push_velocity.py data/sample_push_velocity.csv
```

Sample output:

```json
{"user": "a.analyst", "peak_pushes_per_minute": 6, "new_device_pushes": 5, "severity": "CRITICAL", "mitre": "T1621"}
```

All sample data is synthetic (documentation-range IPs). Tune
`max_per_minute` to your IdP's retry behaviour before paging on it.
