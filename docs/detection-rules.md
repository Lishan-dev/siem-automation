# Writing Detection Rules

Detection rules are YAML files under `./rules/`. No Python code changes are
required to add, modify, or disable a rule. Validate rule files at any time
with:

```bash
python -m siem rules validate
```

## Rule schema

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Unique rule identifier, e.g. `AUTH-BRUTE-001` |
| `name` | string | yes | Short human-readable name |
| `description` | string | no | What this detects and why it matters |
| `severity` | enum | no (default `medium`) | `info`/`low`/`medium`/`high`/`critical` |
| `event_type` | string | yes | Normalized event type to match, or `any` |
| `enabled` | bool | no (default `true`) | Disable without deleting the file |
| `threshold` | int | no (default `1`) | Minimum number of matching events in the window |
| `window_seconds` | int | no (default `300`) | Time window for threshold evaluation |
| `group_by` | list[string] | no | Event fields to group matches by (e.g. `source_ip`, `username`) |
| `distinct_field` | string | no | Field to count distinct values of (e.g. `username` for spraying) |
| `distinct_threshold` | int | no | Minimum distinct values of `distinct_field` required |
| `match_fields` | map[string, list] | no | Field → allowed-values list (exact or substring match) |
| `precondition` | map | no | An earlier `event_type`/`threshold`/`window_seconds` that must have occurred first |
| `tags` | list[string] | no | Free-form labels |

## Example: threshold + group_by (brute force)

```yaml
id: AUTH-BRUTE-001
name: Multiple Failed Login Attempts
description: Detect repeated failed authentication attempts
severity: high
event_type: authentication_failure
threshold: 5
window_seconds: 300
group_by:
  - source_ip
  - username
enabled: true
```

This fires once 5 `authentication_failure` events with the same `(source_ip, username)` pair occur within 300 seconds.

## Example: distinct-value detection (password spraying / port scanning)

```yaml
id: NET-SCAN-001
name: Possible Port Scan
event_type: network_connection
severity: medium
threshold: 15
window_seconds: 60
group_by: [source_ip, destination_ip]
distinct_field: destination_port
distinct_threshold: 10
```

This requires at least 15 connection events for the same `(source_ip, destination_ip)` pair, of which at least 10 have distinct `destination_port` values.

## Example: precondition chaining (suspicious login)

```yaml
id: AUTH-SUSPICIOUS-001
name: Successful Login After Multiple Failures
event_type: authentication_success
precondition:
  event_type: authentication_failure
  threshold: 3
  window_seconds: 300
group_by: [source_ip, username]
window_seconds: 300
```

This fires on a successful login only if at least 3 failed logins for the same `(source_ip, username)` occurred in the preceding 300 seconds.

## Example: field/value matching (suspicious process, IOC)

```yaml
id: PROC-SUSPICIOUS-001
name: Suspicious Process Execution
event_type: process_execution
threshold: 1
group_by: [hostname, username]
match_fields:
  process_name:
    - mimikatz.exe
    - nc.exe
```

`match_fields` also supports dotted paths into `metadata`, e.g. `metadata.domain` for IOC matching (see `rules/malware_indicator.yaml`).

## Alert deduplication

Once a rule fires for a given `group_by` key, the engine will not create a second alert for the same rule + group combination within a deduplication window (at least `window_seconds`, minimum 60s). Repeated matching activity is still visible via `related_events` on the existing alert rather than generating alert spam.

## Risk scoring

See `siem/detection/severity.py` for the full, documented weighted-sum formula. In short:

- Base score comes from the rule's `severity`.
- +2 per event above threshold (capped at +20).
- +5 per distinct affected account beyond the first (capped at +15).
- +5 per distinct affected host beyond the first (capped at +15).
- +15 flat bonus if the alert is part of a correlated multi-stage incident.

Bands: Low 1-30, Medium 31-60, High 61-80, Critical 81-100.

## Testing a new rule

Add a test to `tests/test_detection.py` following the existing patterns:
build synthetic events with `tests.conftest.make_event_in()`, run them through
`DetectionEngine.evaluate_event()`, and assert on the resulting alert(s).
