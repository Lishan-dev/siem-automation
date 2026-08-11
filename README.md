# python-siem

A lightweight, open-source SIEM (Security Information and Event Management) tool in Python for security monitoring, log collection, threat detection, alerting, investigation, and reporting. Built for defensive cybersecurity and authorized system administration.

## 1. Overview

python-siem ingests security logs from multiple sources, normalizes them into a common event schema, evaluates them against configurable YAML detection rules, correlates related events into higher-confidence incidents, and exposes everything through a REST API, CLI, and a small dashboard.

## 2. Features

- Multi-source log collection: file tailing, optional syslog listener, JSON REST ingestion.
- Normalized event schema with UTC timestamps and strict validation.
- YAML-configured, rule-based detection engine (threshold, time-window, distinct-value, field-matching, and precondition-chained rules) - no source changes needed to add a rule.
- Built-in defensive detections: brute force, password spraying, suspicious login, privilege escalation, port scanning, suspicious process execution, IOC matching.
- Multi-stage event correlation (e.g. brute force → success → privilege escalation → high-severity incident) with deduplication.
- Transparent, documented risk scoring (no opaque ML black box).
- REST API for ingestion, search/investigation, and alert lifecycle management.
- CLI for ingestion, rule validation, and investigation.
- Lightweight HTML dashboard.
- SQLite by default; PostgreSQL supported via configuration.
- API-key authentication, rate limiting, security headers, structured logging with secret redaction.

## 3. Architecture

```mermaid
flowchart LR
    A[Log Sources] --> B[Collectors]
    B --> C[Parsers]
    C --> D[Normalized Events]
    D --> E[Detection Engine]
    E --> F[Correlation Engine]
    F --> G[Alerts]
    D --> H[(Database)]
    G --> H
    G --> I[REST API]
    H --> I
    I --> J[Dashboard]
```

See `docs/architecture.md` for a full component breakdown.

## 4. Detection capabilities

| Rule | ID | What it detects |
|---|---|---|
| Brute force | `AUTH-BRUTE-001` | Repeated failed logins, same source/user |
| Password spraying | `AUTH-SPRAY-001` | Failures against many accounts from one source |
| Suspicious login | `AUTH-SUSPICIOUS-001` | Success shortly after several failures |
| Privilege escalation | `PRIV-ESC-001` | Admin/privileged group changes |
| Port scan | `NET-SCAN-001` | Many distinct destination ports from one source |
| Suspicious process | `PROC-SUSPICIOUS-001` | Known reconnaissance/credential-dumping tool names |
| Malware IOC match | `MALWARE-IOC-001` | Configurable hash/domain/IP indicators (disabled by default; placeholder values only) |

Plus a correlation engine that raises a `CORRELATED-INCIDENT` alert when a full attack chain (brute force → suspicious login → privilege escalation) is observed for the same user/host. See `docs/detection-rules.md` for the full rule schema and how to write your own.

## 5. Installation

```bash
git clone https://github.com/<your-org>/python-siem.git
cd python-siem
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env: set SIEM_API_SECRET_KEY and SIEM_API_KEYS to real random values
```

Full details, including PostgreSQL setup: `docs/installation.md`.

## 6. Configuration

Configuration is layered: `config/config.yaml` defaults, overridden by environment variables (`SIEM_*`, see `.env.example`). Secrets always come from environment variables, never from YAML committed to the repo.

```yaml
database:
  url: sqlite:///./data/siem.db
detection:
  enabled: true
  rules_path: ./rules
logging:
  level: INFO
retention:
  events_days: 30
  alerts_days: 365
```

## 7. Running locally

```bash
python -m siem serve            # starts the API + dashboard on http://127.0.0.1:8000
python scripts/generate_test_logs.py --seed 42
python scripts/seed_database.py
python -m siem alerts list
```

Visit `http://127.0.0.1:8000/docs` for interactive API docs and `http://127.0.0.1:8000/dashboard` for the summary dashboard.

## 8. Running with Docker

```bash
cp .env.example .env   # edit with real secrets
docker compose up --build
```

By default the API is published only to `127.0.0.1:8000` on the host - it is **not** exposed publicly. Edit the `ports:` mapping in `docker-compose.yml` if you need broader access, and put it behind a reverse proxy with TLS if doing so.

## 9. API examples

```bash
export API_KEY="changeme-dev-api-key"

# Ingest an event
curl -s -X POST http://127.0.0.1:8000/api/v1/events \
  -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"source":"test","source_type":"test","event_type":"authentication_failure","username":"alice","source_ip":"203.0.113.10"}'

# List high-severity alerts
curl -s "http://127.0.0.1:8000/api/v1/alerts?severity=high" -H "X-API-Key: $API_KEY"

# Search events
curl -s "http://127.0.0.1:8000/api/v1/events?username=alice&limit=10" -H "X-API-Key: $API_KEY"
```

Full reference: `docs/api.md`.

## 10. Creating detection rules

Drop a new YAML file into `rules/`:

```yaml
id: AUTH-BRUTE-002
name: Failed VPN Logins
severity: high
event_type: authentication_failure
threshold: 5
window_seconds: 300
group_by: [source_ip]
enabled: true
```

Validate with `python -m siem rules validate`. Full schema and more examples: `docs/detection-rules.md`.

## 11. Testing

```bash
pytest --cov=siem --cov-report=term-missing
ruff check .
mypy siem --ignore-missing-imports
python -m siem rules validate
```

All test data is synthetic and uses RFC 5737 documentation IP ranges.

## 12. Troubleshooting

- **`ConfigError: Configuration file not found`** - run commands from the repository root, or set `SIEM_CONFIG_PATH`.
- **`API authentication is required but no API keys are configured`** - set `SIEM_API_KEYS` in `.env`, or set `SIEM_API_REQUIRE_AUTH=false` for local-only development (never in production).
- **SQLite "database is locked"** under heavy concurrent write load - switch to PostgreSQL for production deployments.
- **No alerts firing** - check `python -m siem rules validate`, confirm the rule's `enabled: true`, and confirm your events' `event_type` matches the rule.

## 13. Security considerations

- API-key authentication is required by default; rotate keys via `SIEM_API_KEYS`.
- No secrets are ever written to application logs (structured logger redacts common secret field names).
- All database access goes through SQLAlchemy's ORM (parameterized queries) - no raw SQL.
- The syslog listener is disabled by default and binds to `127.0.0.1` unless explicitly reconfigured.
- See `SECURITY.md` for vulnerability reporting and hardening guidance.

## 14. Limitations

- Detection runs synchronously with ingestion; very high-throughput environments should front it with a queue (see `docs/architecture.md`).
- The Windows parser targets a flattened `key=value` export format, not raw EVTX.
- Correlation currently supports one configurable chain (brute force → suspicious login → privilege escalation), not arbitrary multi-rule graphs.
- Not a replacement for a full commercial SIEM at large enterprise scale - designed for small environments, labs, and as an extensible reference implementation.

## 15. Roadmap

- Background job queue for high-volume ingestion.
- Additional parsers (cloud provider audit logs, web server access logs).
- Configurable, arbitrary correlation chains.
- Role-based access control beyond static API keys.
- Alert notification integrations (email, webhook, chat).

## 16. Contributing

See `CONTRIBUTING.md`. Contributions are welcome, especially new detection rules, parsers, and documentation. This project accepts only defensive-security functionality.

## License

MIT - see `LICENSE`.
