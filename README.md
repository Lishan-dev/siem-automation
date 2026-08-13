# Python-SIEM

A lightweight, open-source SIEM built with Python for security monitoring, log collection, threat detection, alerting, investigation, and reporting.

Python-siem is designed for defensive security and authorized system administration. It gives you a simple way to collect security events from different sources, detect suspicious activity, correlate related events, and investigate alerts without needing a large commercial SIEM platform.

## 1. Overview

python-siem collects logs from multiple sources, converts them into a common event format, and checks them against configurable YAML detection rules.

When suspicious activity is detected, the system can generate alerts and correlate related events into higher-confidence incidents.

You can interact with the system through:

* A REST API
* A command-line interface (CLI)
* A lightweight web dashboard

Detection rules live in YAML files, so you can add or modify detections without changing the application code.

## 2. Features

### Log collection

python-siem can collect security events from several sources:

* File tailing
* Optional syslog listener
* JSON REST API ingestion

All incoming events are normalized into a common schema with UTC timestamps and strict validation.

### Detection engine

The detection engine uses YAML-based rules that support:

* Threshold-based detection
* Time windows
* Distinct-value counting
* Field matching
* Precondition-based rules

This means new detections can be added by creating a rule file rather than modifying the application itself.

### Built-in detections

The project includes several defensive security detections out of the box:

* Brute-force login attempts
* Password spraying
* Suspicious logins
* Privilege escalation
* Port scanning
* Suspicious process execution
* Configurable malware IOC matching

### Event correlation

Related alerts can be combined into a higher-confidence incident.

For example:

```text
Brute-force attempts
        ↓
Successful login
        ↓
Privilege escalation
        ↓
High-severity incident
```

The correlation engine also handles deduplication so the same activity doesn't unnecessarily generate repeated incidents.

### Risk scoring

Risk scores are calculated using transparent, documented rules rather than an opaque machine-learning model.

### API, CLI, and dashboard

The REST API provides endpoints for:

* Event ingestion
* Event searching and investigation
* Alert management

The CLI provides commands for:

* Ingesting events
* Validating detection rules
* Investigating activity

A small HTML dashboard provides a quick overview of events and alerts.

### Storage

SQLite is used by default, making the project easy to run locally.

PostgreSQL is also supported for deployments that need a more robust database backend.

### Security

The application includes several security-focused features:

* API-key authentication
* Rate limiting
* Security headers
* Structured logging
* Automatic redaction of common secrets
* Parameterized database access through SQLAlchemy

## 3. Architecture

At a high level, events move through the system like this:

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

The full architecture and responsibilities of each component are documented in `docs/architecture.md`.

## 4. Detection capabilities

| Rule                 | ID                    | What it detects                                                      |
| -------------------- | --------------------- | -------------------------------------------------------------------- |
| Brute force          | `AUTH-BRUTE-001`      | Repeated failed logins from the same source or against the same user |
| Password spraying    | `AUTH-SPRAY-001`      | Failed logins against multiple accounts from one source              |
| Suspicious login     | `AUTH-SUSPICIOUS-001` | A successful login shortly after several failed attempts             |
| Privilege escalation | `PRIV-ESC-001`        | Changes involving administrator or privileged groups                 |
| Port scan            | `NET-SCAN-001`        | A large number of distinct destination ports from one source         |
| Suspicious process   | `PROC-SUSPICIOUS-001` | Known reconnaissance or credential-dumping tool names                |
| Malware IOC match    | `MALWARE-IOC-001`     | Configurable hash, domain, and IP indicators                         |

The malware IOC rule is disabled by default and only contains placeholder indicators.

There is also a correlation rule that raises a `CORRELATED-INCIDENT` alert when the following attack chain is observed for the same user or host:

```text
Brute force → Suspicious login → Privilege escalation
```

See `docs/detection-rules.md` for the complete rule format and instructions for creating your own detections.

## 5. Installation

Clone the repository and create a virtual environment:

```bash
git clone https://github.com/<your-org>/python-siem.git
cd python-siem

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

Then create your environment file:

```bash
cp .env.example .env
```

Open `.env` and replace the development API keys with real, randomly generated values.

For PostgreSQL setup and other deployment options, see `docs/installation.md`.

## 6. Configuration

Configuration is loaded in layers.

The default settings live in:

```text
config/config.yaml
```

Environment variables prefixed with `SIEM_` can override those defaults. See `.env.example` for the available options.

Secrets should always be supplied through environment variables and should **never** be committed to the YAML configuration.

Example configuration:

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

Start the API and dashboard with:

```bash
python -m siem serve
```

By default, the service listens on:

```text
http://127.0.0.1:8000
```

You can generate some synthetic test data with:

```bash
python scripts/generate_test_logs.py --seed 42
python scripts/seed_database.py
```

Then list the generated alerts:

```bash
python -m siem alerts list
```

Once the server is running, you can access:

* API documentation: `http://127.0.0.1:8000/docs`
* Dashboard: `http://127.0.0.1:8000/dashboard`

## 8. Running with Docker

Create your environment file first:

```bash
cp .env.example .env
```

Edit it and set your production-safe secrets, then start the application:

```bash
docker compose up --build
```

By default, Docker publishes the API only to `127.0.0.1:8000` on the host. This means it is **not exposed publicly**.

If you need external access, update the `ports` configuration in `docker-compose.yml` and put the application behind a properly configured reverse proxy with TLS.

## 9. API examples

Set your API key:

```bash
export API_KEY="your-api-key"
```

### Ingest an event

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/events \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "test",
    "source_type": "test",
    "event_type": "authentication_failure",
    "username": "alice",
    "source_ip": "203.0.113.10"
  }'
```

### List high-severity alerts

```bash
curl -s "http://127.0.0.1:8000/api/v1/alerts?severity=high" \
  -H "X-API-Key: $API_KEY"
```

### Search events

```bash
curl -s "http://127.0.0.1:8000/api/v1/events?username=alice&limit=10" \
  -H "X-API-Key: $API_KEY"
```

For the complete API reference, see `docs/api.md`.

## 10. Creating detection rules

One of the main goals of python-siem is to make detection rules easy to add.

Create a new YAML file inside `rules/`:

```yaml
id: AUTH-BRUTE-002
name: Failed VPN Logins
severity: high
event_type: authentication_failure
threshold: 5
window_seconds: 300
group_by:
  - source_ip
enabled: true
```

Then validate the rules:

```bash
python -m siem rules validate
```

You don't need to modify the detection engine itself to add a rule.

See `docs/detection-rules.md` for the complete schema and additional examples.

## 11. Testing

Run the test suite with coverage:

```bash
pytest --cov=siem --cov-report=term-missing
```

Run the code-quality checks:

```bash
ruff check .
mypy siem --ignore-missing-imports
```

You can also validate all detection rules:

```bash
python -m siem rules validate
```

All included test data is synthetic and uses IP addresses from the RFC 5737 documentation ranges.

## 12. Troubleshooting

### `ConfigError: Configuration file not found`

Make sure you're running commands from the repository root.

Alternatively, set:

```bash
SIEM_CONFIG_PATH=/path/to/config.yaml
```

### `API authentication is required but no API keys are configured`

Set `SIEM_API_KEYS` in your `.env` file.

For local development only, you can disable authentication with:

```bash
SIEM_API_REQUIRE_AUTH=false
```

**Do not disable API authentication in production.**

### SQLite reports `database is locked`

SQLite can run into write contention when there are many concurrent writes.

For production or higher-volume deployments, use PostgreSQL instead.

### No alerts are firing

Check the following:

1. Validate the rules:

   ```bash
   python -m siem rules validate
   ```

2. Make sure the rule has:

   ```yaml
   enabled: true
   ```

3. Confirm that the incoming event's `event_type` matches the rule.

4. Check the application logs for ingestion or detection errors.

## 13. Security considerations

python-siem is intended for defensive security monitoring and authorized environments.

Some important security defaults include:

* API-key authentication is enabled by default.
* API keys can be rotated through `SIEM_API_KEYS`.
* Secrets are redacted from application logs.
* Database access uses SQLAlchemy's ORM and parameterized queries rather than raw SQL.
* The syslog listener is disabled by default.
* When enabled, the syslog listener binds to `127.0.0.1` unless explicitly configured otherwise.

For additional hardening guidance and vulnerability reporting, see `SECURITY.md`.

## 14. Limitations

python-siem is intentionally lightweight, so there are a few limitations to be aware of:

* Detection currently runs synchronously during ingestion. Very high-volume deployments should place a queue in front of the ingestion pipeline.
* The Windows parser currently expects a flattened `key=value` export format rather than raw EVTX files.
* The correlation engine currently supports one configurable attack chain rather than arbitrary multi-rule graphs.
* Role-based access control is not currently available; authentication uses static API keys.
* It is not intended to replace a large commercial SIEM in a high-volume enterprise environment.

The project is primarily aimed at small environments, labs, learning, and teams that want an extensible security-monitoring reference implementation.

## 15. Roadmap

Some of the things planned for future releases include:

* Background job queues for high-volume ingestion
* Additional log parsers for cloud providers and web servers
* Fully configurable correlation chains
* Role-based access control
* Alert notifications through email, webhooks, and chat platforms

## 16. Contributing

Contributions are welcome!

Some areas where contributions would be especially useful include:

* New detection rules
* Additional log parsers
* Detection-engine improvements
* Correlation logic
* Documentation
* Testing

See `CONTRIBUTING.md` for contribution guidelines.

The project accepts defensive-security functionality only.

## License

MIT — see `LICENSE` for details.
