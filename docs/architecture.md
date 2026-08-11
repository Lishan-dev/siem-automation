# Architecture

## Overview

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

## Components

### Collectors (`siem/collectors/`)
Responsible for getting raw log data into the system:
- `file_collector.py` - reads files once or tails them for new lines, tolerating rotation and temporarily-missing files.
- `syslog_collector.py` - optional UDP/TCP listener, disabled by default, bound to `127.0.0.1` unless reconfigured.
- `json_collector.py` - helper for JSON-lines log files; the primary JSON ingestion path is the `POST /api/v1/events` REST endpoint itself.

### Parsers (`siem/parsers/`)
Convert raw log lines into the normalized `EventIn` schema. Each parser is independent and raises `ParseError` for malformed lines rather than crashing, so collectors can skip bad lines and keep processing.

### Normalized event model (`siem/models/event.py`)
A single schema (see `docs/architecture.md#normalized-event-schema` below) that all sources are mapped into, stored with UTC timestamps.

### Database (`siem/database/`)
- `connection.py` sets up the SQLAlchemy engine/session (SQLite by default, PostgreSQL via `SIEM_DATABASE_URL`).
- `repository.py` is the only place that issues queries; everything goes through the ORM query builder (parameterized - no raw SQL string interpolation), which prevents SQL injection.

### Detection engine (`siem/detection/engine.py`)
Event-triggered: each time an event is stored, the engine looks up rules registered for that event type and re-evaluates the relevant group/window. This avoids needing a separate polling scheduler for correctness at the scale this project targets. Rules are simple, transparent, and loaded from YAML (`siem/detection/rules.py`), never from an opaque model.

### Correlation engine (`siem/detection/correlation.py`)
Looks for a configured sequence of rule IDs (default: brute force → suspicious login → privilege escalation) firing for the same user/host within a time window, and raises a single, higher-severity "correlated incident" alert referencing the underlying alerts/events - avoiding duplicate incident alerts for the same underlying chain.

### Risk scoring (`siem/detection/severity.py`)
A transparent, documented weighted-sum formula (see `docs/detection-rules.md`) - deliberately not a machine-learning black box.

### Services (`siem/services/`)
Thin orchestration layer between the API/CLI and the database + detection/correlation engines: `EventService` (ingest + search + retention), `AlertService` (search/update), `ReportService` (dashboard aggregates).

### API (`siem/api/`) and CLI (`siem/__main__.py`)
Two front doors to the same services layer. The REST API is used for ingestion, search, and the dashboard; the CLI is convenient for local operators and scripting.

## Why event-triggered detection instead of a queue/worker pool?

The initial version intentionally keeps the architecture understandable: detection runs synchronously as part of event ingestion, inside the same request/CLI call. For the event volumes this project targets (a single host or small fleet), this keeps behavior easy to reason about and test. If you need to scale ingestion throughput, the natural extension point is to move the call to `EventService.ingest()` behind a queue (e.g. Redis/RQ, Celery, or a simple `asyncio.Queue` background task) without changing any detection/correlation logic - the engine only depends on a database session and an `EventORM` instance.

## Normalized event schema

| Field | Type | Notes |
|---|---|---|
| `event_id` | string | UUID if not supplied by the source |
| `timestamp` | datetime (UTC) | Naive timestamps are assumed UTC |
| `source` | string | Origin identifier (file path, syslog peer, etc.) |
| `source_type` | string | `linux_auth`, `syslog`, `windows_event`, `json`, ... |
| `event_type` | enum | See `EventType` in `siem/models/event.py` |
| `severity` | enum | `info`/`low`/`medium`/`high`/`critical` |
| `username`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `hostname`, `process_name` | | Optional, populated when known |
| `action`, `status`, `message` | string | Human-readable context |
| `raw_log` | string | Original line, for investigation |
| `metadata` | JSON object | Source-specific extra fields |
