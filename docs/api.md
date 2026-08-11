# API Reference

Full interactive documentation is available at `/docs` (Swagger UI) and `/redoc` when the server is running.

All endpoints except `/health` require an `X-API-Key` header when `api.require_auth` is `true` (the default).

## Health

```
GET /health
```
Unauthenticated. Returns `{"status": "ok", "database": "ok"}`.

## Events

### Ingest an event
```
POST /api/v1/events
X-API-Key: <key>
Content-Type: application/json

{
  "source": "webserver01",
  "source_type": "linux_auth",
  "event_type": "authentication_failure",
  "username": "alice",
  "source_ip": "203.0.113.10",
  "message": "Failed password for alice from 203.0.113.10 port 51522"
}
```
Returns `201 Created` with `{"status": "accepted", "event_id": "...", "alerts_generated": [...]}`, or `{"status": "duplicate", ...}` if the `event_id` was already ingested.

### Search events
```
GET /api/v1/events?username=alice&source_ip=203.0.113.10&limit=50&offset=0
```
Supports filters: `start_time`, `end_time`, `event_type`, `source_ip`, `destination_ip`, `username`, `hostname`, `severity`, `source_type`, plus `limit`/`offset` pagination.

### Get a single event
```
GET /api/v1/events/{event_id}
```

## Alerts

### List / filter alerts
```
GET /api/v1/alerts?severity=high&status=NEW&rule_id=AUTH-BRUTE-001
```
Supports filters: `severity`, `status`, `start_time`, `end_time`, `source_ip`, `username`, `rule_id`, plus `limit`/`offset`.

### Get a single alert
```
GET /api/v1/alerts/{alert_id}
```

### Update an alert
```
PATCH /api/v1/alerts/{alert_id}
Content-Type: application/json

{"status": "INVESTIGATING", "notes": "Confirmed with the user, resetting credentials."}
```
Valid statuses: `NEW`, `ACKNOWLEDGED`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`.

## Reports

### Dashboard summary
```
GET /api/v1/reports/summary?hours=24
```
Returns event/alert volume, alerts by severity, top source IPs/usernames/event types, rule match counts, and recent alerts.

## Example: curl walkthrough

```bash
export API_KEY="changeme-dev-api-key"

curl -s -X POST http://127.0.0.1:8000/api/v1/events \
  -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"source":"test","source_type":"test","event_type":"authentication_failure","username":"alice","source_ip":"203.0.113.10"}'

curl -s "http://127.0.0.1:8000/api/v1/alerts?severity=high" -H "X-API-Key: $API_KEY"

curl -s -X PATCH http://127.0.0.1:8000/api/v1/alerts/<alert_id> \
  -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"status":"RESOLVED"}'
```
