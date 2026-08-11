"""Tests for the REST API endpoints."""

from __future__ import annotations

from datetime import UTC, datetime


class TestHealthEndpoint:
    def test_health_ok(self, api_client):
        resp = api_client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


class TestEventIngestionEndpoint:
    def test_ingest_valid_event(self, api_client):
        payload = {
            "source": "unit-test",
            "source_type": "test",
            "event_type": "authentication_failure",
            "username": "alice",
            "source_ip": "203.0.113.10",
            "message": "test failed login",
        }
        resp = api_client.post("/api/v1/events", json=payload)
        assert resp.status_code == 201
        body = resp.json()
        assert body["status"] == "accepted"
        assert body["event_id"]

    def test_ingest_invalid_event_returns_422(self, api_client):
        resp = api_client.post("/api/v1/events", json={"source_type": "test"})  # missing required fields
        assert resp.status_code == 422

    def test_ingest_invalid_event_type_returns_422(self, api_client):
        payload = {"source": "x", "source_type": "test", "event_type": "not_a_type"}
        resp = api_client.post("/api/v1/events", json=payload)
        assert resp.status_code == 422

    def test_duplicate_event_id_is_handled_gracefully(self, api_client):
        payload = {
            "event_id": "fixed-id-123",
            "source": "unit-test",
            "source_type": "test",
            "event_type": "authentication_success",
        }
        first = api_client.post("/api/v1/events", json=payload)
        assert first.status_code == 201
        second = api_client.post("/api/v1/events", json=payload)
        assert second.status_code == 201
        assert second.json()["status"] == "duplicate"

    def test_brute_force_scenario_generates_alert(self, api_client):
        for i in range(5):
            payload = {
                "event_id": f"brute-api-{i}",
                "source": "unit-test",
                "source_type": "test",
                "event_type": "authentication_failure",
                "username": "targetuser",
                "source_ip": "203.0.113.40",
                "timestamp": datetime(2026, 1, 1, 12, 0, i * 10, tzinfo=UTC).isoformat(),
            }
            resp = api_client.post("/api/v1/events", json=payload)
            assert resp.status_code == 201

        alerts_resp = api_client.get("/api/v1/alerts", params={"rule_id": "AUTH-BRUTE-001"})
        assert alerts_resp.status_code == 200
        assert len(alerts_resp.json()) >= 1


class TestEventSearchEndpoint:
    def test_search_with_filters_and_pagination(self, api_client):
        for i in range(3):
            api_client.post(
                "/api/v1/events",
                json={
                    "event_id": f"search-{i}",
                    "source": "unit-test",
                    "source_type": "test",
                    "event_type": "authentication_success",
                    "username": "searchuser",
                    "source_ip": "192.0.2.50",
                },
            )
        resp = api_client.get("/api/v1/events", params={"username": "searchuser", "limit": 2})
        assert resp.status_code == 200
        assert len(resp.json()) == 2

    def test_get_single_event(self, api_client):
        api_client.post(
            "/api/v1/events",
            json={
                "event_id": "single-event-1",
                "source": "unit-test",
                "source_type": "test",
                "event_type": "authentication_success",
            },
        )
        resp = api_client.get("/api/v1/events/single-event-1")
        assert resp.status_code == 200
        assert resp.json()["event_id"] == "single-event-1"

    def test_get_missing_event_returns_404(self, api_client):
        resp = api_client.get("/api/v1/events/does-not-exist")
        assert resp.status_code == 404


class TestAlertEndpoints:
    def _create_priv_esc_alert(self, api_client) -> None:
        api_client.post(
            "/api/v1/events",
            json={
                "event_id": "priv-api-1",
                "source": "unit-test",
                "source_type": "test",
                "event_type": "privilege_change",
                "severity": "high",
                "username": "privuser",
                "hostname": "host01.test.local",
            },
        )

    def test_list_and_filter_alerts(self, api_client):
        self._create_priv_esc_alert(api_client)
        resp = api_client.get("/api/v1/alerts", params={"severity": "high"})
        assert resp.status_code == 200
        assert any(a["rule_id"] == "PRIV-ESC-001" for a in resp.json())

    def test_get_and_update_alert_status(self, api_client):
        self._create_priv_esc_alert(api_client)
        list_resp = api_client.get("/api/v1/alerts", params={"rule_id": "PRIV-ESC-001"})
        alert_id = list_resp.json()[0]["alert_id"]

        get_resp = api_client.get(f"/api/v1/alerts/{alert_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["status"] == "NEW"

        patch_resp = api_client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "INVESTIGATING"})
        assert patch_resp.status_code == 200
        assert patch_resp.json()["status"] == "INVESTIGATING"

    def test_update_missing_alert_returns_404(self, api_client):
        resp = api_client.patch("/api/v1/alerts/does-not-exist", json={"status": "RESOLVED"})
        assert resp.status_code == 404

    def test_invalid_status_value_returns_422(self, api_client):
        self._create_priv_esc_alert(api_client)
        list_resp = api_client.get("/api/v1/alerts", params={"rule_id": "PRIV-ESC-001"})
        alert_id = list_resp.json()[0]["alert_id"]
        resp = api_client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "NOT_A_REAL_STATUS"})
        assert resp.status_code == 422


class TestReportsEndpoint:
    def test_summary_endpoint(self, api_client):
        api_client.post(
            "/api/v1/events",
            json={
                "event_id": "report-1",
                "source": "unit-test",
                "source_type": "test",
                "event_type": "authentication_success",
                "username": "reportuser",
            },
        )
        resp = api_client.get("/api/v1/reports/summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_events"] >= 1
        assert "alerts_by_severity" in body
