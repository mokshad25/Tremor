"""
TREMOR — API route tests against a real miner and engine (no lifespan, no database).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.clock import FakeClock
from app.core.engine import DetectionEngine
from app.core.templates import TemplateMiner
from app.ingest.parser import LogEvent
from app.main import create_app
from app.sinks.ws import ws_manager
from tests.detection_helpers import make_settings

if TYPE_CHECKING:
    from app.core.alerts import Alert


async def test_templates_lists_top_templates() -> None:
    app = create_app()
    miner = TemplateMiner(FakeClock(start=0.0))
    for k in range(3):
        miner.add_message(f"Payment ok in {k} ms", service="svc", ts=float(k))
    app.state.miner = miner
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/templates")
    assert resp.status_code == 200
    [template] = resp.json()["templates"]
    assert template["count"] == 3
    assert template["rarity"] == 1.0


def engine_with_incident() -> DetectionEngine:
    engine = DetectionEngine(make_settings(), service="svc")
    for k in range(20):  # 100% errors: CRITICAL even while learning
        engine.observe(LogEvent(ts=0.0, level="ERROR", service="svc", message="boom"), k / 20)
    engine.tick(1.0)
    return engine


async def test_active_alerts_is_not_taken_for_an_alert_id() -> None:
    app = create_app()
    app.state.engines = {"svc": engine_with_incident()}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/alerts/active")
    body = resp.json()
    assert body["total"] == 1
    assert body["alerts"][0]["signal_type"] == "ERROR_RATE"


class NullRepo:
    async def save(self, alert: Alert) -> None:
        pass


@pytest.mark.parametrize(("action", "status"), [("ack", "ACKED"), ("silence", "SILENCED")])
async def test_ack_and_silence_are_broadcast(
    action: str, status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[dict[str, Any]] = []

    async def record(alert: dict[str, Any]) -> None:
        sent.append(alert)

    monkeypatch.setattr(ws_manager, "broadcast_alert", record)
    app = create_app()
    engine = engine_with_incident()
    app.state.engines = {"svc": engine}
    app.state.alert_repo = NullRepo()
    incident_id = engine.active(1.0)[0].incident_id
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(f"/api/alerts/{incident_id}/{action}")
    assert resp.json()["status"] == status
    assert sent == [resp.json()]
