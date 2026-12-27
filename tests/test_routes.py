"""
TREMOR — API route tests against a real miner and engine (no lifespan, no database).
"""

from __future__ import annotations

from httpx import ASGITransport, AsyncClient

from app.clock import FakeClock
from app.core.engine import DetectionEngine
from app.core.templates import TemplateMiner
from app.ingest.parser import LogEvent
from app.main import create_app
from tests.detection_helpers import make_settings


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


async def test_active_alerts_is_not_taken_for_an_alert_id() -> None:
    app = create_app()
    engine = DetectionEngine(make_settings(), service="svc")
    for k in range(20):  # 100% errors: CRITICAL even while learning
        engine.observe(LogEvent(ts=0.0, level="ERROR", service="svc", message="boom"), k / 20)
    engine.tick(1.0)
    app.state.engines = {"svc": engine}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/alerts/active")
    body = resp.json()
    assert body["total"] == 1
    assert body["alerts"][0]["signal_type"] == "ERROR_RATE"
