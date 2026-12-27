"""
TREMOR — Tests for the pipeline's per-line and per-tick steps (app.main).
"""

from __future__ import annotations

import sqlite3
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy.exc import OperationalError
from structlog.testing import capture_logs

from app.clock import FakeClock
from app.core.engine import DetectionEngine
from app.core.templates import TemplateMiner
from app.ingest.parser import LogEvent
from app.main import _mine, _run_tick
from tests.detection_helpers import make_settings

if TYPE_CHECKING:
    from app.core.alerts import Alert
    from app.db.repository import AlertRepository
    from app.sinks.base import SinkWorker


class FailingRepo:
    """Every save fails the way a read-only SQLite file does."""

    async def save(self, alert: Alert) -> None:
        raise OperationalError(
            "INSERT INTO alerts ...",
            {"reason": alert.reason},
            sqlite3.OperationalError("attempt to write a readonly database"),
        )


class RecordingSink:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def enqueue(self, alert: dict[str, Any]) -> None:
        self.sent.append(alert)


async def test_failed_save_is_logged_and_alert_still_reaches_sinks() -> None:
    engine = DetectionEngine(make_settings(), service="svc")
    for k in range(20):  # 100% errors: CRITICAL even while learning
        engine.observe(LogEvent(ts=0.0, level="ERROR", service="svc", message="boom"), k / 20)
    sink = RecordingSink()

    with capture_logs() as logs:
        await _run_tick(
            {"svc": engine},
            1.0,
            cast("list[SinkWorker]", [sink]),
            cast("AlertRepository", FailingRepo()),
        )

    [sent] = sink.sent
    [entry] = [e for e in logs if e["event"] == "alert.save_failed"]
    assert entry["log_level"] == "error"
    assert entry["alert_id"] == sent["id"]
    assert entry["error_type"] == "OperationalError"
    assert entry["error"] == "attempt to write a readonly database"  # no SQL, no row values


def test_replayed_logs_can_still_contain_new_templates() -> None:
    """Lines written long before they are read: the wall clock is a year ahead."""
    miner = TemplateMiner(FakeClock(start=365 * 86400.0), warmup_seconds=300)

    def line(ts: float, message: str) -> LogEvent:
        return LogEvent(ts=ts, level="INFO", service="svc", message=message)

    assert _mine(miner, line(0.0, "ok"))[1] is False
    assert _mine(miner, line(301.0, "Connection refused to ledger-db"))[1] is True
    assert _mine(miner, line(302.0, "ok"))[1] is False
