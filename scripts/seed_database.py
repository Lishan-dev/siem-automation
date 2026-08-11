#!/usr/bin/env python3
"""Seed the SIEM database with synthetic events by ingesting a generated test
log through the full parser + detection + correlation pipeline.

Usage:
    python scripts/seed_database.py
    python scripts/seed_database.py --log data/sample_auth.log
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from siem.collectors.file_collector import FileCollector, resolve_source_label  # noqa: E402
from siem.database.connection import create_all_tables, init_engine, session_scope  # noqa: E402
from siem.detection.correlation import CorrelationEngine  # noqa: E402
from siem.detection.engine import build_engine  # noqa: E402
from siem.parsers.auth import LinuxAuthParser  # noqa: E402
from siem.services.event_service import EventService  # noqa: E402
from siem.utils.config import get_config  # noqa: E402
from siem.utils.logging import configure_logging  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", default="data/sample_auth.log")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Log file {log_path} not found; generating it first...")
        subprocess.run(
            [sys.executable, "scripts/generate_test_logs.py", "--output", str(log_path), "--seed", "42"],
            check=True,
        )

    config = get_config()
    configure_logging(level=config.logging.level, json_format=False)
    init_engine(config.database.url, echo=False)
    create_all_tables()

    detection_engine = build_engine(config.detection.rules_path)
    correlation_engine = CorrelationEngine(window_seconds=config.correlation.window_seconds)

    collector = FileCollector(log_path, LinuxAuthParser())
    source = resolve_source_label(log_path)

    ingested = 0
    alerts = 0

    def on_event(event_in, src) -> None:
        nonlocal ingested, alerts
        with session_scope() as db:
            service = EventService(db, detection_engine=detection_engine, correlation_engine=correlation_engine)
            result = service.ingest(event_in)
            if not result.duplicate:
                ingested += 1
                alerts += len(result.alert_ids)

    collector.parse_and_emit(collector.read_all(), on_event, source=source)
    print(f"Seeded database with {ingested} events, generated {alerts} alerts.")
    print("Run 'python -m siem alerts list' or start the API with 'python -m siem serve' to explore.")


if __name__ == "__main__":
    main()
