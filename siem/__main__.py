"""python-siem command-line interface.

Examples:
    python -m siem --help
    python -m siem serve
    python -m siem ingest --file sample.log --source-type linux_auth
    python -m siem rules list
    python -m siem rules validate
    python -m siem alerts list
    python -m siem events search --source-ip 203.0.113.10
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from siem.collectors.file_collector import FileCollector, resolve_source_label
from siem.database.connection import create_all_tables, init_engine, session_scope
from siem.detection.rules import load_rules_from_directory, validate_rules_directory
from siem.parsers.auth import LinuxAuthParser
from siem.parsers.syslog import SyslogParser
from siem.parsers.windows import WindowsEventParser
from siem.services.alert_service import AlertService
from siem.services.event_service import EventService
from siem.utils.config import get_config
from siem.utils.logging import configure_logging

app = typer.Typer(help="python-siem: a lightweight, open-source SIEM.", no_args_is_help=True)
rules_app = typer.Typer(help="Manage detection rules.", no_args_is_help=True)
alerts_app = typer.Typer(help="Investigate alerts.", no_args_is_help=True)
events_app = typer.Typer(help="Search normalized events.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(alerts_app, name="alerts")
app.add_typer(events_app, name="events")

console = Console()

_PARSERS = {
    "linux_auth": LinuxAuthParser,
    "syslog": SyslogParser,
    "windows_event": WindowsEventParser,
}


def _bootstrap() -> None:
    config = get_config()
    configure_logging(level=config.logging.level, json_format=False)
    init_engine(config.database.url, echo=config.database.echo)
    create_all_tables()


@app.command()
def serve(
    host: str | None = typer.Option(None, help="Override the configured host."),
    port: int | None = typer.Option(None, help="Override the configured port."),
    reload: bool = typer.Option(False, help="Enable auto-reload (development only)."),
) -> None:
    """Start the SIEM REST API and dashboard server."""
    config = get_config()
    uvicorn.run(
        "siem.main:app",
        host=host or config.server.host,
        port=port or config.server.port,
        reload=reload,
    )


@app.command()
def ingest(
    file: Path = typer.Option(..., "--file", exists=True, help="Path to a log file to ingest."),
    source_type: str = typer.Option(
        "linux_auth", "--source-type", help=f"One of: {', '.join(_PARSERS)}"
    ),
    follow: bool = typer.Option(False, "--follow", help="Continue tailing the file for new lines."),
) -> None:
    """Parse and ingest a log file, running detection on each event."""
    _bootstrap()

    parser_cls = _PARSERS.get(source_type)
    if parser_cls is None:
        console.print(f"[red]Unknown source-type '{source_type}'. Choose from: {list(_PARSERS)}[/red]")
        raise typer.Exit(code=1)

    from siem.detection.correlation import CorrelationEngine
    from siem.detection.engine import build_engine

    config = get_config()
    detection_engine = build_engine(config.detection.rules_path) if config.detection.enabled else None
    correlation_engine = (
        CorrelationEngine(window_seconds=config.correlation.window_seconds)
        if config.correlation.enabled
        else None
    )

    collector = FileCollector(file, parser_cls(), poll_interval=2.0)
    source = resolve_source_label(file)

    total = 0
    alerts_total = 0

    def on_event(event_in, src) -> None:
        nonlocal total, alerts_total
        with session_scope() as db:
            service = EventService(db, detection_engine=detection_engine, correlation_engine=correlation_engine)
            result = service.ingest(event_in)
            if not result.duplicate:
                total += 1
                alerts_total += len(result.alert_ids)

    lines = collector.follow() if follow else collector.read_all()
    collector.parse_and_emit(lines, on_event, source=source)

    console.print(f"[green]Ingested {total} event(s), generated {alerts_total} alert(s).[/green]")


@rules_app.command("list")
def rules_list() -> None:
    """List all configured detection rules and whether they are enabled."""
    config = get_config()
    rules = load_rules_from_directory(config.detection.rules_path)
    table = Table(title="Detection Rules")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Event Type")
    table.add_column("Enabled")
    for rule in rules:
        table.add_row(rule.id, rule.name, rule.severity, rule.event_type, str(rule.enabled))
    console.print(table)


@rules_app.command("validate")
def rules_validate() -> None:
    """Validate all detection rule YAML files without loading the full app."""
    config = get_config()
    errors = validate_rules_directory(config.detection.rules_path)
    if not errors:
        console.print("[green]All detection rules are valid.[/green]")
        return
    console.print(f"[red]{len(errors)} rule file(s) failed validation:[/red]")
    for err in errors:
        console.print(f"  - {err}")
    raise typer.Exit(code=1)


@alerts_app.command("list")
def alerts_list(
    severity: str | None = typer.Option(None),
    status_filter: str | None = typer.Option(None, "--status"),
    limit: int = typer.Option(20, "--limit"),
) -> None:
    """List recent alerts, optionally filtered by severity/status."""
    _bootstrap()
    with session_scope() as db:
        service = AlertService(db)
        alerts, total = service.search(severity=severity, status=status_filter, limit=limit)
        table = Table(title=f"Alerts (showing {len(alerts)} of {total})")
        table.add_column("Alert ID")
        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Risk")
        table.add_column("Status")
        table.add_column("Title")
        for a in alerts:
            table.add_row(a.alert_id[:8], a.rule_id, a.severity, str(a.risk_score), a.status, a.title)
        console.print(table)


@events_app.command("search")
def events_search(
    source_ip: str | None = typer.Option(None, "--source-ip"),
    username: str | None = typer.Option(None, "--username"),
    event_type: str | None = typer.Option(None, "--event-type"),
    limit: int = typer.Option(20, "--limit"),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON instead of a table."),
) -> None:
    """Search normalized security events."""
    _bootstrap()
    with session_scope() as db:
        service = EventService(db)
        events, total = service.search(
            source_ip=source_ip, username=username, event_type=event_type, limit=limit
        )
        if as_json:
            console.print_json(
                json.dumps(
                    [
                        {
                            "event_id": e.event_id,
                            "timestamp": e.timestamp.isoformat(),
                            "event_type": e.event_type,
                            "source_ip": e.source_ip,
                            "username": e.username,
                            "message": e.message,
                        }
                        for e in events
                    ]
                )
            )
            return
        table = Table(title=f"Events (showing {len(events)} of {total})")
        table.add_column("Timestamp")
        table.add_column("Type")
        table.add_column("Source IP")
        table.add_column("Username")
        table.add_column("Message")
        for e in events:
            table.add_row(
                e.timestamp.isoformat(), e.event_type, e.source_ip or "-", e.username or "-",
                (e.message or "")[:60],
            )
        console.print(table)


if __name__ == "__main__":
    app()
