"""Optional syslog network listener (UDP or TCP).

Disabled by default. When enabled via configuration, binds only to the
configured host/port (default 127.0.0.1) so the SIEM does not expose an
unnecessary network service to the outside world unless explicitly opted in.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable

from siem.models.event import EventIn
from siem.parsers.base import ParseError
from siem.parsers.syslog import SyslogParser
from siem.utils.logging import get_logger

logger = get_logger(__name__)

EventCallback = Callable[[EventIn, str], None]


class SyslogCollector:
    """Listens for syslog messages over UDP or TCP and normalizes them."""

    def __init__(self, host: str, port: int, protocol: str = "udp"):
        if protocol not in ("udp", "tcp"):
            raise ValueError("protocol must be 'udp' or 'tcp'")
        self.host = host
        self.port = port
        self.protocol = protocol
        self.parser = SyslogParser()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _handle_line(self, raw: str, source: str, on_event: EventCallback) -> None:
        try:
            event = self.parser.parse_line(raw, source=source)
        except ParseError as exc:
            logger.warning("Failed to parse syslog message from %s: %s", source, exc)
            return
        except Exception:  # noqa: BLE001
            logger.exception("Unexpected error parsing syslog message from %s", source)
            return
        if event is not None:
            on_event(event, source)

    def run_udp(self, on_event: EventCallback) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(1.0)
        self._sock = sock
        logger.info("Syslog UDP listener started on %s:%s", self.host, self.port)
        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except TimeoutError:
                    continue
                except OSError:
                    break
                raw = data.decode("utf-8", errors="replace")
                self._handle_line(raw, source=f"syslog-udp:{addr[0]}", on_event=on_event)
        finally:
            sock.close()

    def run_tcp(self, on_event: EventCallback) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(5)
        sock.settimeout(1.0)
        self._sock = sock
        logger.info("Syslog TCP listener started on %s:%s", self.host, self.port)
        try:
            while not self._stop_event.is_set():
                try:
                    conn, addr = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    buffer = b""
                    conn.settimeout(5.0)
                    try:
                        while True:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            buffer += chunk
                    except TimeoutError:
                        pass
                    for raw_line in buffer.decode("utf-8", errors="replace").splitlines():
                        self._handle_line(
                            raw_line, source=f"syslog-tcp:{addr[0]}", on_event=on_event
                        )
        finally:
            sock.close()

    def run(self, on_event: EventCallback) -> None:
        if self.protocol == "udp":
            self.run_udp(on_event)
        else:
            self.run_tcp(on_event)
