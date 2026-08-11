"""Application configuration loading.

Configuration is layered:
  1. Defaults defined in this module.
  2. Values from a YAML file (config/config.yaml by default).
  3. Environment variables (highest precedence), which is where secrets belong.

No secret values (API keys, DB passwords) should ever be committed to the YAML
configuration file - use environment variables or a local, git-ignored .env file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

load_dotenv()  # loads .env if present; never overwrites already-set env vars by default

DEFAULT_CONFIG_PATH = Path(os.environ.get("SIEM_CONFIG_PATH", "config/config.yaml"))


class ConfigError(Exception):
    """Raised when configuration is missing or invalid."""


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(
            f"Configuration file not found at '{path}'. "
            "Copy config/config.yaml (see repository README) or set SIEM_CONFIG_PATH."
        )
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in configuration file '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Configuration file '{path}' must contain a YAML mapping at the root.")
    return data


@dataclass
class DatabaseConfig:
    url: str = "sqlite:///./data/siem.db"
    echo: bool = False


@dataclass
class DetectionConfig:
    enabled: bool = True
    rules_path: str = "./rules"
    evaluation_interval_seconds: int = 10


@dataclass
class CorrelationConfig:
    enabled: bool = True
    window_seconds: int = 900


@dataclass
class ApiConfig:
    require_auth: bool = True
    rate_limit_per_minute: int = 120
    secret_key: str = "changeme-generate-a-long-random-secret"
    api_keys: list[str] = field(default_factory=list)


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8000


@dataclass
class SyslogConfig:
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 5140
    protocol: str = "udp"


@dataclass
class LoggingConfig:
    level: str = "INFO"
    json: bool = True


@dataclass
class RetentionConfig:
    events_days: int = 30
    alerts_days: int = 365


@dataclass
class AppConfig:
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    api: ApiConfig = field(default_factory=ApiConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    syslog: SyslogConfig = field(default_factory=SyslogConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    retention: RetentionConfig = field(default_factory=RetentionConfig)
    raw: dict[str, Any] = field(default_factory=dict)


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def load_config(path: Path | str | None = None) -> AppConfig:
    """Load configuration from YAML with environment-variable overrides."""
    yaml_path = Path(path) if path else DEFAULT_CONFIG_PATH
    data = _load_yaml(yaml_path)

    db = data.get("database", {}) or {}
    detection = data.get("detection", {}) or {}
    correlation = data.get("correlation", {}) or {}
    api = data.get("api", {}) or {}
    server = data.get("server", {}) or {}
    syslog = data.get("syslog", {}) or {}
    logging_cfg = data.get("logging", {}) or {}
    retention = data.get("retention", {}) or {}

    api_keys_env = os.environ.get("SIEM_API_KEYS", "")
    api_keys = [k.strip() for k in api_keys_env.split(",") if k.strip()] or api.get("api_keys", [])

    config = AppConfig(
        database=DatabaseConfig(
            url=os.environ.get("SIEM_DATABASE_URL", db.get("url", "sqlite:///./data/siem.db")),
            echo=_env_bool("SIEM_DATABASE_ECHO", bool(db.get("echo", False))),
        ),
        detection=DetectionConfig(
            enabled=_env_bool("SIEM_DETECTION_ENABLED", bool(detection.get("enabled", True))),
            rules_path=os.environ.get("SIEM_RULES_PATH", detection.get("rules_path", "./rules")),
            evaluation_interval_seconds=int(
                os.environ.get(
                    "SIEM_EVAL_INTERVAL", detection.get("evaluation_interval_seconds", 10)
                )
            ),
        ),
        correlation=CorrelationConfig(
            enabled=_env_bool("SIEM_CORRELATION_ENABLED", bool(correlation.get("enabled", True))),
            window_seconds=int(
                os.environ.get("SIEM_CORRELATION_WINDOW", correlation.get("window_seconds", 900))
            ),
        ),
        api=ApiConfig(
            require_auth=_env_bool("SIEM_API_REQUIRE_AUTH", bool(api.get("require_auth", True))),
            rate_limit_per_minute=int(
                os.environ.get(
                    "SIEM_RATE_LIMIT_PER_MINUTE", api.get("rate_limit_per_minute", 120)
                )
            ),
            secret_key=os.environ.get(
                "SIEM_API_SECRET_KEY", "changeme-generate-a-long-random-secret"
            ),
            api_keys=api_keys,
        ),
        server=ServerConfig(
            host=os.environ.get("SIEM_HOST", server.get("host", "127.0.0.1")),
            port=int(os.environ.get("SIEM_PORT", server.get("port", 8000))),
        ),
        syslog=SyslogConfig(
            enabled=_env_bool("SIEM_SYSLOG_ENABLED", bool(syslog.get("enabled", False))),
            host=os.environ.get("SIEM_SYSLOG_HOST", syslog.get("host", "127.0.0.1")),
            port=int(os.environ.get("SIEM_SYSLOG_PORT", syslog.get("port", 5140))),
            protocol=os.environ.get("SIEM_SYSLOG_PROTOCOL", syslog.get("protocol", "udp")),
        ),
        logging=LoggingConfig(
            level=os.environ.get("SIEM_LOG_LEVEL", logging_cfg.get("level", "INFO")),
            json=_env_bool("SIEM_LOG_JSON", bool(logging_cfg.get("json", True))),
        ),
        retention=RetentionConfig(
            events_days=int(retention.get("events_days", 30)),
            alerts_days=int(retention.get("alerts_days", 365)),
        ),
        raw=data,
    )
    return config


@lru_cache(maxsize=1)
def get_config() -> AppConfig:
    """Cached accessor for application configuration."""
    return load_config()
