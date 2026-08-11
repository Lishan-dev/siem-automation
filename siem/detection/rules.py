"""Loading and validating detection rules from YAML files on disk."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from siem.models.rule import DetectionRule
from siem.utils.logging import get_logger

logger = get_logger(__name__)


class RuleLoadError(Exception):
    """Raised when a rule file is invalid YAML or fails schema validation."""


def load_rule_file(path: Path) -> DetectionRule:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise RuleLoadError(f"Invalid YAML in rule file '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise RuleLoadError(f"Rule file '{path}' must contain a YAML mapping at the root.")

    try:
        return DetectionRule.model_validate(data)
    except ValidationError as exc:
        raise RuleLoadError(f"Rule file '{path}' failed validation: {exc}") from exc


def load_rules_from_directory(directory: str | Path) -> list[DetectionRule]:
    """Load all *.yaml/*.yml rule files from a directory.

    Invalid individual rule files are logged and skipped rather than crashing
    startup, so one bad rule doesn't take down the whole detection engine.
    """
    dir_path = Path(directory)
    if not dir_path.exists():
        logger.warning("Detection rules directory does not exist: %s", dir_path)
        return []

    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for file_path in sorted(dir_path.glob("*.y*ml")):
        try:
            rule = load_rule_file(file_path)
        except RuleLoadError as exc:
            logger.error("Skipping invalid detection rule file: %s", exc)
            continue
        if rule.id in seen_ids:
            logger.error("Duplicate rule id '%s' found in %s; skipping", rule.id, file_path)
            continue
        seen_ids.add(rule.id)
        rules.append(rule)

    logger.info("Loaded %d detection rule(s) from %s", len(rules), dir_path)
    return rules


def validate_rules_directory(directory: str | Path) -> list[str]:
    """Validate all rule files, returning a list of human-readable error messages
    (empty list means everything is valid). Used by `siem rules validate`."""
    dir_path = Path(directory)
    errors: list[str] = []
    if not dir_path.exists():
        return [f"Rules directory does not exist: {dir_path}"]
    for file_path in sorted(dir_path.glob("*.y*ml")):
        try:
            load_rule_file(file_path)
        except RuleLoadError as exc:
            errors.append(str(exc))
    return errors
