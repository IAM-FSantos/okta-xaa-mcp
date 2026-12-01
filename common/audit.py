"""Structured audit logging: one JSON line per security decision.

Every line records both the human (`sub`) and the agent (`client_id`), so you can always answer
"who did this, and through which agent?".
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from common.config import PROJECT_ROOT

_LOG_DIR = PROJECT_ROOT / "logs"
_logger = logging.getLogger("audit")


def _ensure_handler() -> None:
    if _logger.handlers:
        return
    _LOG_DIR.mkdir(exist_ok=True)
    file_handler = logging.FileHandler(Path(_LOG_DIR / "audit.jsonl"), encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("AUDIT %(message)s"))
    _logger.addHandler(file_handler)
    _logger.addHandler(console)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False


def audit(component: str, event: str, outcome: str, **fields: Any) -> None:
    _ensure_handler()
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "component": component,
        "event": event,
        "outcome": outcome,
        **fields,
    }
    _logger.info(json.dumps(record, default=str))
