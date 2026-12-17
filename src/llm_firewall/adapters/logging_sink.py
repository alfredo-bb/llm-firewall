"""Writes one JSON line per request. Phase 3 adds a Langfuse sink next to this one."""

import json
import logging
from dataclasses import asdict

from llm_firewall.core.models import SecurityEvent

logger = logging.getLogger("llm_firewall.events")


class LoggingSink:
    def record(self, event: SecurityEvent) -> None:
        logger.info(json.dumps(asdict(event), ensure_ascii=False))
