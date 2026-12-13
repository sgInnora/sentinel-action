"""
Security Audit Logger
=====================
Records security-relevant events to database and structured log.
Covers: authentication, authorization, data access, analysis actions.

Usage:
    from src.core.audit import audit_log
    audit_log.auth("login_success", user_id="u123", ip="1.2.3.4")
    audit_log.access("file_downloaded", resource="report.pdf", tenant_id="t1")
"""

import json
import logging
import os
import time
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, Optional


logger = logging.getLogger("audit")


class AuditCategory(StrEnum):
    AUTH = "auth"
    ACCESS = "access"
    ANALYSIS = "analysis"
    ADMIN = "admin"
    SECURITY = "security"
    AI = "ai"


class AuditSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AuditLogger:
    """Structured audit log with file-based persistence.

    Events are written as JSON-lines to an append-only audit log file,
    and also emitted via the standard logging system for forwarding
    to external collectors (ELK, Loki, etc).
    """

    def __init__(self, log_dir: Optional[str] = None) -> None:
        self._log_dir = Path(log_dir or os.getenv("AUDIT_LOG_DIR", "data/audit"))
        try:
            self._log_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            self._log_dir = Path("/tmp/audit")
            self._log_dir.mkdir(parents=True, exist_ok=True)
        self._log_file = self._log_dir / "audit.jsonl"

    def _emit(
        self,
        category: AuditCategory,
        event: str,
        severity: AuditSeverity = AuditSeverity.INFO,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Write an audit event."""
        record = {
            "timestamp": datetime.now(UTC).isoformat(),
            "category": category.value,
            "event": event,
            "severity": severity.value,
            **{k: v for k, v in kwargs.items() if v is not None},
        }

        # File persistence (append-only JSONL)
        try:
            with open(self._log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError as e:
            logger.error(f"audit_write_failed: {e}")

        # Structured log emission
        log_fn = logger.warning if severity == AuditSeverity.CRITICAL else logger.info
        log_fn(f"audit:{category.value}:{event}", extra={"audit": record})

        return record

    # --- Convenience methods ---

    def auth(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log authentication event (login, logout, token refresh, failure)."""
        severity = AuditSeverity.WARNING if "fail" in event.lower() else AuditSeverity.INFO
        return self._emit(AuditCategory.AUTH, event, severity, **kwargs)

    def access(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log data access event (read, download, export)."""
        return self._emit(AuditCategory.ACCESS, event, **kwargs)

    def analysis(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log analysis event (start, complete, fail)."""
        severity = AuditSeverity.WARNING if "fail" in event.lower() else AuditSeverity.INFO
        return self._emit(AuditCategory.ANALYSIS, event, severity, **kwargs)

    def admin(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log administrative event (config change, user management)."""
        return self._emit(AuditCategory.ADMIN, event, AuditSeverity.WARNING, **kwargs)

    def security(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log security event (guardrail trigger, rate limit, suspicious activity)."""
        return self._emit(AuditCategory.SECURITY, event, AuditSeverity.CRITICAL, **kwargs)

    def ai(self, event: str, **kwargs: Any) -> Dict[str, Any]:
        """Log AI service event (prompt injection blocked, output validated)."""
        severity = AuditSeverity.WARNING if "block" in event.lower() else AuditSeverity.INFO
        return self._emit(AuditCategory.AI, event, severity, **kwargs)


# Singleton instance
audit_log = AuditLogger()
