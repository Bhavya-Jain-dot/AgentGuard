"""Database-backed append-only audit event writer."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agentguard.audit.chain import GENESIS_HASH, event_hash
from agentguard.db.models import AuditEvent


def redact_details(details: dict[str, Any]) -> dict[str, Any]:
    """Remove values under common secret-bearing keys before persistence."""
    sensitive = ("password", "secret", "token", "api_key", "authorization", "private_key")
    return {key: "[REDACTED]" if any(part in key.lower() for part in sensitive) else value for key, value in details.items()}


def append_event(db: Session, *, session_id: str, user_id: str, agent_id: str, stage: str, decision: str, risk_score: float = 0.0, rule_id: str = "", details: dict[str, Any] | None = None, hmac_key: str = "") -> AuditEvent:
    """Append and commit one event linked to the most recent event."""
    last = db.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1))
    prev_hash = last.hash if last else GENESIS_HASH
    timestamp = datetime.now(UTC).replace(tzinfo=None)
    clean_details = redact_details(details or {})
    payload = {"timestamp": timestamp.isoformat(), "session_id": session_id, "user_id": user_id, "agent_id": agent_id, "stage": stage, "decision": decision, "risk_score": risk_score, "rule_id": rule_id, "details": clean_details, "prev_hash": prev_hash}
    digest = event_hash(payload, prev_hash, hmac_key)
    row = AuditEvent(**payload, timestamp=timestamp, hash=digest)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def verify_database(db: Session, hmac_key: str = "") -> dict[str, Any]:
    """Recompute all persisted links and event digests."""
    from agentguard.audit.chain import verify_events
    rows = list(db.scalars(select(AuditEvent).order_by(AuditEvent.id.asc())))
    events = [{"id": row.id, "timestamp": row.timestamp.isoformat() if row.timestamp else "", "session_id": row.session_id, "user_id": row.user_id, "agent_id": row.agent_id, "stage": row.stage, "decision": row.decision, "risk_score": row.risk_score, "rule_id": row.rule_id, "details": row.details, "prev_hash": row.prev_hash, "hash": row.hash} for row in rows]
    return verify_events(events, hmac_key)
