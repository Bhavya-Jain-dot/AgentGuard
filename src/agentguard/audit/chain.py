"""Canonical audit hash-chain primitives."""

import hashlib
import hmac
import json
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(event: dict[str, Any]) -> str:
    """Serialize event deterministically, excluding derived hash fields."""
    payload = {key: value for key, value in event.items() if key not in {"hash", "id"}}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def event_hash(event: dict[str, Any], previous_hash: str, hmac_key: str = "") -> str:
    """Hash an event linked to its predecessor, optionally HMAC signing."""
    digest = hashlib.sha256((previous_hash + canonical_json(event)).encode()).hexdigest()
    return hmac.new(hmac_key.encode(), digest.encode(), hashlib.sha256).hexdigest() if hmac_key else digest


def verify_events(events: list[dict[str, Any]], hmac_key: str = "") -> dict[str, Any]:
    """Verify ordering and every event link; report first broken event."""
    previous = GENESIS_HASH
    for index, event in enumerate(events):
        if event.get("prev_hash") != previous:
            return {"valid": False, "first_broken_id": event.get("id", index), "reason": "previous hash mismatch"}
        expected = event_hash(event, previous, hmac_key)
        if not hmac.compare_digest(str(event.get("hash", "")), expected):
            return {"valid": False, "first_broken_id": event.get("id", index), "reason": "event hash mismatch"}
        previous = str(event["hash"])
    return {"valid": True, "first_broken_id": None, "reason": None, "count": len(events)}
