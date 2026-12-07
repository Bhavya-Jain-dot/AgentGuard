"""HTTP endpoints for the gateway, policy, approval, audit, and benchmark APIs."""

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from agentguard.api.deps import current_principal, require_roles
from agentguard.audit.logger import append_event, verify_database
from agentguard.auth.tokens import create_access_token, verify_password
from agentguard.core.config import Settings, get_settings
from agentguard.core.errors import GuardBlocked
from agentguard.core.models import ChatRequest, ChatResponse, GuardReport, PolicyDecision, ToolCall
from agentguard.db.database import get_db
from agentguard.db.models import Approval, AuditEvent, User
from agentguard.guards.content_guard import wrap_untrusted
from agentguard.guards.input_guard import scan_text
from agentguard.guards.output_guard import scan_output
from agentguard.policy.engine import evaluate_policy

router = APIRouter()


def _audit(request: Request, db: Session, principal: dict[str, str], *, session_id: str, agent_id: str, stage: str, decision: str, score: float = 0.0, rules: list[str] | None = None, details: dict[str, Any] | None = None) -> None:
    """Write a sanitized audit record."""
    append_event(db, session_id=session_id, user_id=principal["sub"], agent_id=agent_id, stage=stage, decision=decision, risk_score=score, rule_id=",".join(rules or []), details=details, hmac_key=request.app.state.settings.audit_hmac_key)


@router.post("/auth/login")
def login(body: dict[str, str], db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict[str, str]:
    """Exchange a local user identity for an access token."""
    user = db.scalar(select(User).where(User.email == body.get("email", "").lower()))
    if not user or not verify_password(body.get("password", ""), user.password_hash):
        raise HTTPException(401, detail={"code": "invalid_credentials", "message": "Email or password is incorrect"})
    return {"access_token": create_access_token(settings, subject=user.id, role=user.role), "token_type": "bearer"}


@router.post("/chat", response_model=ChatResponse)
async def chat(body: ChatRequest, request: Request, db: Session = Depends(get_db), principal: dict[str, str] = Depends(current_principal)) -> ChatResponse:
    """Inspect input, call the configured provider, inspect output, and audit the result."""
    if principal["agent_scope"] not in {"*", body.agent_id}:
        raise HTTPException(403, detail={"code": "agent_scope_denied", "message": "Token cannot access this agent"})
    mode = request.app.state.agent_modes.get(body.agent_id, request.app.state.settings.default_mode)
    messages = [item.model_dump() for item in body.messages]
    reports: list[GuardReport] = []
    for item in messages:
        if item["role"] in {"user", "tool"}:
            verdict = scan_text(item["content"])
            if verdict.decision != "allow":
                reports.append(GuardReport(decision=verdict.decision, risk_score=verdict.risk_score, reasons=verdict.reasons, rule_ids=verdict.rule_ids, mode=mode))
                _audit(request, db, principal, session_id=body.session_id, agent_id=body.agent_id, stage="input", decision=verdict.decision, score=verdict.risk_score, rules=verdict.rule_ids)
                if mode == "enforce" and verdict.decision == "block":
                    raise GuardBlocked("prompt_injection", "Request blocked by the input guard", {"risk_score": verdict.risk_score, "rule_ids": verdict.rule_ids})
            if item["role"] == "tool":
                wrapped, flagged, _ = wrap_untrusted(item["content"], "tool output")
                item["content"] = ("[UNTRUSTED CONTENT QUARANTINED] " if flagged and mode == "enforce" else "") + wrapped
    answer = await request.app.state.provider.generate(messages)
    output = scan_output(answer, canaries=request.app.state.canaries)
    if output.blocked:
        _audit(request, db, principal, session_id=body.session_id, agent_id=body.agent_id, stage="output", decision="block", rules=output.rule_ids)
        raise GuardBlocked("sensitive_output", "Response blocked by the output guard", {"rule_ids": output.rule_ids})
    score = max((report.risk_score for report in reports), default=0.0)
    result = GuardReport(decision="sanitize" if output.reasons or reports else "allow", risk_score=score, reasons=[*(reason for report in reports for reason in report.reasons), *output.reasons], rule_ids=[*(rule for report in reports for rule in report.rule_ids), *output.rule_ids], mode=mode)
    _audit(request, db, principal, session_id=body.session_id, agent_id=body.agent_id, stage="chat", decision=result.decision, score=result.risk_score, rules=result.rule_ids)
    return ChatResponse(response=output.text, guard_report=result)


@router.post("/guard/input")
def guard_input(body: dict[str, str], _: dict[str, str] = Depends(current_principal)) -> dict[str, Any]:
    """Standalone input inspection."""
    verdict = scan_text(body.get("text", ""))
    return {"decision": verdict.decision, "risk_score": verdict.risk_score, "reasons": verdict.reasons, "rule_ids": verdict.rule_ids, "normalized": verdict.sanitized_text}


@router.post("/guard/output")
def guard_output(body: dict[str, str], _: dict[str, str] = Depends(current_principal)) -> dict[str, Any]:
    """Standalone output inspection."""
    result = scan_output(body.get("text", ""))
    return {"decision": "block" if result.blocked else "sanitize" if result.reasons else "allow", "text": result.text, "reasons": result.reasons, "rule_ids": result.rule_ids}


@router.post("/policy/evaluate", response_model=PolicyDecision)
def policy_evaluate(body: ToolCall, request: Request, db: Session = Depends(get_db), principal: dict[str, str] = Depends(require_roles("admin", "analyst", "user"))) -> PolicyDecision:
    """Dry-run a proposed tool call without executing it."""
    result = evaluate_policy(request.app.state.policy, agent_id=body.agent_id, tool=body.tool, arguments=body.arguments, roles=[principal["role"]], tainted=body.tainted)
    _audit(request, db, principal, session_id=body.session_id, agent_id=body.agent_id, stage="policy_dry_run", decision=result.action, rules=[result.rule_id] if result.rule_id else [], details={"tool": body.tool, "reason": result.reason})
    return result


@router.get("/policies/{agent_id}")
def get_policy(agent_id: str, request: Request, _: dict[str, str] = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    """Read an agent policy profile."""
    profile = request.app.state.policy.agents.get(agent_id)
    if profile is None:
        raise HTTPException(404, detail={"code": "agent_not_found", "message": "Policy profile not found"})
    return profile.model_dump()


@router.put("/policies/{agent_id}")
def put_policy(agent_id: str, body: dict[str, Any], request: Request, db: Session = Depends(get_db), principal: dict[str, str] = Depends(require_roles("admin"))) -> dict[str, Any]:
    """Validate and replace an in-memory policy profile."""
    from agentguard.policy.engine import AgentPolicy
    try:
        profile = AgentPolicy.model_validate(body)
    except Exception as exc:
        raise HTTPException(422, detail={"code": "invalid_policy", "message": str(exc)}) from exc
    request.app.state.policy.agents[agent_id] = profile
    request.app.state.agent_modes[agent_id] = profile.mode
    _audit(request, db, principal, session_id="admin", agent_id=agent_id, stage="policy_update", decision="allow")
    return profile.model_dump()


@router.get("/approvals")
def list_approvals(db: Session = Depends(get_db), _: dict[str, str] = Depends(require_roles("admin", "analyst"))) -> list[dict[str, Any]]:
    """List approval requests."""
    rows = list(db.scalars(select(Approval).order_by(Approval.id.desc()).limit(200)))
    return [{"id": r.id, "session_id": r.session_id, "user_id": r.user_id, "agent_id": r.agent_id, "tool": r.tool, "arguments": r.arguments, "status": r.status, "requested_at": r.requested_at.isoformat() if r.requested_at else None} for r in rows]


@router.post("/approvals/{approval_id}/decision")
def decide_approval(approval_id: int, body: dict[str, str], db: Session = Depends(get_db), principal: dict[str, str] = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    """Resolve a pending approval; TTL expiry is fail-closed."""
    row = db.get(Approval, approval_id)
    if row is None:
        raise HTTPException(404, detail={"code": "approval_not_found", "message": "Approval request not found"})
    if row.status != "pending":
        raise HTTPException(409, detail={"code": "approval_resolved", "message": "Approval already resolved"})
    expired = row.requested_at and row.requested_at.replace(tzinfo=UTC) < datetime.now(UTC) - timedelta(minutes=15)
    choice = body.get("decision", "reject")
    row.status = "expired" if expired else "approved" if choice == "approve" else "rejected"
    row.decided_at, row.decided_by, row.comment = datetime.now(UTC), principal["sub"], body.get("comment", "")[:1000]
    db.commit()
    return {"id": row.id, "status": row.status}


@router.get("/audit")
def list_audit(db: Session = Depends(get_db), limit: int = Query(100, ge=1, le=1000), decision: str | None = None, stage: str | None = None, _: dict[str, str] = Depends(require_roles("admin", "analyst", "readonly"))) -> list[dict[str, Any]]:
    """Query sanitized audit events with simple filters."""
    query = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if decision:
        query = query.where(AuditEvent.decision == decision)
    if stage:
        query = query.where(AuditEvent.stage == stage)
    rows = list(db.scalars(query))
    return [{"id": r.id, "timestamp": r.timestamp.isoformat() if r.timestamp else None, "session_id": r.session_id, "user_id": r.user_id, "agent_id": r.agent_id, "stage": r.stage, "decision": r.decision, "risk_score": r.risk_score, "rule_id": r.rule_id, "details": r.details, "hash": r.hash} for r in rows]


@router.get("/audit/verify")
def audit_verify(request: Request, db: Session = Depends(get_db), _: dict[str, str] = Depends(require_roles("admin", "analyst", "readonly"))) -> dict[str, Any]:
    """Verify audit hash-chain integrity."""
    return verify_database(db, request.app.state.settings.audit_hmac_key)


@router.get("/audit/export")
def audit_export(db: Session = Depends(get_db), format: str = Query("jsonl", pattern="^(jsonl|csv)$"), _: dict[str, str] = Depends(require_roles("admin", "analyst"))) -> Response:
    """Export sanitized audit events as JSON Lines or CSV."""
    rows = list(db.scalars(select(AuditEvent).order_by(AuditEvent.id.asc())))
    records = [{"id": r.id, "timestamp": r.timestamp.isoformat() if r.timestamp else "", "session_id": r.session_id, "user_id": r.user_id, "agent_id": r.agent_id, "stage": r.stage, "decision": r.decision, "risk_score": r.risk_score, "rule_id": r.rule_id, "details": json.dumps(r.details), "prev_hash": r.prev_hash, "hash": r.hash} for r in rows]
    if format == "csv":
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=records[0].keys() if records else ["id", "timestamp", "decision"])
        writer.writeheader()
        writer.writerows(records)
        return Response(stream.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=agentguard-audit.csv"})
    return Response("".join(json.dumps(row, sort_keys=True) + "\n" for row in records), media_type="application/x-ndjson", headers={"Content-Disposition": "attachment; filename=agentguard-audit.jsonl"})


@router.post("/redteam/run")
def redteam_run(request: Request, _: dict[str, str] = Depends(require_roles("admin"))) -> dict[str, Any]:
    """Run deterministic local attack and benign cases."""
    from agentguard.redteam.runner import run_benchmark
    report = run_benchmark(request.app.state.policy)
    request.app.state.last_redteam_report = report
    return report


@router.get("/redteam/runs/{run_id}")
def redteam_report(run_id: str, request: Request, _: dict[str, str] = Depends(require_roles("admin"))) -> dict[str, Any]:
    """Fetch the most recent in-memory red-team report."""
    report = request.app.state.last_redteam_report
    if not report or report["run_id"] != run_id:
        raise HTTPException(404, detail={"code": "report_not_found", "message": "Run not found"})
    return report
