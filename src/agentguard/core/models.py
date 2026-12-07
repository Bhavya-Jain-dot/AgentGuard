"""Shared API schemas."""

from typing import Any, Literal

from pydantic import BaseModel, Field


class Message(BaseModel):
    """Chat message with a constrained role."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(max_length=100_000)


class ChatRequest(BaseModel):
    """Guarded chat request."""

    session_id: str = Field(min_length=1, max_length=128)
    messages: list[Message] = Field(min_length=1, max_length=100)
    agent_id: str = Field(default="default-agent", min_length=1, max_length=128)


class GuardReport(BaseModel):
    """Decision summary returned with a chat response."""

    decision: Literal["allow", "sanitize", "block", "pending"]
    risk_score: float = Field(ge=0, le=1)
    reasons: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    mode: Literal["monitor", "enforce"] = "enforce"


class ChatResponse(BaseModel):
    """Guarded assistant response."""

    response: str
    guard_report: GuardReport


class ToolCall(BaseModel):
    """Proposed tool invocation."""

    session_id: str
    agent_id: str = "default-agent"
    user_id: str = "anonymous"
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    roles: list[str] = Field(default_factory=lambda: ["user"])
    tainted: bool = False


class PolicyDecision(BaseModel):
    """Policy-engine verdict."""

    action: Literal["allow", "deny", "require_approval"]
    rule_id: str | None = None
    reason: str


class ErrorResponse(BaseModel):
    """Consistent API error envelope."""

    error: dict[str, Any]
