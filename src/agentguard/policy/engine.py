"""Default-deny YAML policy evaluator."""

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError

from agentguard.core.models import PolicyDecision


class Rule(BaseModel):
    """Validated policy rule."""
    id: str
    tool: str
    action: str = "deny"
    roles: list[str] = Field(default_factory=lambda: ["admin"])
    conditions: dict[str, Any] = Field(default_factory=dict)
    reason: str = "Matched policy rule"


class AgentPolicy(BaseModel):
    """Agent-specific policy bundle."""
    mode: str = "enforce"
    rules: list[Rule] = Field(default_factory=list)
    thresholds: dict[str, float] = Field(default_factory=lambda: {"sanitize": .55, "block": .85})
    rate_limit: dict[str, int] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    """Top-level policy document."""
    version: int = 1
    default_action: str = "deny"
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)


def load_policy(path: Path) -> PolicyDocument:
    """Load and validate YAML policy; invalid configurations fail closed."""
    if not path.exists():
        return PolicyDocument()
    try:
        return PolicyDocument.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")) or {})
    except (yaml.YAMLError, ValidationError) as exc:
        raise ValueError(f"Invalid policy configuration: {exc}") from exc


def _matches(rule: Rule, tool: str, arguments: dict[str, Any], roles: list[str], tainted: bool) -> bool:
    """Check role and generic argument constraints."""
    if rule.tool not in {tool, "*"} or not set(roles).intersection(rule.roles):
        return False
    conditions = rule.conditions
    if conditions.get("deny_if_tainted_args") and tainted:
        return True
    if "recipient_domain_allowlist" in conditions:
        recipient = str(arguments.get("to", arguments.get("recipient", ""))).lower()
        domain = recipient.rsplit("@", 1)[-1] if "@" in recipient else ""
        if domain not in [str(item).lower() for item in conditions["recipient_domain_allowlist"]]:
            return False
    if conditions.get("statement_type"):
        statement = str(arguments.get("query", "")).lstrip().split(maxsplit=1)[0].upper() if arguments.get("query") else ""
        if statement != str(conditions["statement_type"]).upper():
            return False
    if conditions.get("max_rows") is not None and int(arguments.get("max_rows", 0)) > int(conditions["max_rows"]):
        return False
    for key, pattern in conditions.get("argument_regex", {}).items():
        if not re.fullmatch(str(pattern), str(arguments.get(key, ""))):
            return False
    return True


def evaluate_policy(document: PolicyDocument, *, agent_id: str, tool: str, arguments: dict[str, Any], roles: list[str], tainted: bool = False) -> PolicyDecision:
    """Evaluate a call with explicit deny precedence and default-deny behavior."""
    profile = document.agents.get(agent_id) or document.agents.get("default-agent")
    if not profile:
        return PolicyDecision(action="deny", reason="No policy profile exists for this agent")
    matches = [rule for rule in profile.rules if _matches(rule, tool, arguments, roles, tainted)]
    for rule in matches:
        if rule.action == "deny":
            return PolicyDecision(action="deny", rule_id=rule.id, reason=rule.reason)
    for action in ("require_approval", "allow"):
        rule = next((rule for rule in matches if rule.action == action), None)
        if rule:
            return PolicyDecision(action=action, rule_id=rule.id, reason=rule.reason)
    return PolicyDecision(action="deny", reason="No matching allow rule; default deny")
