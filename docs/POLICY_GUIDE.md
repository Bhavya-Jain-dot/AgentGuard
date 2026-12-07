# Policy guide

`agentguard.yaml` is the source of persistent policy configuration. Policies use `agents.<agent_id>.rules`. Each rule defines an `id`, `tool` (or `*`), `action` (`allow`, `deny`, or `require_approval`), `roles`, optional `conditions`, and a human-readable `reason`.

The evaluator first finds rules matching tool and role. A matching deny always wins. Otherwise a matching approval rule wins over allow. If no allow matches, access is denied. Unknown profiles are denied. The `require_approval` result is currently only a policy decision; automatic queue creation and gated tool execution are not wired to the chat flow.

Supported conditions in this version:

- `deny_if_tainted_args: true`
- `recipient_domain_allowlist: [company.example]`
- `statement_type: SELECT`
- `max_rows: 100`
- `argument_regex: {name: pattern}`

After editing the YAML, run `agentguard policy-lint` and restart the API. `/v1/policy/evaluate` checks a hypothetical call without executing it.
