# AgentGuard: a small security boundary for AI agents

AgentGuard provides a local API boundary where agent messages can be checked before they reach a model, and model output can be scanned before returning to a caller. Its first implementation focuses on simple, visible controls: Unicode normalization, prompt-injection heuristics, PII/secret scanning, default-deny tool policy evaluation, and hash-linked audit records.

The demo intentionally uses a deterministic mock provider and no real tools. That makes the quick start safe and the benchmark repeatable, while keeping the limits clear: heuristic checks are not a proof of prevention. An MCP proxy, an ML detector, production identity and migrations, durable approval execution, and a genuine three-mode agent benchmark remain future work.
