# Threat model

## Assets

User data, secrets and API keys, tool capabilities, agent integrity, and the integrity of security decisions.

## Attackers

- A malicious end user submitting direct prompt injection or jailbreak content.
- A third-party author embedding instructions in documents or retrieved content.
- A compromised or malicious upstream tool server returning unsafe descriptions or results.

## Trust boundaries

- Client input into the gateway is untrusted.
- Retrieved documents and tool output are untrusted.
- Tool calls are intended to be checked by policy before execution.
- Outbound model content is scanned for secrets, PII, and suspicious links.
- Administrators and the host operating system remain trusted in this first local build.

## Implemented mitigations

- Unicode NFKC normalization, zero-width/control stripping, and bounded decode-and-rescan for Base64, hex, URL encoding, and ROT13.
- Heuristic injection rules for instruction overrides, prompt extraction, jailbreak terms, tool escalation, and common delimiters.
- Clear delimiters around tool-role content and quarantine prefix for flagged content in enforce mode.
- Output scanning blocks known secret patterns and masks common email, phone, and SSN patterns.
- Default-deny policy evaluation with deny precedence, role checks, allowlists, basic SQL/read limit conditions, and explicit dry-run endpoint.
- JWT signing utilities, bcrypt password hashing, endpoint role checks, and agent scope check on chat.
- Audit chain with optional HMAC, redacted secret-key values, verification endpoint, and JSONL/CSV export.
- Basic request-size limit, security headers, configured CORS, offline mock provider.

## Explicitly not protected in this build

- A fully compromised host, malicious database administrator, malicious LLM provider, provider-side retention, or attacks inside tools the gateway does not mediate.
- Novel prompt injection that evades the finite heuristic rules, indirect injection through non-tool user messages that are benignly quoted, or all obfuscation schemes.
- Actual MCP traffic: there is no MCP proxy or upstream tool registry in this version.
- Real shell or code execution, email, HTTP egress, or SQL execution: these tools are not exposed.
- Distributed rate limiting, multi-tenant isolation, streaming response buffering, full OpenTelemetry, or production secret management.
- Production-ready account provisioning, revocation, key rotation, or migration management.

## Operational guidance

Run behind TLS, replace all demo credentials/secrets, require production JWTs, restrict CORS, back up the database, and provide a managed database and key store before deployment. Do not interpret a clean benchmark report as a security certification.
