# AgentGuard

**A local-first runtime security gateway for AI agents.** AgentGuard inspects agent inputs and outputs, evaluates tool proposals against a default-deny policy, and records decisions in a verifiable audit chain.

> This repository is an early, offline-first implementation of the supplied project specification. The heuristic detector and mock model make it useful for development and demonstrations; they do not provide a guarantee against prompt injection. See [limitations](docs/THREAT_MODEL.md).

## Quick start

Requirements: Python 3.11 or newer. Docker Desktop is optional.

```bash
py -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
python -m pip install -e ".[dev]"
agentguard serve
```

Open the API docs at <http://127.0.0.1:8000/docs> and the dashboard at <http://127.0.0.1:8000/dashboard>. In development, API requests without a bearer token use a local demo admin identity. The seeded login is controlled by `AGENTGUARD_ADMIN_EMAIL` and `AGENTGUARD_ADMIN_PASSWORD` in `.env` (change these before any shared deployment).

```powershell
$headers = @{ "Content-Type" = "application/json" }
Invoke-RestMethod http://127.0.0.1:8000/v1/chat -Method Post -Headers $headers -Body '{"session_id":"demo-1","agent_id":"default-agent","messages":[{"role":"user","content":"Summarize a public article about secure coding."}]}'
```

Send a test injection to `/v1/guard/input`, try a safe prompt through `/v1/chat`, evaluate a hypothetical tool call at `/v1/policy/evaluate`, inspect `/v1/audit`, then verify the audit chain at `/v1/audit/verify`.

## Docker

```powershell
Copy-Item .env.example .env
docker compose up --build
```

The container uses the offline mock provider by default and persists its SQLite database in a named volume. No model, email, shell, or HTTP tool is executed by the demo. Docker Compose uses one API service; PostgreSQL and Redis are not required for the local profile.

## Security configuration

- Set a random `AGENTGUARD_JWT_SECRET` and non-default admin password before exposing the service.
- Set `AGENTGUARD_ENV=production` to require JWT bearer tokens on protected routes.
- Keep the API behind TLS and restrict CORS origins.
- `AGENTGUARD_LLM_PROVIDER=mock` is the only implemented provider. `openai`, `gemini`, and `ollama` deliberately fail fast until their adapters are added.
- Edit `agentguard.yaml`; validate it with `agentguard policy-lint`. Unknown tools are denied. Agent policy edits through the API are in-memory and reset on restart; edit the YAML file for persistence.
- `monitor` mode records input guard decisions but does not block. `enforce` blocks high-confidence heuristic matches.
- An optional `AGENTGUARD_AUDIT_HMAC_KEY` adds keyed signing to the audit chain. Configure it before the first audit event; changing it later makes earlier records fail verification.

## API

All application routes are under `/v1`; interactive OpenAPI docs are at `/docs`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/auth/login` | Obtain JWT |
| POST | `/v1/chat` | Input guard, mock provider, output guard, audit |
| POST | `/v1/guard/input` | Standalone prompt inspection |
| POST | `/v1/guard/output` | Standalone PII/secret and egress scan |
| POST | `/v1/policy/evaluate` | Dry-run a hypothetical tool call |
| GET / PUT | `/v1/policies/{agent_id}` | Read/update in-memory policy profile |
| GET | `/v1/approvals` | List approval requests |
| POST | `/v1/approvals/{id}/decision` | Resolve approval |
| GET | `/v1/audit` | Query sanitized audit events |
| GET | `/v1/audit/verify` | Verify hash chain |
| GET | `/v1/audit/export?format=jsonl\|csv` | Export sanitized audit records |
| POST | `/v1/redteam/run` | Run local heuristic benchmark |
| GET | `/v1/redteam/runs/{id}` | Fetch latest in-memory run report |
| GET | `/healthz`, `/metrics` | Liveness and basic metrics |

## Benchmark

```bash
agentguard redteam run --output redteam --seed 1729
```

This creates deterministic `report.json` and `report.md` files from 220 attack-shaped cases and 50 benign prompts. The current benchmark evaluates the input heuristic in isolation; it does **not** model real agent tool execution, compare OFF/monitor/enforce, or prove the specification's 85% relative attack-reduction target. Treat its numbers as a development signal only.

## Development

```bash
ruff check src
mypy src/agentguard
```

The automated test suite is not part of this initial scaffold yet; the specification's unit, integration, and coverage acceptance gates remain open work.

## Publish this project on GitHub

1. Create a blank repository at <https://github.com/new>, named `AgentGuard`. Choose Public or Private, and leave README, license, and `.gitignore` unchecked (they already exist here).
2. From this project folder, initialize and commit the local repository:

   ```bash
   git init -b main
   git add .
   git commit -m "Initial AgentGuard implementation"
   ```

3. Connect it to the empty GitHub repository and push (replace `<YOUR-USERNAME>`):

   ```bash
   git remote add origin https://github.com/<YOUR-USERNAME>/AgentGuard.git
   git push -u origin main
   ```

   GitHub CLI alternative, after `gh auth login`:

   ```bash
   gh repo create AgentGuard --source . --remote origin --push
   ```

Keep `.env` out of Git; `.gitignore` excludes it. Commit `.env.example` only.

## Current implementation status

| Area | State |
|---|---|
| FastAPI app, configuration, health and OpenAPI | Implemented |
| Offline mock provider and chat endpoint | Implemented |
| Unicode normalization and heuristic injection rules | Implemented (heuristic only) |
| Output secret/PII scanning, redaction, link query stripping | Implemented (heuristic only) |
| YAML policy validation and dry-run evaluation | Implemented; policies edits over API are in-memory |
| JWT utility, bcrypt credentials, role checks | Implemented; development mode intentionally provides a local demo identity |
| SQLite data models, audit hash chain, verify, export | Implemented; schema is initialized with SQLAlchemy metadata, Alembic revisions not authored |
| Admin dashboard | Read-only starter view |
| Approval queue lifecycle | API/model starter; no tool execution is connected to approvals |
| Red-team harness | Deterministic isolated heuristic benchmark; not full three-mode agent benchmark |
| MCP proxy, tool execution sandbox, provider adapters, ML classifier, streaming, Redis rate limits | Not implemented |
| Automated tests and coverage | Not included in this delivery; run the commands above after installing Python dependencies |

## Project layout

```text
src/agentguard/   API, auth, audit, guards, policy, providers, benchmark, CLI
dashboard/        Lightweight browser dashboard
docs/             Architecture, threat model, policy decisions, build notes
agentguard.yaml   Default-deny example policy
```

## License

MIT. See [LICENSE](LICENSE).
