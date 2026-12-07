# Implementation decisions

The original specification asks that open choices use the simplest safe implementation and be recorded here.

1. **Provider:** use an offline deterministic mock provider for the first runnable build. It avoids credentials, network calls, and variable benchmark output. Provider adapters fail fast until they are implemented.
2. **Storage:** use SQLite for local development, through SQLAlchemy. The initial schema is created at startup; production migrations are still needed.
3. **Policy:** use a validated YAML document, explicit deny precedence, and default deny. API policy updates remain in memory; configuration-file changes are persistent.
4. **Detector:** use deterministic Unicode normalization and heuristic rules with no downloaded model. This is transparent and CPU-only, but has lower coverage than an ML classifier.
5. **Audit:** canonical JSON plus a SHA-256 predecessor chain; optional HMAC is read from environment. Audit rows are append-only by application convention, not protected from a database administrator with write access.
6. **Dashboard:** serve a compact static browser dashboard from the API to avoid a separate frontend build chain in the first milestone.
7. **Benchmark:** create reproducible, attack-shaped and benign prompts locally. The current harness measures the input detector only; no claim is made that it meets the full comparative ASR goal.
8. **Safe demo tools:** no shell, real email, external HTTP, or data-store tool execution is provided. Policy dry-run can evaluate proposed calls but will not perform them.
9. **Authentication:** seed a local admin from environment settings. Development mode permits an unauthenticated local demo identity for quick start; production mode requires a signed JWT.
