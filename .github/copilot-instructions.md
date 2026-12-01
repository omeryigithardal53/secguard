# secguard Development Rules

- Preserve the architecture: `scanner.py` (AST/static pre-scan), `ai_engine.py` (LLM triage and validation), `patcher.py` (AST-validated safe patching), `cli.py` (CLI interface).
- Do not modify existing AST detection rules or the `NameError` rollback logic in `patcher.py` unless explicitly requested.
- When adding new features, touch only the relevant modules and write offline mock `pytest` tests under `tests/`.
- Keep all user-facing descriptions, findings, and CLI outputs strictly in English.
