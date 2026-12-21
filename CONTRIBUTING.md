# Contributing to Practice Trust Lab

This is a small lab: a synthetic clinic plus a read-only collector. It should run on one Linux machine with Docker and Python 3.10+.

## Ground rules

- **Synthetic data only.** No real patient data, clinic names, credentials or third-party system details, in code, fixtures, tests, issues or screenshots.
- **Metadata only.** The collector reads policy, counts, group membership and hashes. It never reads patient content, credentials or message bodies.
- **Read-only.** Do not add remediation or write operations to the collector. Put the fix in the finding text.
- **Lab scope.** The collector only reports the lab's own containers and paths.

## Setup

Python 3.10+ and `uv` (or `pip`). Docker is only needed for the lab itself.

```bash
make setup     # venv + editable install with dev tools
make test      # unit tests, no Docker
make lint      # ruff check
make typecheck # mypy over evidence/practice_evidence
make cov       # branch coverage, threshold in pyproject.toml
```

Run `make test lint typecheck format-check` before a commit. CI runs the same checks, plus ShellCheck, Hadolint and a compose validation.

## Tests

- The default suite needs no Docker. Section parsers are pure functions, and the end-to-end tests use a `FakeRunner` with fixtures in `tests/fixtures/`.
- Add a regression test for each bug fix, and a negative test (a case that must not fire) for each new rule.
- Keep fixtures synthetic and small.
- `tests/golden/sample-packet.html` is the packet rendered from `examples/sample-snapshot.json` with a fixed clock. After an intended change to the packet, regenerate it and read the diff:

  ```bash
  UPDATE_GOLDEN=1 uv run --no-project --with pytest pytest -q tests/test_render_golden.py
  ```

## Adding a detection

1. Write a pure `parse_*` function and a small `collect()` in `evidence/practice_evidence/sections/<name>.py`.
2. Emit `Finding(severity, detail, rule_id=..., subject=...)`.
3. Register the rule in `evidence/practice_render/rules.py`: title, why (one sentence), fix, severity, HIPAA pointer. Set `planted` only if the lab builds that weakness on purpose. Rules that should stay out of the default packet go in `_EXTENDED`.
4. If it is a new section, add it to `snapshot.py` and to the schema in `evidence/practice_evidence/data/`.
5. Add tests, and update `docs/ARCHITECTURE.md` and `docs/HOW-IT-WORKS.md`.

## Style

- Ruff handles lint and imports (`line-length = 120`, target `py310`).
- Standard library only at runtime. New dev dependencies need a reason.
- Comments explain why, not what.
- Note user-visible changes in `CHANGELOG.md` under `[Unreleased]`.

## Docker lab changes

- Keep published ports on `127.0.0.1` by default (`LAB_BIND_IP`).
- Keep credentials out of images and compose files. They are generated into `samba-dc/.env` (mode 0600, not in git).
- After editing a compose file, run `docker compose -f <dir>/docker-compose.yml config`.

## Pull requests

- Keep changes focused.
- Say what you changed and what you ran to check it.
- Do not stage PHI, secrets or generated evidence (`samba-dc/.env`, `evidence/artifacts/`, `evidence/ledger.jsonl`).

Security issues follow `SECURITY.md`.
