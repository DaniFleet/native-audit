# NOW

Index: `native-audit` — lean, Docker-free grey-box security audit agent (Python 3.11+;
`httpx`, `pydantic`, `typer`+`rich`, `websockets`; host tools found with `shutil.which`).

Status: 🟡 Incubator — Sprint 1 foundation runs (SPEC §7.1). `pyproject.toml`, `registry.py`,
`llm.py`, `cli.py doctor`, tests. Tree uncommitted; snapshot commit is Daniel's call.

Next action: Daniel's snapshot commit, then Sprint 2 — `scope_guard.py`, `executor.py`, `ledger.py`.

## What works

- Repo-local `.venv` (Python 3.11.16, gitignored): `python3.11 -m venv .venv && .venv/bin/pip install -e '.[dev]'`.
- `.venv/bin/native-audit --version` → `native-audit 0.0.1`.
- `.venv/bin/native-audit doctor` → tool/browser table, LLM endpoint, localhost-only Ollama probe.
  Exits 0 when Ollama is down and says so; installs nothing.
- `.venv/bin/pytest -q` → `21 passed` (no network: `httpx.MockTransport`; registry tested against a
  fake PATH directory, one real-PATH smoke test).
- Startup, measured 2026-12-02 on this box (`TIMEFORMAT=%R`, five runs, warm): `doctor` 0.29–0.33 s,
  `--version` 0.13–0.14 s. SPEC §1's `<50 ms` target does not hold: typer+rich alone cost ~0.15 s
  of import before any command runs.
- Install weight, measured in a clean venv (runtime deps only): 32 MB site-packages against SPEC's
  ~15 MB target. `pygments` (9.5 MB, pulled by rich) and `pydantic_core` (5.2 MB) dominate.

## Scope

- Targets: only what the user names — `--repo` (read-only) and hosts in the explicit `--url` allowlist.
- Out of scope by design: discovery outside the allowlist, brute force, credential reuse,
  exploitation, persistence. Findings carry proof, never a weapon.
- First live runs: localhost and our own lab apps. Any real-world host needs Daniel's dated scope line
  here, one host per run.
- No secrets in the repo: cookies, HAR files, tokens and `.env` are gitignored and runtime-only.

## Sources

- `master-at-arms/research/Strix/` — upstream study notes (blueprint moved here as `SPEC.md`);
  usestrix/strix, design reference only, no code copied, no publish under that name.
- Working title `native-audit`; final name decided before Sprint 4 (`SPEC.md` §9).
