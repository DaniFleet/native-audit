# NOW

Index: `native-audit` — lean, Docker-free grey-box security audit agent (Python 3.11+;
`httpx`, `pydantic`, `websockets`, CLI on argparse; host tools found with `shutil.which`).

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
- Startup, measured 2026-12-02 on this box (Python 3.11.16, load ~5.4, seven warm runs):
  `--version` ~45 ms CPU (40–56 ms wall; imports only argparse), `doctor` ~340 ms CPU
  (316–459 ms wall; pays for pydantic, httpx and the Ollama probe).
- Install weight, clean Python 3.11 venv with runtime deps only: 15.6 MB of files, 17 MB on disk
  (`du`). pydantic 10.2 MB incl. its core, httpx group 3.7 MB, websockets 1.7 MB.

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
