# NOW

Index: `native-audit` — lean, Docker-free grey-box security audit agent (Python 3.11+;
`httpx`, `pydantic`, `websockets`, CLI on argparse; host tools found with `shutil.which`).

Status: 🟡 Incubator — Sprint 2 PASS (2026-12-03): safety and memory (SPEC §7.2) in
`scope_guard.py`, `sandbox.py`, `executor.py`, `ledger.py`, 140 tests. Tree uncommitted;
snapshot commit is Daniel's call. No CLI command is wired yet: `scan` and `resume` do not exist.

Next action: Sprint 3 (`orchestrator.py`, `verifier.py`, `reporters/markdown.py`) once §9's
first-target question is settled.

## What works

- Repo-local `.venv` (Python 3.11.16, gitignored): `python3.11 -m venv .venv && .venv/bin/pip install -e '.[dev]'`.
- `.venv/bin/native-audit --version` → `native-audit 0.0.1`.
- `.venv/bin/native-audit doctor` → tool/browser table, LLM endpoint, localhost-only Ollama probe.
  Exits 0 when Ollama is down and says so; installs nothing.
- `.venv/bin/pytest -q` → `140 passed` (no external network: `httpx.MockTransport`, registry tested
  against a fake PATH directory; the sandbox tests start a loopback listener and prove a confined
  local run cannot reach it).
- Scope lock (`scope_guard.py`): exact `--url` scheme+host+port and `--repo` real-path allowlist;
  refuses suffix hosts, userinfo, non-http(s), port drift, `..` and symlink escapes, bare-string
  commands, and URL/IP argv tokens outside the allowlist. Reasons only, never an exception.
- Safety layer independently reviewed: GPT-6.2 Sol, round 3 PASS (2026-12-03), no findings.
- Safe executor (`executor.py`): argv only, `shell=False`, enforced timeout, network commands
  refused unless an injected `confirm` returns `True`; full stdout+stderr under `.audit/logs/`,
  capped summary, child env is `PATH` plus explicit `env`.
- Kernel confinement (`sandbox.py`): bubblewrap gives each command read-only `/usr`, `/bin`, `/sbin`,
  `/lib`, `/lib64`, `/etc`, a private `/tmp`, a read-only target `repo`, and one writable mount,
  `.audit` (mounted after the repo, so a nested `.audit` stays writable; `audit_dir == repo` is
  refused), and no network namespace unless the command was confirmed as network.
  `Result.confined` and `sandbox_reason` report the mode; without bubblewrap the run falls back to
  the guard and says so.
- Gate tightened: local means no exec and no socket — `find`/`rg`/`sort`/`git` need explicit rules,
  spawn flags and non-read-only git subcommands are refused, and `run(guard=...)` checks scope
  before any confirm.
- Ledger (`ledger.py`): strict pydantic `Scope`/`Coverage`/`Finding` (extra fields refused),
  `.audit/{scope,coverage,findings}.json` written atomically and byte-identical on reopen.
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
