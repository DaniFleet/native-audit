# NOW

Index: `native-audit` — lean, Docker-free grey-box security audit agent (Python 3.11+;
`httpx`, `pydantic`, `typer`+`rich`, `websockets`; host tools found with `shutil.which`).

Status: 🟡 Incubator — spec only. Staged 2026-12-02 from `master-at-arms/research/Strix/plan.md`;
`SPEC.md`, `README.md`, `.gitignore` written (deck pass 1), no commits, no code.

Next action: Sprint 1 — `pyproject.toml`, `registry.py`, `cli.py doctor`, `llm.py` against local Ollama.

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
