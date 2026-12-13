# NOW

Index: `native-audit` — lean, Docker-free grey-box security audit agent (Python 3.11+;
`httpx`, `pydantic`, `websockets`, CLI on argparse; host tools found with `shutil.which`).

Status: ✅ Complete — published 2026-12-13 at `DaniFleet/native-audit` (MIT); Sprints 1-4 + M-09 built. Sprint 3 ACCEPTED and committed `fb43a1a`: Hunter/Skeptic loop
(`orchestrator.py`, `verifier.py`, `reporters/markdown.py`, `cli.py scan`) proven
live on a seeded stdlib target: 5 routes, 3/3 known bugs, 0 false positives, 8
turns. Reviewer FAIL open on stop-reason wording; Daniel accepted the slice.
M-04 (resume, unique finding ids, `native-audit resume`) passed review
(round 3, PASS WITH FINDINGS) and is committed `356e3ef`. M-05 (read-only live probe) is in
committed `c0f3b41`: module, CLI wiring and live evidence on the
finding, plus M-06 (session import, memory-only and redacted) is committed `8a0b01d`
after three review rounds, and M-07 (SARIF) passed review round 5 (PASS WITH FINDINGS) and is committed
`b728dc9`, and M-08 (CDP bridge) is committed `7ab77ca` (344 tests), and M-09 (opencode-go provider, `muse-ember-1.1-free` default) is committed `bf660b1`: 348 tests. Published at `DaniFleet/native-audit` (MIT) on 2026-12-13.

Next action: none — project called done by Daniel 2026-12-13. Residuals below stand; the opencode-go live proof ran 2026-12-13 — result in Open below.

Nothing is pending a commit.

## What works

- Repo-local `.venv` (Python 3.11.16, gitignored): `python3.11 -m venv .venv && .venv/bin/pip install -e '.[dev]'`.
- `.venv/bin/native-audit --version` → `native-audit 0.0.1`.
- `.venv/bin/native-audit doctor` → tool/browser table, LLM endpoint, localhost-only Ollama probe.
  Exits 0 when Ollama is down and says so; installs nothing.
- `.venv/bin/pytest -q` → `344 passed` (no external network: `httpx.MockTransport`,
  registry tested against a fake PATH directory; the sandbox tests start a loopback listener
  and prove a confined local run cannot reach it).
- SARIF (`reporters/sarif.py`): every scan that reaches the report writes `.audit/results.sarif` (2.1.0, one rule per
  slugged class, level from severity, repo-relative `uri` and `startLine` when a route owns the
- CDP (`browser_bridge.py`): `--cdp http://127.0.0.1:9222` attaches to the operator browser (loopback
  only, never launched), navigates its own tab once to the typed `--url` (an exact-entry tab is read as-is), and merges JS-only routes in
  (probed under --probe); they are recorded and marked checked without a hunt (no server source). `--browser-only`
  prints discovery with no model or ledger. Header notes keep flags, never cookie values.
  endpoint, finding id as the fingerprint). Deterministic: same ledger and route table, same bytes.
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
  `.audit/{scope,coverage,findings}.json` written atomically and byte-identical on reopen;
  `Coverage.dropped` carries per-candidate drop reasons.
- Hunter (`orchestrator.py`): static route extraction over `*.py` (decorators, `path -> (methods,
  handler)` tables, path comparisons; comment lines and `.venv`/hidden dirs skipped), one strict-JSON
  Hunter prompt per route, one repair retry, bounded threads (default 4), ledger `pending`→`checked`,
  overshoot-proof turn reservation in `LLMClient`.
- Skeptic (`verifier.py`): `real` needs a verbatim excerpt quote plus root cause and one-line fix;
  `false_positive`, foreign evidence and malformed verdicts are dropped with reasons.
- Scan (`native-audit scan --repo DIR --url URL`): guard → sandbox check → provider consent →
  ledger → Hunter → Skeptic → `REPORT.md`; refuses a bad URL/repo/dir, a missing key and a missing
  model before any turn. Provider comes from `--provider` only (default local `ollama`); a hosted
  provider (`groq`, `openai`, `anthropic`, `openrouter`) must be named there, and every hosted run
  prints one egress line (host, files, characters, no code) before the first model call. Groq uses
  `GROQ_API_KEY` from the environment only, model `NATIVE_AUDIT_MODEL` (default
  `openai/gpt-oss-120b`) and a live `/models` check.
- Resume (`M-04`, committed `356e3ef`): `scope.json` carries typed `url`/`repo`; a `scan` whose ledger
  matches dispatches only pending routes and keeps every earlier finding, a mismatch exits 2 with
  the stored target named and no request spent, and `native-audit resume` replays the stored target
  and provider. A route turns `checked` only after its finding or drop is on disk, so a crash
  re-hunts it rather than losing it. Finding ids are `max + 1`, and a repeated verdict for the same
  location and `bug_class` returns the stored id (`kept existing F-NNN`) instead of duplicating;
  a differing re-verdict keeps the reported finding and records the changed fields as a drop note.
  12 tests in `tests/test_cli_resume.py`. `bug_class` is required, so a pre-M-04 `.audit` no
  holding pre-M-04 findings no longer loads (an empty `findings.json` still opens) — the old
  `lab-target/.audit` is a gitignored Sprint 3 artifact; delete it rather than migrate.
- Live probe (`M-05`, committed `c0f3b41`, opt-in `--probe`): one GET per static route under `--url`,
  in scope and under a request cap, so a finding can be checked against a real response. GET only;
  a route with a template marker or a query string is skipped (`needs a value`) because inventing a
  parameter is active testing; a redirect is recorded and never followed; `trust_env=False` so a
  proxy in the environment cannot carry a request off the host; at most `--workers` in flight and
  `--max-requests` total (default 50) with a minimum start spacing. Results go to `.audit/probe.json`
  (atomic, byte-identical on rewrite) and a resumed scan reuses a recorded route instead of
  re-requesting it. `--probe-only` prints the table and exits without a provider, key or ledger.
  Live check on `lab-target`: 5 routes, `/admin` 200, `/health` 200, `/invoice` 400 (needs an id),
  `/login` 200, `/search` 200. The Skeptic prompt always carries a `Live response:` block — status,
  kept headers and a 300-char body head, or `not sent (<note>)`, or `not probed` — and a disproving
  status (401, 403, 404, 5xx) must be stated in the verdict; `real` still needs the verbatim code
  excerpt, so a 200 alone cannot create a finding. The finding carries one `live` line, printed as
  `**Live:**` under its evidence; a cached row is used only for the same origin and path, and a skip note vetoes a
  contradictory status.
  Live run on `lab-target`: 3/3 kept, 0 dropped, 8 turns
  (~$0.0020), `Live: 200` on `/admin`, `Live: 400` on `/invoice` — the report states what answered,
  not what the claim wished.
- Session import (`M-06`, committed `8a0b01d`): `--har PATH` or `--bearer-env VAR` gives the probe the headers
  for every in-scope request — memory only, never written, printed or sent to a model. A HAR entry
  counts only on the base scheme+host+port; only `cookie` and `authorization` are taken; the last
  matching entry wins. `scope.json` records the source (`har`, `env:VAR`), never a value. A run whose
  ledger used auth refuses to start without it, so an anonymous 401 never overwrites a good 200.
  `set-cookie` keeps names and flags and replaces values (`sid=***; HttpOnly; Secure`), and an
  authorization header is scrubbed with and without its scheme word, because a target echoing the
  bare token is the leak that got through by hand.
- Honest 200: the Skeptic prompt always says `Authenticated: yes|no`, and a 200 taken with the
  operator's session does not claim the route is public; the finding's `live` line says
  `; authenticated`. Live proof: `/profile` answers `401` anonymous, `200` with a HAR cookie.
- Target read-only: the scan reads `*.py` under `--repo` only; reads are refused on non-regular
  files (FIFO, socket, device), multi-link files, symlinks at open and any open fd outside
  `--repo`; each refusal is counted as skipped and a FIFO open never blocks. A filesystem race outside those checks cannot be excluded. The audit dir is
  written beside the run (`./.audit` by default), never inside the target; an `--audit-dir` inside
  `--repo` is refused before any write.
- Spend stop: the first response that pushes recorded spend past `--max-cost` stops the run.
  The route stays pending, in-flight responses are discarded, later calls are refused, and the
  CLI prints `scan stopped:` and exits 2 without a report.
- Live proof (2026-12-03, `lab-target/`, 3 seeded bugs): `scan --repo lab-target
  --url http://127.0.0.1:8000 --provider groq --max-turns 12 --max-cost 0.25` → 5 routes,
  3 candidates, 3 findings (1 critical, 2 high), 0 dropped, 8 turns, 2906 in + 2059 out
  (~$0.002 guard). Scorecard: G-1/G-2/G-3 found with true evidence; S-1/S-2 clean. Target
  stopped; port closed.
- Startup, measured 2026-12-02 on this box (Python 3.11.16, load ~5.4, seven warm runs):
  `--version` ~45 ms CPU (40–56 ms wall; imports argparse and the dependency-free `limits`
  helper only), `doctor` ~340 ms CPU (316–459 ms wall; pays for pydantic, httpx and the Ollama
  probe). Round 5 kept that path: the shared budget-stop check lives in `limits.py`, standard
  library only.
- Install weight, clean Python 3.11 venv with runtime deps only: 15.6 MB of files, 17 MB on disk
  (`du`). pydantic 10.2 MB incl. its core, httpx group 3.7 MB, websockets 1.7 MB.

## Scope

- Targets: only what the user names — `--repo` (read-only) and hosts in the explicit `--url` allowlist.
- Out of scope by design: discovery outside the allowlist, brute force, credential reuse,
  exploitation, persistence. Findings carry proof, never a weapon.
- First live runs: localhost and our own lab apps. Any real-world host needs Daniel's dated scope line
  here, one host per run.
- No secrets in the repo: cookies, HAR files, tokens and `.env` are gitignored and runtime-only.

## Open

- Sprint 3 is committed (`fb43a1a`) and accepted with residuals; reviewer FAIL open on
  stop-reason wording.
- Residual risks: a filesystem race outside the read checks cannot be excluded; a provider
  reporting more than its bound can push one call past `--max-cost` (the run stops at once);
  non-Linux fallback unexercised; read-only `/usr` and `/etc` visible in the sandbox; admitted git
  subcommands honour repo textconv; hosted `.py` excerpts may include secrets; prompt portability
  beyond `openai/gpt-oss-120b` unproven.
- Resume is implemented (M-04, committed `356e3ef`): a `scan` into a `.audit` with the same url and repo
  dispatches only pending routes; a different target is refused before any model call and names the
  stored one. Findings take ids from a max+1 counter, so a second run cannot reuse `F-001`. Open
  edge: rescanning the same target after a fix keeps the old findings — use a new `--audit-dir`.
- Live-run incident: without `NATIVE_AUDIT_LLM_PROVIDER=groq` the first invocation refused
  `no model set` before any turn (0 spend). The provider now comes from `--provider` only.
- Hosted egress is explicit (Daniel, 2026-12-03): provider comes from `--provider` only, default
  local; `NATIVE_AUDIT_LLM_PROVIDER` cannot select a hosted model, and a hosted run prints one
  egress line (host, files, characters, no code) before the first model call (SPEC §8). The scan
  reads `*.py` under `--repo` only; secrets inside `.py` would still be excerpted.
- Prompt portability: `openai/gpt-oss-120b` proven live on Groq (3/3 kept); `opencode-go`/`muse-ember-1.1-free` live-proven 2026-12-13 — auth/wiring OK, Hunter 4 candidates, Skeptic strict JSON 1/4 (3 dropped after retry, 1 kept); excerpts are 90 lines/6 KB and may
  miss cross-file middleware.
- CDP entry path: a scan navigates to the typed `--url` path; a resume re-navigates to the origin
  root (the entry path is not persisted). Discovery settles 1 s after load for late fetches.

## Sources

- `master-at-arms/research/Strix/` — upstream study notes (blueprint moved here as `SPEC.md`);
  usestrix/strix, design reference only, no code copied, no publish under that name.
- Name: `native-audit` (decided 2026-12-13, SPEC section 9.1).
