# native-audit — SPEC

Product: **native-audit** (working title).
Provenance: the design started as a review of upstream `usestrix/strix`. No upstream code was copied.
That project is design reference only — do not publish under the Strix name.

Status: Sprint 1 foundation runs (SPEC §7.1): registry, LLM client, `doctor`, tests. Build order in §7, lab rules in §8, open decisions in §9.

A Docker-free grey-box security audit agent. It drives tools and a browser that are already installed
on the host, tests each candidate finding against evidence in code or live responses, and writes a
patch-ready report plus SARIF. Installed runtime footprint is 15.6 MB of files (17 MB on disk),
measured in a clean Python 3.11 venv.

## 1. Size and speed philosophy

```
traditional stack:  Docker image (~3.5 GB) + litellm (~204 MB) ≈ 3.7 GB
native-audit:       Python core (15.6 MB measured) + host tools (0) + user's browser via CDP (0)
```

Three consequences:
- No `litellm`: one small `httpx` client instead.
- No bundled browser: connect to the user's Chromium/Chrome/Brave over CDP.
- No duplicate security tools: detect what `$PATH` already has, use that, skip the rest.

Measured 2026-12-02 on the Arch box (Python 3.11.16, load ~5.4): `native-audit --version`
takes ~45 ms CPU (40–56 ms wall) and imports only argparse and the dependency-free `limits`
helper; `native-audit doctor` takes ~340 ms CPU (316–459 ms wall), paying for pydantic, httpx
and the Ollama probe. No blanket startup target: the bare CLI is under 50 ms, a full `doctor`
run is not.

## 2. Dependencies

Three packages only, chosen to keep the install small and the PyPI surface narrow:

| Package | Approx. size | Purpose |
| :--- | :--- | :--- |
| `httpx` | ~3.7 MB | LLM API calls (Ollama, OpenAI-compatible, Claude) + HTTP header probes |
| `pydantic` | ~10.2 MB | Strict JSON schemas for findings, coverage and agent outputs |
| `websockets` | ~1.7 MB | Chrome DevTools Protocol (CDP) bridge |

Sizes are measured from a clean Python 3.11 venv (`pip install httpx pydantic websockets`),
including transitive dependencies and dist-info: 15.6 MB of files, 17 MB on disk. The CLI is
argparse, so `typer`, `rich`, `click` and `pygments` are absent.

## 3. System architecture

```text
 ┌───────────────────────────────────────────────────────────────────────────┐
 │                         CLI ENTRY (argparse)                              │
 │           native-audit scan --repo ./app --url http://localhost:3000      │
 └─────────────────────────────────────┬─────────────────────────────────────┘
                                       │
                                       ▼
 ┌───────────────────┐       ┌───────────────────┐       ┌───────────────────┐
 │   HostRegistry    │       │    ScopeGuard     │       │  SessionManager   │
 │ (shutil.which)    │       │  (Strict Target   │       │ (JWT / Cookies /  │
 │ Detects nmap,     │       │   Allowlist Lock) │       │  HAR Route Import)│
 │ httpx, semgrep,   │       └─────────┬─────────┘       └─────────┬─────────┘
 │ chromium, etc.    │                 │                           │
 └─────────┬─────────┘                 │                           │
           └───────────────────────────┼───────────────────────────┘
                                       ▼
 ┌───────────────────────────────────────────────────────────────────────────┐
 │                     GREY-BOX ORCHESTRATOR (Parallel Loop)                 │
 │                                                                           │
 │   ┌──────────────────┐         ┌──────────────────┐                       │
 │   │  Hunter Workers  │────────►│ Skeptic Verifier │──► [Kills Fake Bugs]  │
 │   │ (Code + Live UI) │         │ (Proof Checker)  │                       │
 │   └────────┬─────────┘         └────────┬─────────┘                       │
 │            │                            │                                 │
 │            ▼                            ▼                                 │
 │     [ Raw LeanLLM ]             [ AuditLedger ]                           │
 │     (httpx / Ollama)            (.audit/coverage.json & findings.json)    │
 └────────────┬──────────────────────────────────────────────────────────────┘
              │
              ▼
 ┌───────────────────┐       ┌───────────────────┐
 │     HumanGate     │──────►│   SafeExecutor    │──► Runs Native Host Tools
 │   ("[y/N] Run?")  │       │ (shell=False +    │    & Existing Browser CDP
 └───────────────────┘       │  Output Truncator)│
                             └───────────────────┘
                                       │
                                       ▼
                     ┌───────────────────────────────────┐
                     │       REPORTERS & OUTPUTS         │
                     │ • .audit/REPORT.md (Fix Patches)  │
                     │ • .audit/results.sarif (GitHub CI)│
                     └───────────────────────────────────┘
```

## 4. Module specifications

### A. `registry.py` — host environment detector

* Scans `$PATH` on startup with `shutil.which()`.
* Audit/surface tools: `nmap`, `httpx`, `semgrep`, `trivy`, `curl`, `jq`, `git`.
* Browser binaries: `chromium`, `google-chrome`, `brave`.
* Builds a `CapabilityProfile`. A missing tool is skipped; the run adapts to what is present.

### B. `llm.py` — LLM router and token guard

* Small `httpx` wrapper supporting:
  * Local Ollama (`http://localhost:11434/v1/chat/completions`) — default target.
  * OpenAI-compatible endpoints (`/v1/chat/completions`): OpenAI, OpenRouter, Groq, DeepSeek.
  * Anthropic Claude (`/v1/messages`).
* Token guard: track input/output tokens from response metadata each turn. On `--max-cost` or
  `--max-turns`, hard-stop and save session state.

### C. `scope_guard.py`, `sandbox.py` and `executor.py` — safety and execution

* Two layers. `ScopeGuard` decides *whether* a command may run: exact `--url` allowlist, argv URL/IP
  tokens, and path operands that must resolve inside `--repo` or an explicit root; a relative
  operand resolves against `--repo`, the base the child runs in. `sandbox.py`
  decides what the running process can *touch*: bubblewrap gives it read-only `/usr`, `/bin`, `/sbin`,
  `/lib`, `/lib64` and `/etc`, a private `/tmp`, a read-only `repo`, and exactly one writable mount,
  `.audit`. The audit bind is mounted after the read-only repo, so a `.audit` nested inside the
  repo stays writable; a run whose `audit_dir` equals `repo` is refused. No network namespace
  unless the command was confirmed as a network command.
* Confinement is kernel-enforced and always reported: `Result.confined` is true only when `bwrap`
  ran. On a platform without bubblewrap the executor falls back to the guard alone and marks the
  result `confined=False` with a reason; `sandbox=False` is reported the same way, never silently.
* The scan writes its audit directory beside the run, never inside the target: an `--audit-dir`
  that resolves inside `--repo` is refused before any write.
* No shell injection: every CLI call is `subprocess.run(args_list, shell=False, timeout=60)`.
* HumanGate: print active network commands in yellow and wait for `[y/N]`. Config may pre-approve only
  statically declared read-only local commands. The gate itself is headless: it calls an injected
  `confirm` callable and refuses when none is supplied; the CLI renders the prompt.
* Log truncator: save full raw stdout to `.audit/logs/<tool>_<timestamp>.log`, trim noise, send only
  high-signal summaries to the LLM.

### D. `browser_bridge.py` and `session.py` — SPA and auth awareness

* CDP bridge over `websockets` to a local browser started with `--remote-debugging-port=9222`. Reads
  rendered React/Vue DOM, extracts client-side routes, checks CSP/CORS/cookie flags. No Playwright.
  Built shape (M-08): loopback endpoint only, one navigation to the typed `--url`, same-origin
  exact-entry tab attached read-only or own tab created-and-closed, discovered routes merged in (probed under --probe) and recorded without
  a hunt, `browser.json` beside `probe.json`, and `--browser-only` for a model-free proof.
* Session manager: `--har PATH` or `--bearer-env VAR`, so authenticated endpoints are not skipped.
  The session is memory only: `scope.json` records the source (`har`, `env:VAR`), never a value. A
  HAR contributes only `cookie` and `authorization` from entries on the target's scheme+host+port.
  Secrets are scrubbed from response headers, bodies and errors before anything is written, and a
  200 taken with the operator's own session is reported as `authenticated`, never as a public route.

### E. `orchestrator.py` and `verifier.py` — hunter and skeptic

1. Static route extraction: with `--repo`, map route files, middleware and config first, so every
   endpoint is known before probing.
2. Hunter phase: parallel checks across discovered endpoints and code paths for misconfiguration,
   missing auth middleware, insecure defaults, logic weaknesses.
3. Skeptic phase: a second adversarial prompt tries to *disprove* each candidate by checking actual
   middleware/sanitization in code or live header/status evidence. Only evidence-backed findings
   survive.
4. Optional live probe (`--probe`, off by default): one GET per static route under `--url`, in scope
   and under a request cap, so a claim can be confronted with a real response. GET only; a templated
   or parameterised path is skipped rather than guessed; a redirect is recorded and never followed;
   no proxy from the environment; results land in `.audit/probe.json` and are reused by a resumed
   run. `--probe-only` prints the table with no model, key or ledger, so the probe can be proven
   against a lab target for free.

### F. `ledger.py` and `reporters/` — resumable memory and CI output

* Resumable state in `.audit/`:
  * `scope.json` — target, active tools, auth config.
  * `coverage.json` — files/endpoints checked vs. pending; supports `native-audit resume` after
    `Ctrl+C`.
  * `findings.json` — validated Pydantic objects; a finding may carry one `live` line, the
    observed status and evidence head that confronted its claim.
* Resume is a property of the directory, not a flag: `scope.json` carries the `url` and `repo` that
  own it. A scan against that same target dispatches only the routes still pending; a different url
  or repo is refused before any model call. A route is written as checked only after its finding or
  drop is durable, so a crash re-hunts that route instead of losing it. Finding ids are monotonic
  (`max + 1`), and a repeated verdict for the same location and `bug_class` returns the stored id
  rather than adding a duplicate.
* Outputs:
  * `REPORT.md` — summary, severity, evidence, root cause, and a ready-to-apply code/config fix.
  * `results.sarif` — SARIF v2.1.0, so results can feed a GitHub Actions security tab.

## 5. Repository structure

```text
native-audit/
├── pyproject.toml
├── README.md
├── src/
│   └── native_audit/
│       ├── __init__.py
│       ├── cli.py              # Commands: init, doctor, scan, resume
│       ├── config.py           # Loads audit.toml & .env
│       ├── llm.py              # httpx LLM client + token tracker
│       ├── registry.py         # shutil.which() tool & browser detector
│       ├── scope_guard.py      # Allowlist & command sanitizer
│       ├── sandbox.py          # Bubblewrap confinement (kernel-enforced)
│       ├── executor.py         # Safe subprocess runner + HumanGate + truncator
│       ├── browser_bridge.py   # CDP websocket client for local Chromium/Brave
│       ├── session.py          # Auth cookies/headers + HAR parser
│       ├── ledger.py           # Pydantic models & .audit/ state persistence
│       ├── orchestrator.py     # Grey-box Hunter loop
│       ├── verifier.py         # Adversarial Skeptic filter
│       ├── prompts.py          # Hunter & Skeptic system prompts
│       └── reporters/
│           ├── markdown.py     # Generates REPORT.md with code patches
│           └── sarif.py        # Generates CI/CD SARIF JSON
└── tests/
    ├── test_scope_guard.py
    ├── test_sandbox.py
    ├── test_executor.py
    ├── test_ledger.py
    └── test_registry.py
```

## 6. CLI

```bash
uv tool install native-audit   # or pipx install native-audit

native-audit doctor            # what the host already has
# [✓] nmap  [✓] httpx  [✓] semgrep  [✓] chromium  [✗] trivy (optional)

native-audit init              # short setup wizard: LLM target, allowlist, limits

native-audit scan --repo ./my-api --url http://localhost:3000 --max-cost 1.00

native-audit resume            # continue an interrupted run from .audit/
```

`init` writes `audit.toml`; secrets stay in `.env` or the environment, never in the tracked config.

## 7. Build order (4 sprints)

Each sprint must work standalone before the next starts.

1. **Foundation:** `pyproject.toml`, `registry.py`, `cli.py` (`doctor`), `llm.py` talking to local
   Ollama.
2. **Safety and memory:** `scope_guard.py`, `executor.py` (HumanGate, log truncation), `ledger.py`
   (Pydantic schemas).
3. **The brain:** `orchestrator.py` (hunter), `verifier.py` (skeptic), `reporters/markdown.py`. First
   audit runs against a purpose-built local target from §9.
4. **Polish:** `browser_bridge.py` (CDP), `session.py` (HAR/JWT), `reporters/sarif.py`. Name finalised
   before publish.

## 8. Scope and lab rules

Copied from `NOW.md`; that file stays authoritative while the lab is in the incubator.

- Targets: only what the user names — `--repo` (read-only) and hosts in the explicit `--url`
  allowlist.
- Unconfirmed commands run with no network namespace: no socket can leave the process, enforced by
  the kernel and not by argv rules.
- Inside the sandbox `--repo` is read-only and `.audit` is the only writable mount; a host without
  bubblewrap falls back to the guard alone and reports `confined=False`.
- Out of scope by design: discovery outside the allowlist, brute force, credential reuse,
  exploitation, persistence. Findings carry proof, never a weapon.
- First live runs: localhost and our own lab apps. Any real-world host needs Daniel's dated scope
  line in `NOW.md`, one host per run.
- No secrets in the repo: cookies, HAR files, tokens and `.env` are gitignored and runtime-only.
- History stays clean: check before any commit; placeholder values only.

The scan reads source files inside `--repo` only. A local model keeps that text on the box.
Naming a hosted provider with `--provider` is the operator's consent to send route excerpts,
and every hosted run prints one egress line before the first model call: provider host, files
read and characters sent, never code text.

Reads are refused on non-regular files (FIFO, socket, device), multi-link files, symlinks at
open, and any file whose open fd does not resolve under the repo; each refusal is counted and
skipped, and the file is never read or sent. Opens never block on a FIFO. A filesystem race
outside those checks cannot be excluded.

Spend admits a call only when its bound fits under the cap: two tokens per prompt character plus
chat framing, plus `max_tokens` of output. After each response the recorded spend is checked,
and the first response that pushes it past the cap stops the run: that route stays pending,
in-flight responses are discarded, no further call is admitted, and the CLI exits 2 with
`scan stopped:` and no report. No claim is made that a single call cannot exceed the cap.

## 9. Open questions

1. **Publish name.** `native-audit` is a working title. Final name decided before Sprint 4. Never
   published under the Strix name.
2. **First audit target (Sprint 3).** Purpose-built local vulnerable app, or one of our own repos.
   Decide before Sprint 3 starts.
3. **LLM default.** Local Ollama first; a hosted provider is optional and configured per run. Confirm
   no hosted key is ever the default path.
4. **SARIF default.** Findings-only. No automatic upload or patch application from CI in v1.
