# native-audit

Docker-free grey-box security audit agent for Python 3.11+. It drives tools already on the host
(`nmap`, `semgrep`, `trivy`, …) and the user's own browser over CDP, then keeps only findings a
skeptic pass can back with code or live-response evidence. Output: `REPORT.md` + SARIF.
SARIF locations are repo-relative. A route's file is used exactly as extracted; a finding path that
is absolute on any host keeps only its file name, because a CI artifact must not carry a host path.

**Not:** no Docker image, no bundled browser, no exploitation, brute force or discovery outside the
allowlist. Scope and lab rules are in `SPEC.md` §8.

**Status:** Sprint 4 built. `native-audit scan` runs the Hunter/Skeptic loop over a scoped
repo, probes each route live, resumes a crashed run, imports a session the operator already has,
and writes `REPORT.md` plus `results.sarif` (and `browser.json` with `--cdp`). Sprint 4 is built,
CDP included: `--browser-only` proves browser discovery against a lab target with no model call.
Live state and measured weight are in `NOW.md`, not assumed.

**Name:** `native-audit` is a working title; final name decided before publish. This came from a study of
upstream `usestrix/strix` (design reference, no code copied) and must not be published under that
name.

**Gates:** `SPEC.md` §9 holds the open decisions (name, first audit target, LLM default, SARIF
scope).
