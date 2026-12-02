# native-audit

Docker-free grey-box security audit agent for Python 3.11+. It drives tools already on the host
(`nmap`, `semgrep`, `trivy`, …) and the user's own browser over CDP, then keeps only findings a
skeptic pass can back with code or live-response evidence. Output: `REPORT.md` + SARIF.

**Not:** no Docker image, no bundled browser, no exploitation, brute force or discovery outside the
allowlist. Scope and lab rules are in `SPEC.md` §8.

**Status:** Sprint 1 foundation (SPEC §7.1) — `native-audit doctor` and the LLM client run; no
scan, scope or ledger code yet. Startup and install weight are measured in `NOW.md`, not assumed.

**Name:** `native-audit` is a working title; final name before Sprint 4. This came from a study of
upstream `usestrix/strix` (design reference, no code copied) and must not be published under that
name.

**Gates:** `SPEC.md` §9 holds the open decisions (name, first audit target, LLM default, SARIF
scope).
