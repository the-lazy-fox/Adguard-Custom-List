# Validation report (Phase 4)

Date: 2026-12-15.

| Check | Command | Result | Fixes applied |
|---|---|---|---|
| Lint | `ruff check .` (E, F, W, I, UP, B, SIM, S, RUF) | 0 issues | list unpacking, long test line, stray noqa |
| Types | `mypy` (strict, build.py) | 0 issues | none |
| Tests | `python3 -m unittest discover -s tests` | 21 tests passed | see below |
| Dependencies | none at run time (standard library only) | nothing to audit | none |
| Private data | grep for addresses, domains, tokens of the owner's site | none | none |
| Licences of absorbed lists | GitHub licence of each source repository | GPL-3.0, MIT, Unlicense | Dandelicence and unstated licences kept as direct lists |
| Live build | `python3 build.py` | 24 covered lists, 3 gap sources, 214 rules, about 7 s | lists of exceptions only, and lists of special rules only, were read as empty and stopped the build: the size guard now counts every rule line; AdGuard's popup list writes blocks as `$dnsrewrite=ad-block.dns.adguard.com`, now read as a block |

## Security review

Checked against the threat model in `docs/spec.md`.

- Output (S1): every line is a comment, `||<host>^` or `|<host>^`, rebuilt
  from a validated hostname; modifiers never pass, except the two that mean
  "block" and are dropped on output. Tested on the rendered file.
- Failed or shrunken source (S2): nothing is written, exit 1, the published
  file stays; tested for a download error, a source under half its last size
  and an empty source.
- HTTPS only (S3): configuration URLs must be `https://`; local `http` only
  with `ACL_ALLOW_LOCAL_HTTP=1`, which the workflow never sets (tested both
  ways). A redirect to another scheme is refused; downloads are capped at
  64 MB with a 120 s timeout (tested).
- Workflow (S4): only `actions/checkout` pinned to a commit SHA (v7.0.1),
  `permissions: contents: write`, no secret, triggers limited to the schedule
  and manual dispatch, `concurrency` so two runs never push together.
- Header injection: names and URLs from the configuration must be printable
  ASCII without `|` or newline (tested).

Findings:

### Low: a compromised source can add any hostname it blocks
- Severity: Low
- Location: build.py (`gap`)
- Recommendation: accepted. A gap source can only add names it blocks
  itself, exactly as when the list was enabled in AdGuard; the list cannot
  unblock or rewrite. The daily diff in the repository history shows every
  change.
- Confidence: high

### Info: the configuration shows which public lists the owner uses
- Severity: Info
- Location: config.json
- Recommendation: accepted by the owner (public repository requested); it
  holds only public list names and URLs, nothing about the network.
- Confidence: high

No second reviewer was available (no `codex` CLI); findings were re-read
against the code.
