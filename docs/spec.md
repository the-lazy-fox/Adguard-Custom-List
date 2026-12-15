# Adguard-Custom-List - Spec

## Summary

A DNS blocklist for AdGuard Home, rebuilt every night by GitHub Actions. When
lists that mostly overlap are retired from an AdGuard setup, a few of their
domains are blocked by no remaining list. This project downloads the retired
lists ("gap sources") and the lists still in use ("covered"), keeps only the
gap, and publishes it as one small list. Coverage stays the same with fewer
lists, and the gap follows upstream changes on its own.

## Project type

Non-UI: a command-line build script and a scheduled workflow. Phase 2 is
reduced to output and interface conventions; Phase 5 runs the real command
against local HTTP fixtures and once against the live sources.

## Assumptions

- Python 3.12+ standard library only (no dependency to install or audit).
- Configuration in `config.json`, committed: names and public URLs of the
  covered lists and of the gap sources. It holds no private data.
- Output `adguard-custom-list.txt` at the repository root, served by
  `raw.githubusercontent.com` (the repository is public so AdGuard Home can
  download it without credentials).
- Licence GPL-3.0. A list is absorbed as a gap source only when its licence
  allows redistribution in a GPL-3.0 work: GPL-3.0, MPL-2.0, MIT, Unlicense or CC0,
  checked on the source repository. Lists under another or no licence
  (Dandelicence, non-commercial, none stated) stay direct lists in AdGuard
  Home. The header names each source and its licence.
- Policy (owner, 2026-12-15): widest coverage; an active list whose rules are
  mostly also in the other lists (less than half unique) moves into this list
  when its licence allows; big lists with frequent updates stay direct.
- Schedule: every 6 hours (03:17, 09:17, 15:17, 21:17 UTC), plus a manual run,
  so absorbed threat lists stay about as fresh as AdGuard's own updates.
- Rule semantics follow AdGuard's DNS filtering syntax
  (KnowledgeBaseDNS, `docs/general/dns-filtering-syntax.md`):
  `||example.org^` blocks the name and its subdomains; `example.org`,
  `|example.org^` and `0.0.0.0 example.org` block the name only; `@@` rules
  unblock; regex, wildcard and modifier rules are not interpreted, except
  `$important` and `$dnsrewrite=ad-block.dns.adguard.com` (AdGuard's popup
  list sends blocked names to AdGuard's block server), both read as a block.

## Critical flows (Phase 5 test plan)

### F1 - Build the gap list
- Acceptance criteria:
  - [ ] Every rule of a gap source that is a plain hostname rule (suffix
        `||d^`, or exact) and that no covered list blocks is in the output.
  - [ ] A gap domain counts as covered when a covered suffix rule exists for
        it or for one of its parents, or (for an exact gap rule) when a
        covered exact rule exists for it. An exact covered rule does not cover
        a gap suffix rule.
  - [ ] A gap domain unblocked by a covered exception (`@@`, itself or a
        parent) is left out: the exception would win.
  - [ ] Inside the output, a suffix rule makes rules for its subdomains
        redundant: they are dropped. Output is sorted and unique.
  - [ ] Rules that are not plain hostname rules (regex, wildcards, other
        modifiers, IP addresses, invalid names) are skipped and counted.
  - [ ] The header gives title, description, homepage, licence, last
        modified, expiry, entry count and every source with its URL and
        licence. Output in Adblock syntax: `||d^` for suffix, `|d^` for exact.

### F2 - Safe nightly update
- Acceptance criteria:
  - [ ] When the rules are unchanged, the file is not rewritten (no daily
        commit for a new timestamp only).
  - [ ] Any source that cannot be downloaded, or that comes back with fewer
        than half the rule lines of the last run (`stats.json`, exceptions and
        skipped rules counted, so a list of exceptions only is not empty), stops the
        build with a non-zero exit and leaves the published file untouched.
  - [ ] The workflow runs the tests, then the build, and commits the list and
        `stats.json` only when they changed; a failure fails the workflow (the
        owner gets GitHub's failure e-mail).

### F3 - Report
- Acceptance criteria:
  - [ ] The command prints, per source: hostname rules, skipped rules, and for
        gap sources how many rules are kept; then the output total.

## Architecture

### Module tree

```
build.py                 CLI: load config, fetch, parse, compute, write
config.json              covered lists and gap sources
adguard-custom-list.txt  the published list (generated)
stats.json               hostname rules per source at the last build (generated)
tests/test_build.py      unit tests (unittest)
tests/test_cli.py        end-to-end runs of build.py against a local HTTP server
tests/fixtures/          small source lists
.github/workflows/build.yml
```

### Data model

- `Rules`: `suffix: set[str]`, `exact: set[str]`, `allow_suffix: set[str]`,
  `allow_exact: set[str]`, `skipped: int`.
- `stats.json`: `{source name: hostname rule count}`.

### External dependencies

The list URLs in `config.json` (HTTPS only); GitHub Actions (`actions/checkout`
pinned to a commit).

## Test strategy

- Unit (`python -m unittest`): parser per rule form, coverage rules (parents,
  exact vs suffix, exceptions), in-output deduplication, header, unchanged
  file not rewritten, failed or shrunken source aborts, config validation.
- End to end: `build.py` run as a subprocess against fixtures served on
  127.0.0.1, checking the file, the exit codes and the printed report; one
  live run against the real sources.
- Lint and types: ruff and mypy (dev tools, not needed at run time).

## Security

Applies: the build downloads untrusted content from the internet, runs in CI
with write access to the repository, and publishes a list that changes DNS
answers for a household.

### Threats and mitigations
| Threat | Mitigation |
|---|---|
| A source is compromised and adds popular domains (blocks the owner's internet) or injects odd rules | only plain hostname rules are kept and re-written from a validated hostname (no modifiers such as `$dnsrewrite` can pass); the output only blocks, never rewrites or unblocks; a source can only add domains that it already blocked before the overlap |
| A source fails or is truncated, so the list shrinks or grows wildly | download failure or a source under half of its last count aborts the build; the previous file stays published |
| Huge or slow download | 64 MB cap per source, 120 s timeout |
| Non-HTTPS or local URLs in the configuration | URLs must be `https://` (tests may use `http://127.0.0.1`, enabled only by an environment variable the workflow never sets) |
| Workflow abuse (supply chain, token scope) | no third-party action except `actions/checkout` pinned to a commit SHA; `permissions: contents: write` only; no secret used; runs only on schedule and manual dispatch, never on pull requests |
| Injection in the output header | source names and URLs come from the committed config, validated (printable, no newline) |

### Security requirements
- S1: no rule with modifiers, wildcards or regex reaches the output; every
  output line is a comment, `||<hostname>^` or `|<hostname>^`.
- S2: a failed or shrunken source never publishes a new list.
- S3: only HTTPS sources in the published configuration.
- S4: the workflow has no secret, pinned actions, minimal permissions.

## Out of scope
- Reading the owner's AdGuard configuration (the covered list is kept in
  `config.json`; the owner's infrastructure audit checks that it matches).
- Allowlists, user rules, regex rules.
