# QA report (Phase 5)

Date: 2026-12-15. Non-UI project: the end-to-end tests run `build.py` as a
command against lists served on 127.0.0.1, then one live run against the real
sources.

| Suite | Passed | Failed |
|---|---|---|
| Unit (`tests/test_build.py`) | 18 | 0 |
| End to end (`tests/test_cli.py`) | 3 | 0 |

Flows covered:

- F1 build: covered parent suffix, exact versus suffix, exceptions winning,
  subdomains dropped under a kept parent, skipped rule forms, header and rule
  format (every line checked against the allowed forms).
- F2 safe update: unchanged rules leave the file untouched (same bytes, new
  timestamp not written); a missing source (HTTP 404) exits 1 and keeps the
  published file; a shrunken or empty source stops the build; local `http`
  refused without the test switch (exit 2).
- F3 report: per-source lines and the total, as in the interface conventions.

Fix loop: loop 1 found one wrong test expectation ("kept" is counted before
subdomains are dropped under a kept parent: 4, not 3); the test was corrected,
the code was right.

Live run (2026-12-15 21:57 local):

```
[ok] gap      uBlock filters - Badware risks: 3,179 rules, 250 skipped, 166 kept
[ok] gap      AdGuard DNS Popup Hosts filter: 1,004 rules, 0 skipped, 33 kept
[ok] gap      HaGeZi Windows/Office Tracker: 400 rules, 0 skipped, 15 kept
[ok] adguard-custom-list.txt: 214 rules (written)
```

A second run printed `214 rules (unchanged)`.

Increment (same day): 7 active lists with less than half unique rules
(Samsung, Apple, AWAvenue, Scam, Badware Hoster, ShadowWhisperer Malware,
NoCoin) moved to the gap sources, schedule every 6 hours. 21/21 tests, live
build 7,509 rules. A DNS spot check on the owner's
primary server showed 3 of 4 sampled names answered today (not blocked by the
remaining lists), so the list adds real coverage; the fourth is caught by a
pattern rule the builder does not interpret, which only makes the list
slightly larger than needed.

Increment 2 (same day): OISD Big, 1Hosts Lite and Steven Black absorbed
(mostly duplicates, licences GPL-3.0, MPL-2.0, MIT). 21/21 tests, live build
90,191 rules, 2 MB.
