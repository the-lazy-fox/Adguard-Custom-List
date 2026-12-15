# Adguard-Custom-List - Interface conventions

Non-UI project: no visual design system. This file fixes the conventions of
the command line, the output files and the messages.

## Command line

```
python3 build.py [--config config.json] [--output adguard-custom-list.txt] [--stats stats.json]
```

- Exit 0: built (written or unchanged). Exit 1: a source failed or shrank,
  nothing written. Exit 2: invalid configuration or arguments.
- Report on standard output, one line per source, plain text tags, no emoji:
  `[ok] covered  HaGeZi Pro++: 252,785 rules, 0 exceptions, 0 skipped`
  `[ok] gap      uBlock Badware: 3,202 rules, 12 skipped, 182 kept`
  `[err] gap     uBlock Badware: download failed (URLError)`
  `[err] covered HaGeZi Pro++: 1,204 rules, last build had 252,785: stopping`
  then `[ok] adguard-custom-list.txt: 214 rules (written|unchanged)`.

## Published list

- Adblock syntax, UTF-8, LF line endings, final newline.
- Header lines start with `! `, in this order: Title, Description, Homepage,
  License, Last modified (ISO 8601 UTC, minutes), Expires (`6 hours`), Number of
  entries, then `! Source: <name> | <url> | <licence>` per gap source and
  `! Covered: <name> | <url>` per covered list.
- Rules: `||hostname^` (name and subdomains) or `|hostname^` (name only),
  lowercase, sorted by hostname, no duplicates.

## stats.json

`{"<source name>": <rule lines read, exceptions and skipped included>}`, sorted keys, 2-space indent.

## config.json

```
{"covered": [{"name": "...", "url": "https://..."}],
 "gap_sources": [{"name": "...", "url": "https://...", "license": "GPL-3.0"}]}
```

Names: 1 to 80 printable characters, unique. Errors name the field:
`config: gap_sources[2].url must start with https://`.
