#!/usr/bin/env python3
"""Build a small AdGuard Home blocklist from the gap left by retired, overlapping lists.

Downloads the lists still in use ("covered") and the retired lists ("gap sources"),
and keeps the plain hostname rules of the gap sources that no covered list blocks.
Rule meaning follows AdGuard's DNS filtering syntax: `||example.org^` blocks the name
and its subdomains; `example.org`, `|example.org^` and `0.0.0.0 example.org` block the
name only; `@@` rules unblock. Anything else (regex, wildcards, modifiers other than
`$important`) is skipped.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TITLE = "Adguard Custom List"
HOMEPAGE = "https://github.com/the-lazy-fox/Adguard-Custom-List"
DESCRIPTION = "Domains of retired, overlapping lists that no list still in use blocks."
MAX_BYTES = 64 * 1024 * 1024
TIMEOUT = 120
SHRINK = 0.5  # a source under half of its last count stops the build

HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HOSTS_IP = re.compile(r"^(?:0\.0\.0\.0|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1?|::)$")
HOSTS_SKIP = {"localhost", "localhost.localdomain", "broadcasthost", "local", "ip6-localhost", "ip6-loopback"}
# Modifiers that still mean "block this name": $important, and the rewrite to AdGuard's own
# block server used by AdGuard's popup list (republished here as a plain block).
BLOCK_MODIFIERS = {"important", "dnsrewrite=ad-block.dns.adguard.com"}
NAME = re.compile(r"^[\x20-\x7e]{1,80}$")


class SourceError(Exception):
    """A source could not be used: the build stops and publishes nothing."""


@dataclass
class Rules:
    suffix: set[str] = field(default_factory=set)
    exact: set[str] = field(default_factory=set)
    allow_suffix: set[str] = field(default_factory=set)
    allow_exact: set[str] = field(default_factory=set)
    skipped: int = 0

    @property
    def count(self) -> int:
        return len(self.suffix) + len(self.exact)

    @property
    def total(self) -> int:
        """Every rule line read, exceptions and skipped rules included: the size guard uses it."""
        return self.count + len(self.allow_suffix) + len(self.allow_exact) + self.skipped


def valid_host(h: str) -> bool:
    return bool(HOSTNAME.match(h)) and not IPV4.match(h)


def parse_line(raw: str) -> tuple[str, str] | None:
    """('suffix'|'exact'|'allow_suffix'|'allow_exact'|'skip', host) or None for a comment or blank."""
    line = raw.strip()
    if not line or line[0] in "!#[":
        return None
    allow = line.startswith("@@")
    if allow:
        line = line[2:]
    # hosts syntax: "0.0.0.0 example.org" (name only)
    parts = line.split()
    if len(parts) >= 2 and not allow and (HOSTS_IP.match(parts[0]) or IPV4.match(parts[0])):
        if len(parts) != 2 or parts[1].startswith("#"):
            parts = parts[:2]
        host = parts[1].lower().rstrip(".")
        if host in HOSTS_SKIP:
            return None
        if not HOSTS_IP.match(parts[0]):
            return ("skip", host)  # answers another address: not a block
        return ("exact", host) if valid_host(host) else ("skip", host)
    if len(parts) != 1:
        return ("skip", line)
    pattern, _, mods = line.partition("$")
    if mods and mods.strip().lower() not in BLOCK_MODIFIERS:
        return ("skip", line)
    p = pattern.lower()
    kind = "exact"
    if p.startswith("||"):
        p, kind = p[2:], "suffix"
    elif p.startswith("|"):
        p = p[1:]
    if p.endswith("^|"):
        p = p[:-2]
    elif p.endswith("^") or p.endswith("|"):
        p = p[:-1]
    elif kind == "suffix":
        return ("skip", line)  # no end anchor: also matches longer names (docs)
    if not valid_host(p):
        return ("skip", line)
    return (("allow_" if allow else "") + kind, p)


def parse(text: str) -> Rules:
    r = Rules()
    for raw in text.splitlines():
        parsed = parse_line(raw)
        if parsed is None:
            continue
        kind, host = parsed
        if kind == "skip":
            r.skipped += 1
        else:
            getattr(r, kind).add(host)
    return r


def parents(host: str) -> Iterable[str]:
    """The name itself, then each parent domain (example.org for a.b.example.org), never the TLD alone."""
    labels = host.split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


def blocked_by(covered: Rules, host: str, suffix: bool) -> bool:
    if any(p in covered.suffix for p in parents(host)):
        return True
    return not suffix and host in covered.exact


def unblocked_by(covered: Rules, host: str) -> bool:
    return host in covered.allow_exact or any(p in covered.allow_suffix for p in parents(host))


def gap(covered: Rules, source: Rules) -> tuple[set[str], set[str]]:
    """(suffix, exact) rules of a source that the covered lists neither block nor unblock."""
    suffix = {h for h in source.suffix if not blocked_by(covered, h, True) and not unblocked_by(covered, h)}
    exact = {h for h in source.exact if not blocked_by(covered, h, False) and not unblocked_by(covered, h)}
    return suffix, exact


def minimise(suffix: set[str], exact: set[str]) -> tuple[set[str], set[str]]:
    """Drop rules already implied by a suffix rule for a parent (or the same name) in the output."""
    def under_parent(h: str) -> bool:
        return any(p in suffix for p in list(parents(h))[1:])

    s = {h for h in suffix if not under_parent(h)}
    e = {h for h in exact if h not in s and not under_parent(h)}
    return s, e


def render_rules(suffix: set[str], exact: set[str]) -> list[str]:
    rows = [(h, f"||{h}^") for h in suffix] + [(h, f"|{h}^") for h in exact]
    return [r for _, r in sorted(rows)]


def render(rules: list[str], cfg: dict[str, Any], now: datetime) -> str:
    head = [f"! Title: {TITLE}", f"! Description: {DESCRIPTION}", f"! Homepage: {HOMEPAGE}",
            "! License: GPL-3.0 (sources below: GPL-3.0, MPL-2.0, MIT or Unlicense)",
            f"! Last modified: {now.strftime('%Y-%m-%dT%H:%MZ')}", "! Expires: 6 hours",
            f"! Number of entries: {len(rules)}"]
    head += [f"! Source: {s['name']} | {s['url']} | {s['license']}" for s in cfg["gap_sources"]]
    head += [f"! Covered: {s['name']} | {s['url']}" for s in cfg["covered"]]
    return "\n".join([*head, "!", *rules]) + "\n"


def existing_rules(path: Path) -> list[str] | None:
    if not path.exists():
        return None
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("!")]


def load_config(path: Path) -> dict[str, Any]:
    allow_local = os.environ.get("ACL_ALLOW_LOCAL_HTTP") == "1"  # tests only
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"config: cannot read {path} ({type(exc).__name__})") from exc
    if not isinstance(cfg, dict):
        raise ValueError("config: must be an object")
    names: set[str] = set()
    for key in ("covered", "gap_sources"):
        items = cfg.get(key)
        if not isinstance(items, list) or not items:
            raise ValueError(f"config: {key} must be a non-empty list")
        for i, s in enumerate(items):
            where = f"{key}[{i}]"
            if not isinstance(s, dict):
                raise ValueError(f"config: {where} must be an object")
            name, url = s.get("name"), s.get("url")
            if not isinstance(name, str) or not NAME.match(name) or "|" in name:
                raise ValueError(f"config: {where}.name must be 1 to 80 printable characters without |")
            if name in names:
                raise ValueError(f"config: {where}.name {name!r} is used twice")
            names.add(name)
            ok = isinstance(url, str) and NAME.match(url.replace("%", "x")[:80]) and " " not in url and (
                url.startswith("https://") or (allow_local and url.startswith("http://127.0.0.1:")))
            if not ok:
                raise ValueError(f"config: {where}.url must start with https://")
            if key == "gap_sources" and not (isinstance(s.get("license"), str) and NAME.match(s["license"])):
                raise ValueError(f"config: {where}.license is required")
    return cfg


def fetch(url: str) -> str:
    # URL validated in load_config (https only); a redirect must stay on https as well
    req = urllib.request.Request(url, headers={"User-Agent": "Adguard-Custom-List-builder"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310
        if not resp.geturl().startswith(url.split("://", 1)[0] + "://"):
            raise SourceError("redirected to another scheme")
        data: bytes = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SourceError("too large")
    return data.decode("utf-8", "replace")


def build(cfg: dict[str, Any], output: Path, stats_path: Path, now: datetime,
          fetcher: Callable[[str], str] = fetch, out: Callable[[str], None] = print) -> int:
    old_stats: dict[str, int] = {}
    if stats_path.exists():
        try:
            old_stats = {str(k): int(v) for k, v in json.loads(stats_path.read_text(encoding="utf-8")).items()}
        except (ValueError, AttributeError):
            old_stats = {}
    stats: dict[str, int] = {}
    parsed: dict[str, Rules] = {}
    failed = False
    for role, key in (("covered", "covered"), ("gap", "gap_sources")):
        for s in cfg[key]:
            label = f"{role:<8} {s['name']}"
            try:
                r = parse(fetcher(s["url"]))
            except (urllib.error.URLError, OSError, ValueError, SourceError) as exc:
                out(f"[err] {label}: download failed ({type(exc).__name__})")
                failed = True
                continue
            before = old_stats.get(s["name"])
            if r.total == 0 or (before and r.total < before * SHRINK):
                out(f"[err] {label}: {r.total:,} rules, last build had {before or 0:,}: stopping")
                failed = True
                continue
            parsed[s["name"]] = r
            stats[s["name"]] = r.total
            if role == "covered":
                allow = len(r.allow_suffix) + len(r.allow_exact)
                out(f"[ok] {label}: {r.count:,} rules, {allow:,} exceptions, {r.skipped:,} skipped")
    if failed:
        out("[err] nothing written: the published list is unchanged")
        return 1
    covered = Rules()
    for s in cfg["covered"]:
        r = parsed[s["name"]]
        covered.suffix |= r.suffix
        covered.exact |= r.exact
        covered.allow_suffix |= r.allow_suffix
        covered.allow_exact |= r.allow_exact
    suffix: set[str] = set()
    exact: set[str] = set()
    for s in cfg["gap_sources"]:
        r = parsed[s["name"]]
        gs, ge = gap(covered, r)
        suffix |= gs
        exact |= ge
        out(f"[ok] gap      {s['name']}: {r.count:,} rules, {r.skipped:,} skipped, {len(gs) + len(ge):,} kept")
    rules = render_rules(*minimise(suffix, exact))
    if existing_rules(output) == rules:
        out(f"[ok] {output.name}: {len(rules):,} rules (unchanged)")
    else:
        output.write_text(render(rules, cfg, now), encoding="utf-8")
        out(f"[ok] {output.name}: {len(rules):,} rules (written)")
    new_stats = json.dumps(dict(sorted(stats.items())), indent=2) + "\n"
    if not stats_path.exists() or stats_path.read_text(encoding="utf-8") != new_stats:
        stats_path.write_text(new_stats, encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="config.json", type=Path)
    ap.add_argument("--output", default="adguard-custom-list.txt", type=Path)
    ap.add_argument("--stats", default="stats.json", type=Path)
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ValueError as exc:
        print(f"[err] {exc}")
        return 2
    return build(cfg, args.output, args.stats, datetime.now(UTC))


if __name__ == "__main__":
    sys.exit(main())
