# Adguard-Custom-List

A small DNS blocklist for AdGuard Home, rebuilt every night.

When several blocklists overlap, retiring the redundant ones saves memory and
update time, but each retired list usually blocked a few domains that no
other list has. This list keeps exactly those: the domains of the retired
lists ("gap sources") that none of the lists still in use ("covered") blocks.
Coverage stays the same with fewer lists, and the gap follows upstream
changes on its own.

## Use it

In AdGuard Home: Filters > DNS blocklists > Add blocklist > Add a custom list,
with this URL:

```
https://raw.githubusercontent.com/the-lazy-fox/Adguard-Custom-List/main/adguard-custom-list.txt
```

The list only makes sense next to the covered lists named in its header.

## How it is built

`build.py` (Python standard library only) downloads every list in
`config.json`, reads the rules as AdGuard Home does (DNS filtering syntax):

- `||example.org^` blocks the name and its subdomains;
- `example.org`, `|example.org^` and `0.0.0.0 example.org` block the name only;
- `@@` rules unblock, and win over a plain block;
- regex, wildcard and modifier rules are not interpreted, except `$important`
  and AdGuard's `$dnsrewrite=ad-block.dns.adguard.com`, read as a block.

A gap rule is kept when no covered rule blocks it (a suffix rule for the
name or a parent, or an exact rule when the gap rule is exact) and no covered
exception unblocks it. Rules under a kept parent are dropped. The output uses
`||name^` and `|name^` only.

Safety: a source that cannot be downloaded, or that comes back with less than
half the rules of the last build (`stats.json`), stops the build and the
published list stays as it was. Only HTTPS sources are accepted, downloads are
capped at 64 MB, and the file is rewritten only when the rules change.

The GitHub workflow runs the tests, then the build, every 6 hours (and on
demand from the Actions tab), and commits the list when it changed.

## Change the lists

Edit `config.json`: `covered` holds the lists still enabled in AdGuard Home,
`gap_sources` the retired ones (with their licence). Keep `covered` in step
with AdGuard Home, otherwise the list blocks less than intended (a list
enabled but not declared) or repeats domains (the other way round).

## Run it locally

```sh
python3 build.py
python3 -m unittest discover -s tests
```

## Licence

GPL-3.0. A list is absorbed only when its licence allows it (GPL-3.0, MPL-2.0,
MIT, Unlicense or CC0); the others stay direct lists in AdGuard Home. Sources:
[HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists),
[AdGuard SDNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) and
[uBlock Origin assets](https://github.com/uBlockOrigin/uAssets),
[AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule),
[Scam Blocklist](https://github.com/durablenapkin/scamblocklist),
[NoCoin](https://github.com/hoshsadiq/adblock-nocoin-list),
[OISD](https://oisd.nl/), [1Hosts](https://github.com/badmojr/1Hosts),
[Steven Black hosts](https://github.com/StevenBlack/hosts) and
[ShadowWhisperer BlockLists](https://github.com/ShadowWhisperer/BlockLists), served through
[AdGuard's HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry).
The header of the list names every source.
