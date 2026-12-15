"""Unit tests: rule parsing, coverage, output, safety guards."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import build

NOW = datetime(2026, 12, 15, 21, 0, tzinfo=UTC)


def cfg(covered=("cov",), gaps=("gap",)):
    return {"covered": [{"name": n, "url": f"https://x.example/{n}.txt"} for n in covered],
            "gap_sources": [{"name": n, "url": f"https://x.example/{n}.txt", "license": "GPL-3.0"} for n in gaps]}


class ParseTests(unittest.TestCase):
    def test_rule_forms(self):
        cases = {
            "||ads.example.org^": ("suffix", "ads.example.org"),
            "||Ads.Example.org^$important": ("suffix", "ads.example.org"),
            "||pop.example.org^$dnsrewrite=ad-block.dns.adguard.com": ("suffix", "pop.example.org"),
            "|exact.example.org^": ("exact", "exact.example.org"),
            "plain.example.org": ("exact", "plain.example.org"),
            "0.0.0.0 hosts.example.org": ("exact", "hosts.example.org"),
            "127.0.0.1 loop.example.org # comment": ("exact", "loop.example.org"),
            "@@||ok.example.org^": ("allow_suffix", "ok.example.org"),
            "@@|ok2.example.org^": ("allow_exact", "ok2.example.org"),
        }
        for line, want in cases.items():
            self.assertEqual(build.parse_line(line), want, line)

    def test_skipped_forms(self):
        for line in ("||ads.example.org^$dnsrewrite=1.2.3.4", "||x.example.org^$dnsrewrite=evil.example",
                     "/ads[0-9]+\\.example/", "||ads*.example.org^",
                     "||nounchor.example.org", "1.2.3.4 redirected.example.org", "||10.0.0.1^", "||-bad-.org^",
                     "||a b^", "||example^", "||ex$ample.org^$client=1.2.3.4"):
            self.assertEqual(build.parse_line(line)[0], "skip", line)

    def test_comments_and_hosts_noise(self):
        for line in ("", "! c", "# c", "[Adblock Plus]", "0.0.0.0 localhost", "127.0.0.1 localhost.localdomain"):
            self.assertIsNone(build.parse_line(line), line)

    def test_parse_counts(self):
        r = build.parse("! x\n||a.example.org^\nb.example.org\n/re/\n@@||c.example.org^\n")
        got = (r.suffix, r.exact, r.allow_suffix, r.skipped)
        self.assertEqual(got, ({"a.example.org"}, {"b.example.org"}, {"c.example.org"}, 1))
        self.assertEqual(r.count, 2)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.cov = build.parse("||parent.org^\nexact.org\n@@||allowed.org^\n@@|one.allowed2.org^\n")

    def test_parent_suffix_covers_both_kinds(self):
        src = build.parse("||sub.parent.org^\n|deep.sub.parent.org^\n||parent.org^\n")
        self.assertEqual(build.gap(self.cov, src), (set(), set()))

    def test_exact_covers_exact_only(self):
        src = build.parse("|exact.org^\n||exact.org^\n")
        self.assertEqual(build.gap(self.cov, src), ({"exact.org"}, set()))

    def test_child_rule_does_not_cover_parent(self):
        cov = build.parse("||sub.new.org^\n")
        self.assertEqual(build.gap(cov, build.parse("||new.org^\n")), ({"new.org"}, set()))

    def test_exceptions_win(self):
        src = build.parse("||x.allowed.org^\n||one.allowed2.org^\n||two.allowed2.org^\n")
        self.assertEqual(build.gap(self.cov, src), ({"two.allowed2.org"}, set()))

    def test_tld_alone_never_covers(self):
        cov = build.parse("||org^\n")  # invalid hostname, skipped anyway
        self.assertEqual(build.gap(cov, build.parse("||new.org^\n")), ({"new.org"}, set()))

    def test_minimise(self):
        s, e = build.minimise({"a.org", "x.a.org", "b.org"}, {"a.org", "y.a.org", "c.org", "b.org"})
        self.assertEqual((s, e), ({"a.org", "b.org"}, {"c.org"}))

    def test_render(self):
        rules = build.render_rules({"b.org"}, {"a.org"})
        self.assertEqual(rules, ["|a.org^", "||b.org^"])
        text = build.render(rules, cfg(), NOW)
        self.assertTrue(text.endswith("|a.org^\n||b.org^\n"))
        self.assertIn("! Number of entries: 2", text)
        self.assertIn("! Last modified: 2026-12-15T21:00Z", text)
        self.assertIn("! Source: gap | https://x.example/gap.txt | GPL-3.0", text)
        self.assertIn("! Covered: cov | https://x.example/cov.txt", text)
        for line in text.splitlines():  # S1
            self.assertRegex(line, r"^(!.*|\|\|?[a-z0-9_.-]+\^)$")


class BuildTests(unittest.TestCase):
    def run_build(self, d: Path, lists: dict[str, str], c=None, now=NOW):
        log: list[str] = []

        def fetcher(url: str) -> str:
            name = url.rsplit("/", 1)[1][:-4]
            if name not in lists:
                raise OSError("down")
            return lists[name]

        rc = build.build(c or cfg(), d / "list.txt", d / "stats.json", now, fetcher, log.append)
        return rc, log

    def test_build_writes_then_keeps_unchanged(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            lists = {"cov": "||ads.org^\n", "gap": "||ads.org^\n||new.org^\n|only.org^\n/regex/\n"}
            rc, log = self.run_build(d, lists)
            self.assertEqual(rc, 0)
            self.assertIn("[ok] gap      gap: 3 rules, 1 skipped, 2 kept", log)
            self.assertEqual(build.existing_rules(d / "list.txt"), ["||new.org^", "|only.org^"])
            self.assertEqual(json.loads((d / "stats.json").read_text()), {"cov": 1, "gap": 4})
            first = (d / "list.txt").read_text()
            rc, log = self.run_build(d, lists, now=datetime(2026, 12, 16, tzinfo=UTC))
            self.assertEqual((rc, (d / "list.txt").read_text()), (0, first))
            self.assertTrue(log[-1].endswith("(unchanged)"))

    def test_failed_source_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "list.txt").write_text("! old\n||old.org^\n")
            rc, log = self.run_build(d, {"cov": "||a.org^\n"})
            self.assertEqual(rc, 1)
            self.assertIn("[err] gap      gap: download failed (OSError)", log)
            self.assertEqual((d / "list.txt").read_text(), "! old\n||old.org^\n")

    def test_shrunken_or_empty_source_stops(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "stats.json").write_text(json.dumps({"cov": 10, "gap": 1}))
            rc, log = self.run_build(d, {"cov": "||a.org^\n||b.org^\n", "gap": "||c.org^\n"})
            self.assertEqual(rc, 1)
            self.assertIn("[err] covered  cov: 2 rules, last build had 10: stopping", log)
            self.assertFalse((d / "list.txt").exists())
        with tempfile.TemporaryDirectory() as t:
            rc, log = self.run_build(Path(t), {"cov": "||a.org^\n", "gap": "! empty\n"})
            self.assertEqual(rc, 1)
            self.assertIn("[err] gap      gap: 0 rules, last build had 0: stopping", log)

    def test_corrupt_stats_is_ignored(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "stats.json").write_text("[1, 2]")
            rc, _ = self.run_build(d, {"cov": "||a.org^\n", "gap": "||c.org^\n"})
            self.assertEqual(rc, 0)


class FetchTests(unittest.TestCase):
    def fake(self, final_url: str, body: bytes):
        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def geturl(self):
                return final_url

            def read(self, n):
                return body[:n]

        return lambda req, timeout: Resp()

    def test_redirect_to_another_scheme_is_refused(self):
        orig = build.urllib.request.urlopen
        try:
            build.urllib.request.urlopen = self.fake("http://downgraded.example/x.txt", b"||a.org^")
            with self.assertRaises(build.SourceError):
                build.fetch("https://x.example/x.txt")
            build.urllib.request.urlopen = self.fake("https://other.example/x.txt", b"||a.org^")
            self.assertEqual(build.fetch("https://x.example/x.txt"), "||a.org^")
            build.urllib.request.urlopen = self.fake("https://x.example/x.txt", b"x" * (build.MAX_BYTES + 1))
            with self.assertRaises(build.SourceError):
                build.fetch("https://x.example/x.txt")
        finally:
            build.urllib.request.urlopen = orig


class ConfigTests(unittest.TestCase):
    def check(self, data, msg):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "c.json"
            p.write_text(json.dumps(data) if not isinstance(data, str) else data)
            with self.assertRaises(ValueError) as cm:
                build.load_config(p)
            self.assertIn(msg, str(cm.exception))

    def test_invalid_configs(self):
        good = cfg()
        self.check("{", "cannot read")
        self.check([], "must be an object")
        self.check({**good, "covered": []}, "covered must be a non-empty list")
        bad = cfg()
        bad["gap_sources"][0]["url"] = "http://x.example/a.txt"
        self.check(bad, "gap_sources[0].url must start with https://")
        bad = cfg()
        bad["covered"][0]["url"] = "file:///etc/passwd"
        self.check(bad, "covered[0].url must start with https://")
        bad = cfg(covered=("a",), gaps=("a",))
        self.check(bad, "is used twice")
        bad = cfg()
        bad["covered"][0]["name"] = "x\nTitle: evil"
        self.check(bad, "printable")
        bad = cfg()
        del bad["gap_sources"][0]["license"]
        self.check(bad, "license is required")

    def test_repository_config_is_valid(self):
        c = build.load_config(Path(__file__).resolve().parents[1] / "config.json")
        self.assertTrue(all(s["url"].startswith("https://") for s in c["covered"] + c["gap_sources"]))


if __name__ == "__main__":
    unittest.main()
