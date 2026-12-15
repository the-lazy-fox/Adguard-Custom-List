"""End-to-end: run build.py as a command against lists served on 127.0.0.1."""

from __future__ import annotations

import functools
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class Server:
    def __enter__(self):
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(FIXTURES))
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def run(d: Path, base: str, gap: str = "gap.txt", local: bool = True) -> subprocess.CompletedProcess[str]:
    cfg = {"covered": [{"name": "Covered fixture", "url": f"{base}/covered.txt"}],
           "gap_sources": [{"name": "Gap fixture", "url": f"{base}/{gap}", "license": "GPL-3.0"}]}
    (d / "config.json").write_text(json.dumps(cfg))
    env = {**os.environ, "ACL_ALLOW_LOCAL_HTTP": "1"} if local else {k: v for k, v in os.environ.items()
                                                                       if k != "ACL_ALLOW_LOCAL_HTTP"}
    return subprocess.run([sys.executable, str(ROOT / "build.py"), "--config", str(d / "config.json"),
                           "--output", str(d / "list.txt"), "--stats", str(d / "stats.json")],
                          capture_output=True, text=True, env=env, timeout=60)


class CliTests(unittest.TestCase):
    def test_f1_f3_build_and_report(self):
        with Server() as base, tempfile.TemporaryDirectory() as t:
            d = Path(t)
            p = run(d, base)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            rules = [ln for ln in (d / "list.txt").read_text().splitlines() if not ln.startswith("!")]
            # deep.new is dropped under new; cdn.allowed is unblocked by an exception; exact.example.org
            # stays as a suffix rule because the covered list only blocks the name itself
            self.assertEqual(rules, ["||exact.example.org^", "|hosts-only.example.io^", "||new.example.org^"])
            self.assertIn("[ok] covered  Covered fixture: 3 rules, 1 exceptions, 0 skipped", p.stdout)
            self.assertIn("[ok] gap      Gap fixture: 8 rules, 2 skipped, 4 kept", p.stdout)
            self.assertIn("[ok] list.txt: 3 rules (written)", p.stdout)
            p2 = run(d, base)
            self.assertIn("[ok] list.txt: 3 rules (unchanged)", p2.stdout)

    def test_f2_missing_source_keeps_the_list(self):
        with Server() as base, tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "list.txt").write_text("! old\n||old.example^\n")
            p = run(d, base, gap="missing.txt")
            self.assertEqual(p.returncode, 1)
            self.assertIn("download failed (HTTPError)", p.stdout)
            self.assertEqual((d / "list.txt").read_text(), "! old\n||old.example^\n")

    def test_s3_local_http_refused_without_the_test_switch(self):
        with Server() as base, tempfile.TemporaryDirectory() as t:
            p = run(Path(t), base, local=False)
            self.assertEqual(p.returncode, 2)
            self.assertIn("url must start with https://", p.stdout)


if __name__ == "__main__":
    unittest.main()
