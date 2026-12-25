import io
import json
import os
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from app.cli import discover, main

ROOT = pathlib.Path(__file__).resolve().parent.parent
S = lambda n: str(ROOT / "samples" / n)


def run(args, env=None):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False):
        os.environ.pop("GITHUB_OUTPUT", None)
        if env:
            os.environ.update(env)
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_safe_passes_min_80(self):
        code, out, _ = run(["scan", S("safe.json"), "--min-score", "80",
                            "--fail-on-trifecta"])
        self.assertEqual(code, 0)
        self.assertIn("100/100", out)
        self.assertIn("PASS", out)

    def test_typical_fails_min_80_and_trifecta(self):
        code, out, _ = run(["scan", S("risky.json"), "--min-score", "80",
                            "--fail-on-trifecta"])
        self.assertEqual(code, 1)
        self.assertIn("26/100", out)
        self.assertIn("lethal trifecta complete", out)

    def test_lethal_fails_grade_gate(self):
        code, _, _ = run(["scan", S("lethal.json"), "--fail-on-grade", "C"])
        self.assertEqual(code, 1)

    def test_no_threshold_passes_even_lethal(self):
        code, _, _ = run(["scan", S("lethal.json")])
        self.assertEqual(code, 0)

    def test_json_format_valid(self):
        code, out, _ = run(["scan", S("risky.json"), "--format", "json",
                            "--fail-on-trifecta"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(data["pass"])
        self.assertTrue(data["results"][0]["trifecta_complete"])
        self.assertTrue(any(f["line"] for f in data["results"][0]["findings"]))

    def test_markdown_and_sarif_valid(self):
        code, out, _ = run(["scan", S("safe.json"), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("## Trifecta scan", out)
        code, out, _ = run(["scan", S("lethal.json"), "--format", "sarif"])
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])

    def test_missing_file_exit_2(self):
        code, _, err = run(["scan", "nope/missing.json"])
        self.assertEqual(code, 2)
        self.assertIn("no config found", err)

    def test_discovery_and_github_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / ".cursor").mkdir()
            (root / ".cursor" / "mcp.json").write_text(
                pathlib.Path(S("safe.json")).read_text())
            self.assertEqual([p.name for p in discover(root)], ["mcp.json"])
            out_file = root / "gh_out"
            summary = root / "summary.md"
            cwd = os.getcwd()
            os.chdir(root)
            try:
                code, out, _ = run(
                    ["scan", "--min-score", "80", "--github",
                     "--summary-file", str(summary)],
                    env={"GITHUB_OUTPUT": str(out_file)})
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0)
            self.assertIn("score=100", out_file.read_text())
            self.assertIn("trifecta-complete=false", out_file.read_text())
            self.assertIn("Trifecta scan", summary.read_text())

    def test_github_annotations_have_file_and_line(self):
        code, out, _ = run(["scan", S("risky.json"), "--github"])
        self.assertIn("::error file=", out)
        self.assertIn(",line=", out)


if __name__ == "__main__":
    unittest.main()
