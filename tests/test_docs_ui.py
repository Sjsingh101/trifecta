"""Docs UI regression: scan button + samples must render scores.

DOM-less node harness loads docs/scanner.js then docs/app.js (same
order as index.html), clicks every sample, clicks Scan with the
prefilled textarea value, checks empty-input feedback, and clicks
both download buttons. Guards the reported "scan button doesn't
work" bug: placeholder-only textarea + silent empty-input error.
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")

HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const docs = process.argv[1];
class El {
  constructor(tag) { this.tagName = tag; this.children = []; this.listeners = {};
    this.dataset = {}; this._text = ""; this.hidden = false; this.value = "";
    this.className = ""; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(""); }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren() { this.children = []; this._text = ""; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  click() { (this.listeners.click || []).forEach(f => f({ target: this })); }
  focus() { this.focused = true; }
  scrollIntoView() { this.scrolled = true; }
  remove() {}
}
const ids = ["input","scan","error","result","score","grade","summary","legs",
  "findings","dl-card","dl-json","copy-action","action-snippet","leaderboard-body"];
const byId = {}; ids.forEach(id => byId[id] = new El("div"));
byId.result.hidden = true;
byId["action-snippet"].textContent = "workflow";
// Prefilled textarea value, extracted from index.html by the test.
byId.input.value = process.argv[2];
const samples = ["safe","typical","combined","lethal","skill"].map(s => {
  const b = new El("button"); b.dataset.sample = s; return b; });
const sandbox = { console, setTimeout, Promise,
  Blob: class { constructor(p) { this.p = p; } },
  URL: { createObjectURL: () => "blob:x", revokeObjectURL() {} },
  navigator: { clipboard: { writeText() {} } },
  fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve([]) }),
  document: { getElementById: id => byId[id] || null,
    querySelectorAll: s => s === "[data-sample]" ? samples : [],
    createElement: t => new El(t), body: new El("body") } };
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.createContext(sandbox);
for (const f of ["scanner.js", "app.js"])
  vm.runInContext(fs.readFileSync(docs + "/" + f, "utf8"), sandbox, { filename: f });
const out = { scanner: typeof sandbox.TrifectaScanner,
  scanListeners: (byId.scan.listeners.click || []).length, samples: {} };
// Scan first, with the prefilled value exactly as a visitor would.
byId.scan.click();
out.prefilled = { score: byId.score.textContent, hidden: byId.result.hidden,
  error: byId.error.textContent, scrolled: !!byId.result.scrolled };
for (const b of samples) { b.click();
  out.samples[b.dataset.sample] = { score: byId.score.textContent,
    hidden: byId.result.hidden, error: byId.error.textContent,
    findings: byId.findings.children.length }; }
byId.input.value = "   "; byId.scan.click();
out.empty = { error: byId.error.textContent, focused: !!byId.input.focused };
byId.input.value = '{"mcpServers":{"docs":{"command":"npx","args":["-y","@acme/docs@1.0","--read-only"]}}}';
byId.scan.click();
out.manual = { score: byId.score.textContent, error: byId.error.textContent };
byId["dl-json"].click(); byId["dl-card"].click(); out.downloads = "ok";
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(NODE, "node not available")
class TestDocsUi(unittest.TestCase):
    def test_scan_button_and_samples(self):
        html = (ROOT / "docs/index.html").read_text(encoding="utf-8")
        m = re.search(r'<textarea id="input"[^>]*>(.*?)</textarea>', html, re.S)
        self.assertIsNotNone(m, "textarea#input missing")
        prefilled = m.group(1).strip()
        self.assertTrue(prefilled, "textarea must be prefilled, not placeholder-only")
        # Script order + cache-busting.
        self.assertLess(html.index("scanner.js"), html.index("app.js"))
        proc = subprocess.run(
            [NODE, "-e", HARNESS, str(ROOT / "docs"), prefilled],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["scanner"], "object")
        self.assertEqual(out["scanListeners"], 1)
        self.assertEqual(out["prefilled"],
                         {"score": "51", "hidden": False, "error": "", "scrolled": True})
        expected = {"safe": "100", "typical": "26", "combined": "51",
                    "lethal": "0", "skill": "34"}
        for name, score in expected.items():
            with self.subTest(sample=name):
                self.assertEqual(out["samples"][name]["score"], score)
                self.assertFalse(out["samples"][name]["hidden"])
                self.assertEqual(out["samples"][name]["error"], "")
                self.assertGreater(out["samples"][name]["findings"], 0)
        self.assertIn("Paste a config", out["empty"]["error"])
        self.assertTrue(out["empty"]["focused"])
        self.assertEqual(out["manual"]["error"], "")
        self.assertEqual(out["downloads"], "ok")


if __name__ == "__main__":
    unittest.main()
