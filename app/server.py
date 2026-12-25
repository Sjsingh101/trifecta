"""Stdlib-only server so `python3 -m app.server` works with zero installs.
Same API surface as app.main (FastAPI). Pasted configs are never stored/logged.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .scanner import scan

ROOT = Path(__file__).resolve().parent.parent
MAX_BODY = 200_000


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # never log request bodies/paths with data
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self._send(200, (ROOT / "static/index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/health":
            return self._send(200, json.dumps({"status": "ok", "service": "trifecta", "stores_configs": False}))
        if self.path == "/api/leaderboard":
            p = ROOT / "data/leaderboard.json"
            if p.is_file():
                return self._send(200, p.read_bytes())
            return self._send(404, json.dumps({"detail": "run scripts/scan_public.py first"}))
        if self.path.startswith("/api/samples/"):
            name = Path(self.path).name
            p = ROOT / "samples" / name
            if p.is_file():
                return self._send(200, p.read_bytes(), "text/plain; charset=utf-8")
        return self._send(404, json.dumps({"detail": "not found"}))

    def do_POST(self):
        if self.path != "/api/scan":
            return self._send(404, json.dumps({"detail": "not found"}))
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY:
            return self._send(413, json.dumps({"detail": "input too large (200 KB max)"}))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            report = scan(str(payload.get("text", "")))
            return self._send(200, json.dumps(report.to_dict()))
        except (ValueError, json.JSONDecodeError) as exc:
            return self._send(422, json.dumps({"detail": str(exc)}))


def main(port: int = 8000):
    print(f"Trifecta running at http://127.0.0.1:{port}  (configs are analysed in memory, never stored)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
