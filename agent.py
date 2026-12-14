#!/usr/bin/env python3
from __future__ import annotations
from nuru_core import *
from nuru_ui import *

def _valid_local_authority(authority: str, server_port: int) -> bool:
    if not authority or any(c in authority for c in "\r\n@\\"):
        return False
    try:
        parsed = urllib.parse.urlsplit("//" + authority)
        host, port = (parsed.hostname or "").lower(), parsed.port
    except ValueError:
        return False
    if parsed.path or parsed.query or parsed.fragment or host not in {"localhost", "127.0.0.1"} or authority.endswith(".") or host.endswith("."):
        return False
    return port in (None, server_port)


def make_handler(model_name: str | None = None):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version, sys_version = "NuruLocal/2.0", ""
        latest_report: dict | None = None
        def log_message(self, fmt, *args): return
        def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("Connection", "close")
            self.end_headers(); self.wfile.write(body); self.close_connection = True
        def _local_request_ok(self):
            if not isinstance(self.client_address, tuple) or self.client_address[0] not in ("127.0.0.1", "::1"): return False
            host = self.headers.get("Host", "")
            if not _valid_local_authority(host, self.server.server_port): return False
            origin = self.headers.get("Origin")
            if origin:
                try:
                    p = urllib.parse.urlsplit(origin)
                    if p.scheme != "http" or p.username or p.password or p.path not in ("", "/") or p.query or p.fragment or not _valid_local_authority(p.netloc, self.server.server_port) or p.netloc.lower() != host.lower(): return False
                except ValueError: return False
            fetch = self.headers.get("Sec-Fetch-Site", "").lower()
            return not fetch or fetch in ("same-origin", "none")
        def do_GET(self):
            if not self._local_request_ok(): return self._send(403, b"Local requests only")
            if self.path == "/" : return self._send(200, render_page(model_configured=bool(model_name)))
            if self.path == "/report.json":
                report = getattr(self.server, "latest_report", None)
                if not report: return self._send(404, b'{"error":"No review yet"}', "application/json; charset=utf-8")
                self.send_response(200)
                body = json.dumps(report, ensure_ascii=False, indent=2).encode()
                for k,v in [("Content-Type","application/json; charset=utf-8"),("Content-Length",str(len(body))),("Content-Disposition",'attachment; filename="nuru-review.json"'),("X-Content-Type-Options","nosniff"),("Cache-Control","no-store"),("Content-Security-Policy","default-src 'none'")]: self.send_header(k,v)
                self.end_headers(); self.wfile.write(body); self.close_connection=True; return
            self._send(404, b"Not found")
        def do_POST(self):
            if not self._local_request_ok(): return self._send(403, b"Local requests only")
            if self.path != "/analyze": return self._send(404, b"Not found")
            if self.headers.get_content_type() != "application/x-www-form-urlencoded": return self._send(415, b"Use the review form")
            try: length = int(self.headers.get("Content-Length", "-1"))
            except ValueError: length = -1
            if length < 0 or length > MAX_BODY_BYTES: return self._send(413, b"Input too large or missing length")
            raw = self.rfile.read(length)
            try:
                fields = urllib.parse.parse_qs(raw.decode("utf-8", "strict"), max_num_fields=8, keep_blank_values=True)
                vals = fields.get("text", [])
                if len(vals) != 1: raise ValueError
                text = vals[0]
            except (UnicodeDecodeError, ValueError, urllib.parse.ParseError): return self._send(400, b"Invalid form data")
            if len(text) > MAX_INPUT_CHARS: return self._send(413, b"Text exceeds 12,000 characters")
            redact = fields.get("redact") == ["yes"]
            report = build_report(text, redact)
            self.server.latest_report = report
            findings = [Finding(**x) for x in report["findings"]]
            inds = [Indicator(**x) for x in report["indicators"]]
            review = error = None
            if fields.get("use_ollama") == ["yes"]:
                if not model_name: error = "Local model use was requested but not enabled by the server operator."
                else:
                    try: review = local_ollama_review(redact_text(text) if redact else text, model_name)
                    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc: error = f"Could not get a local model response ({type(exc).__name__})."
            self._send(200, render_page(redact_text(text) if redact else text, findings, review, error, bool(model_name), redact, inds))
        def do_OPTIONS(self): self._send(405, b"Method not allowed")
        do_PUT = do_OPTIONS; do_DELETE = do_OPTIONS; do_PATCH = do_OPTIONS
    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local-only Nuru defensive text review")
    parser.add_argument("--ollama-model", help="Explicitly enable optional Ollama at fixed 127.0.0.1:11434")
    args = parser.parse_args()
    if args.ollama_model and not MODEL_ID_RE.fullmatch(args.ollama_model): parser.error("Invalid Ollama model name")
    server = http.server.HTTPServer(("127.0.0.1", 8765), make_handler(args.ollama_model))
    print("Nuru is listening on http://127.0.0.1:8765 (loopback only; Ctrl+C to stop)", flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__ == "__main__": main()
