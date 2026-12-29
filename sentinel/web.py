import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .__main__ import ORDER, html_report
from .detector import detect_ssh, detect_web


def build_page():
    alerts = detect_ssh(Path("samples/auth.log").read_text().splitlines())
    alerts += detect_web(Path("samples/access.log").read_text().splitlines())
    alerts.sort(key=lambda a: ORDER[a.severity])
    return html_report(alerts).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(build_page())


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()