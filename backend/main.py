"""
backend/main.py — Password Security Analyzer Backend Proxy
Phase 3: Minimal health check and k-anonymity breach check proxy.

SECURITY PRINCIPLES (from docs/scope.md §3.1 & Phase 3 Specification):
  - The backend NEVER receives plaintext passwords.
  - The backend NEVER receives full SHA-1 hashes (only 5-char k-anonymity prefixes).
  - The backend NEVER receives usernames or user identifiers.
  - No database is used.
  - No password data is logged.
  - No arbitrary URL proxying — target URL is hardcoded to HIBP.
"""

import json
import re
import sys
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

# ── Configuration ────────────────────────────────────────────────
HOST = "127.0.0.1"  # Localhost binding
PORT = 8000

# HIBP Range API base URL
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"

# Regex for validating 5-character hexadecimal prefix
HEX_PREFIX_RE = re.compile(r"^[0-9A-Fa-f]{5}$")

# Rate limiting configuration (In-memory, sliding window per IP)
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX_REQUESTS = 30  # requests per window
rate_limit_store = {}


def is_rate_limited(ip: str) -> bool:
    """In-memory rate limiter to prevent local proxy abuse."""
    now = time.time()
    # Clean up old entries
    timestamps = rate_limit_store.get(ip, [])
    timestamps = [t for t in timestamps if now - t < RATE_LIMIT_WINDOW]

    if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
        rate_limit_store[ip] = timestamps
        return True

    timestamps.append(now)
    rate_limit_store[ip] = timestamps
    return False


class RequestHandler(BaseHTTPRequestHandler):
    """HTTP handler serving /api/health and /api/breach-check."""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        # 1. Health check endpoint
        if path == "/api/health":
            self._send_json(200, {"status": "ok"})
            return

        # 2. Breach check k-anonymity proxy endpoint
        # Supports both GET /api/breach-check?prefix=XXXXX and GET /api/hibp/range/XXXXX
        prefix = None
        if path == "/api/breach-check":
            prefix = query.get("prefix", [None])[0]
        elif path.startswith("/api/hibp/range/"):
            prefix = path.replace("/api/hibp/range/", "")

        if prefix is not None:
            self._handle_breach_check(prefix)
            return

        # 404 Not Found
        self._send_json(404, {"error": "not found"})

    def _handle_breach_check(self, prefix: str) -> None:
        """Proxies 5-character SHA-1 prefix request to HIBP API."""

        # Rate limit check
        client_ip = self.client_address[0]
        if is_rate_limited(client_ip):
            self._send_json(429, {"error": "Too many requests. Please wait a minute."})
            return

        # Strict validation: prefix must be exactly 5 hex characters
        if not prefix or not HEX_PREFIX_RE.match(prefix):
            self._send_json(
                400,
                {
                    "error": "Invalid prefix: must be exactly 5 hexadecimal characters (0-9, A-F)"
                },
            )
            return

        clean_prefix = prefix.upper()

        # Fetch from HIBP Pwned Passwords range endpoint
        target_url = f"{HIBP_RANGE_URL}{clean_prefix}"
        req = urllib.request.Request(
            target_url,
            headers={
                "User-Agent": "PasswordSecurityAnalyzer-Portfolio/1.0 (Privacy-First Security Analyzer)"
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                content_type = response.headers.get(
                    "Content-Type", "text/plain; charset=utf-8"
                )
                body = response.read()

                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)
        except urllib.error.HTTPError as e:
            self._send_json(
                e.code, {"error": f"Upstream breach service returned status {e.code}"}
            )
        except Exception:
            self._send_json(
                503,
                {
                    "error": "Breach service unavailable. Core password analyzer remains fully operational."
                },
            )

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    # Silence default request logging to keep output clean and privacy-safe
    def log_message(self, fmt, *args):  # noqa: N802
        pass


def main() -> None:
    server = HTTPServer((HOST, PORT), RequestHandler)
    print(f"[backend] Listening on http://{HOST}:{PORT}")
    print("[backend] GET /api/health           -> {\"status\": \"ok\"}")
    print("[backend] GET /api/breach-check?prefix=XXXXX -> HIBP k-anonymity proxy")
    print("[backend] Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[backend] Shutting down.")
        server.server_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
