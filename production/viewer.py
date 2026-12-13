"""Read-only WSGI surface for signed, aggregated IoTBreaker summaries."""

import base64
import hashlib
import hmac
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from dashboard import CSS, metrics, render
from snapshot import encode, load, require, secret

STYLE_DIGEST = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
HEADERS = [
    ("Cache-Control", "private, no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    (
        "Content-Security-Policy",
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        f"form-action 'none'; style-src 'sha256-{STYLE_DIGEST}'; img-src data:",
    ),
]


def authorized(header, token):
    if not isinstance(header, str) or not header.isascii() or len(header) > 160:
        return False
    method, _, value = header.partition(" ")
    if method.lower() == "basic":
        expected = base64.b64encode(b"observer:" + token)
    elif method.lower() == "bearer":
        expected = token
    else:
        return False
    return hmac.compare_digest(value.encode(), expected)


def application(state: Path, max_age_hours=720, clock=time.time):
    require(1 <= max_age_hours <= 8760)

    def serve(environ, start_response):
        method = environ.get("REQUEST_METHOD")
        route = environ.get("PATH_INFO")
        public = route in ("/healthz", "/readyz")

        def send(status, body=b"", mime="application/json", headers=()):
            start_response(
                status,
                HEADERS
                + list(headers)
                + [
                    ("Content-Length", str(len(body))),
                    ("Content-Type", mime),
                ],
            )
            if not public:
                # Only allowlisted route labels; never record headers, query strings or paths.
                label = {"/": "page", "/api/v1/summary": "summary", "/metrics": "metrics"}
                print(
                    f"reporting route={label.get(route, 'other')} status={status[:3]}",
                    file=sys.stderr,
                    flush=True,
                )
            return [b"" if method == "HEAD" else body]

        if method not in ("GET", "HEAD"):
            return send("405 Method Not Allowed", headers=[("Allow", "GET, HEAD")])
        if environ.get("QUERY_STRING") or environ.get("CONTENT_LENGTH") not in (None, "", "0"):
            return send("400 Bad Request")
        if route == "/healthz":
            return send("200 OK", b'{"status":"live"}')
        if route not in ("/", "/metrics", "/api/v1/summary", "/readyz"):
            return send("404 Not Found")
        try:
            token = secret(state / "access.token")
            if not public and not authorized(environ.get("HTTP_AUTHORIZATION", ""), token):
                return send(
                    "401 Unauthorized",
                    headers=[
                        ("WWW-Authenticate", 'Basic realm="IoTBreaker reports"'),
                    ],
                )
            key = secret(state / "summary.key")
            require(not hmac.compare_digest(key, token))
            data = load(state / "summary.json", key)
            age = clock() - datetime.fromisoformat(data["current"]["at"]).timestamp()
            require(-300 <= age <= max_age_hours * 3600)
        except (OSError, ValueError, OverflowError, TypeError):
            return send("503 Service Unavailable", b'{"status":"unavailable"}')
        if route == "/readyz":
            return send("200 OK", b'{"status":"ready"}')
        if route == "/":
            return send("200 OK", render(data), "text/html; charset=utf-8")
        if route == "/metrics":
            return send("200 OK", metrics(data), "text/plain; version=0.0.4; charset=utf-8")
        return send("200 OK", encode(data))

    return serve


if __name__ == "__main__":
    from waitress import serve

    # Containers use an explicit port mapping bound to the host's loopback interface.
    bind = "0.0.0.0" if os.environ.get("REPORT_CONTAINER") == "1" else "127.0.0.1"
    app = application(
        Path(os.environ.get("REPORT_STATE", "state")),
        int(os.environ.get("REPORT_MAX_AGE_HOURS", "720")),
    )
    serve(
        app,
        host=bind,
        port=8890,
        threads=4,
        max_request_header_size=8192,
        max_request_body_size=1024,
        channel_timeout=15,
        connection_limit=64,
        cleanup_interval=5,
        expose_tracebacks=False,
        clear_untrusted_proxy_headers=True,
    )
