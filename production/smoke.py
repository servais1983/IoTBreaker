"""Read the running viewer over loopback. Used on synthetic data in CI."""

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

from snapshot import secret


def fetch(route, token=None, expected=200):
    req = urllib.request.Request("http://127.0.0.1:8890" + route)
    if token:
        req.add_header("Authorization", "Bearer " + token.decode())
    try:
        response = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if response.status != expected:
            sys.exit(f"Unexpected status for {route}: {response.status}")
        return response.read()


if __name__ == "__main__":
    access = secret(Path("state/access.token"))
    fetch("/healthz")
    fetch("/readyz")
    fetch("/", expected=401)
    fetch("/api/v1/sessions", expected=404)
    if b"IoTBreaker" not in fetch("/", access):
        sys.exit("Dashboard missing")
    if b"iotbreaker_findings" not in fetch("/metrics", access):
        sys.exit("Metrics missing")
    if json.loads(fetch("/api/v1/summary", access))["schema"] != "iotbreaker.summary/1":
        sys.exit("Unexpected document")
    print("Reporting service OK")
