"""Synthetic fixtures only. No raw inventory or active modules required."""

import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import manage
from dashboard import render
from snapshot import LEVELS, Rejected, encode, load, read_file, secret, signature
from viewer import application


def example():
    return {
        "session_id": "SENSITIVE",
        "generated_at": "2025-01-03T08:30:25.123456",
        "tool_version": "4.0.0",
        "risk_score": 0.0,
        "statistics": dict(zip(LEVELS[:-1], [1, 0, 0, 0, 1])),
        "engagement": {"operator": "SENSITIVE"},
        "devices": [{"code": "SENSITIVE"}],
        "findings": [{"severity": "INFO", "note": "SENSITIVE"}, {"severity": "CRITICAL"}],
    }


class Reports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "state"
        self.path = self.state / "summary.json"
        self.report = root / "input.json"
        self.report.write_bytes(encode(example()))
        manage.initialize(self.state)
        self.token = secret(self.state / "access.token")
        self.key = secret(self.state / "summary.key")
        self.bearer = "Bearer " + self.token.decode()
        self.sample = manage.demo()
        manage.publish(self.state, self.sample)
        self.app = application(self.state)

    def cli(self, *args):
        return subprocess.run(
            [
                sys.executable,
                str(Path(__file__).with_name("manage.py")),
                "--state",
                str(self.state),
                *map(str, args),
            ],
            capture_output=True,
            check=False,
        )

    def request(self, route="/", auth=None, method="GET", **extra):
        env = {"PATH_INFO": route, "REQUEST_METHOD": method, "HTTP_AUTHORIZATION": auth or ""}
        response = []
        with contextlib.redirect_stderr(io.StringIO()) as events:
            body = b"".join(self.app({**env, **extra}, lambda *a: response.extend(a)))
        self.assertNotIn(self.token.decode(), events.getvalue())
        self.assertNotIn("SENSITIVE", events.getvalue())
        return int(response[0][:3]), dict(response[1]), body

    def test_strict_minimization(self):
        row = manage.aggregate(self.report, "Europe/Brussels")
        self.assertEqual(row["at"], "2025-01-03T07:30:25+00:00")
        self.assertEqual(row["counts"]["UNKNOWN"], 0)
        data = {"current": row, "previous": None, "demo": False, "schema": self.sample["schema"]}
        manage.publish(self.state, data)
        self.app = application(
            self.state, clock=lambda: datetime.fromisoformat(row["at"]).timestamp()
        )
        for path in ("/", "/api/v1/summary", "/metrics"):
            status, _, body = self.request(path, self.bearer)
            self.assertEqual(status, 200)
            for unsafe in (b"SENSITIVE", b"devices", b"session_id", self.key, self.token):
                self.assertNotIn(unsafe, body)
        self.assertNotIn(b"SENSITIVE", self.path.read_bytes())
        self.assertEqual(load(self.path, self.key), data)

    def test_bad_inputs_keep_last_summary(self):
        before = self.path.read_bytes()
        for bad in [
            b"{",
            b'{"a":1,"a":2}',
            b'{"a":NaN}',
            b"[" * 1500,
            b"\xff",
            encode({**example(), "tool_version": "0.1"}),
            encode({**example(), "findings": [{}]}),
            encode({**example(), "findings": [{"severity": "SENSITIVE"}]}),
            encode({**example(), "statistics": {}}),
            encode({**example(), "statistics": {**example()["statistics"], "INFO": True}}),
            encode({**example(), "generated_at": "2100-01-01T10:00:00Z"}),
        ]:
            with self.subTest(length=len(bad)):
                self.report.write_bytes(bad)
                with self.assertRaises((ValueError, TypeError)):
                    manage.aggregate(self.report, "UTC")
                self.assertEqual(self.path.read_bytes(), before)
        result = self.cli("publish", self.report, "--zone", "UTC")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"SENSITIVE", result.stderr)
        self.assertEqual(self.path.read_bytes(), before)

    def test_unknown_and_empty(self):
        raw = example()
        raw["findings"].append({"severity": "UNKNOWN"})
        raw["statistics"]["UNKNOWN"] = 1
        self.report.write_bytes(encode(raw))
        self.assertEqual(manage.aggregate(self.report, "UTC")["counts"]["UNKNOWN"], 1)
        raw.update(findings=[], statistics=dict.fromkeys(LEVELS, 0))
        self.report.write_bytes(encode(raw))
        self.assertEqual(sum(manage.aggregate(self.report, "UTC")["counts"].values()), 0)

    def test_timezone_must_be_unambiguous(self):
        with self.assertRaises(Rejected):
            manage.aggregate(self.report)
        for t in ("2025-03-30T02:23:00", "2025-10-26T02:23:00"):
            with self.assertRaises(Rejected):
                manage.reporting_time(t, "Europe/Brussels")
        self.assertEqual(
            manage.reporting_time("2025-10-26T02:23:00+02:00", None), "2025-10-26T00:23:00+00:00"
        )

    def test_publish_scope_and_chronology(self):
        previous = self.report.with_name("old.json")
        previous.write_bytes(encode({**example(), "generated_at": "2024-12-01T09:00:00Z"}))
        args = ["publish", self.report, "--zone", "UTC", "--previous", previous]
        self.assertNotEqual(self.cli(*args).returncode, 0)
        self.assertEqual(self.cli(*args, "--same-scope").returncode, 0)
        self.assertEqual(self.cli("verify").returncode, 0)
        self.assertNotEqual(self.cli("demo").returncode, 0)
        self.assertNotEqual(self.cli("publish", previous).returncode, 0)
        with self.assertRaises(Rejected):
            manage.publish(self.state, {**self.sample, "previous": self.sample["current"]})

    def test_interrupted_publication(self):
        before = self.path.read_bytes()
        with patch("manage.os.replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                manage.publish(self.state, self.sample)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(list(self.state.glob(".pending-*")))

    def test_size_limits(self):
        with self.assertRaises(Rejected):
            read_file(self.report, 10)
        with patch.object(manage, "LIMIT", 1):
            with self.assertRaises(Rejected):
                manage.aggregate(self.report, "UTC")

    def test_missing_and_invalid_publication(self):
        for raw in (b"{", b"{}", self.path.read_bytes().replace(b'"demo":true', b'"demo":false')):
            self.path.write_bytes(raw)
            self.assertEqual(self.request("/readyz")[0], 503)
            self.assertEqual(self.request("/metrics", self.bearer)[0], 503)
        self.path.unlink()
        self.assertEqual(self.request("/healthz")[0], 200)
        self.assertEqual(self.request("/readyz")[0], 503)

    def test_even_signed_extra_fields_are_rejected(self):
        data = {**self.sample, "notes": "SENSITIVE"}
        self.path.write_bytes(encode({"summary": data, "mac": signature(data, self.key)}))
        self.assertEqual(self.request("/", self.bearer)[0], 503)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_permissions_and_link_rejection(self):
        self.path.chmod(0o644)
        self.assertEqual(self.request("/readyz")[0], 503)
        self.path.unlink()
        self.path.symlink_to(self.state / "access.token")
        self.assertEqual(self.request("/readyz")[0], 503)

    def test_authentication_and_rotation(self):
        basic = "Basic " + base64.b64encode(b"observer:" + self.token).decode()
        for route in ["/", "/metrics", "/api/v1/summary"]:
            for bad in [
                None,
                "Basic SENSITIVE",
                "Bearer ",
                "Bearer é",
                "Bearer " + self.key.decode(),
            ]:
                self.assertEqual(self.request(route, bad)[0], 401)
            for valid in [basic, self.bearer]:
                self.assertEqual(self.request(route, valid)[0], 200)
        self.assertNotEqual(self.cli("init").returncode, 0)
        self.assertEqual(self.cli("rotate-token").returncode, 0)
        self.assertEqual(self.request("/", self.bearer)[0], 401)
        new = secret(self.state / "access.token")
        self.assertEqual(self.request("/", "Bearer " + new.decode())[0], 200)
        (self.state / "access.token").unlink()
        self.assertEqual(self.request("/readyz")[0], 503)

    def test_read_only_surface(self):
        for verb in ["PUT", "DELETE", "POST", "PATCH", "OPTIONS"]:
            self.assertEqual(self.request("/api/v1/scan", self.bearer, verb)[0], 405)
        for route in ["/api/v1/findings", "/api/v1/sessions", "/state", "/other/SENSITIVE"]:
            self.assertEqual(self.request(route, self.bearer)[0], 404)
        self.assertEqual(self.request("/", self.bearer, QUERY_STRING="SENSITIVE")[0], 400)
        self.assertEqual(self.request("/", self.bearer, CONTENT_LENGTH="1")[0], 400)
        status, headers, body = self.request("/", self.bearer, "HEAD")
        self.assertEqual((status, body), (200, b""))
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_stale_data(self):
        when = datetime.fromisoformat(self.sample["current"]["at"]).timestamp()
        for elapsed in [-301, 3601]:
            self.app = application(self.state, max_age_hours=1, clock=lambda: when + elapsed)
            self.assertEqual(self.request("/readyz")[0], 503)
            self.assertEqual(self.request("/api/v1/summary", self.bearer)[0], 503)
            self.assertEqual(self.request("/healthz")[0], 200)

    def test_demo_is_identified_everywhere(self):
        self.assertTrue(json.loads(self.request("/api/v1/summary", self.bearer)[2])["demo"])
        self.assertIn(b'demo="true"', self.request("/metrics", self.bearer)[2])
        self.assertIn("Données fictives".encode(), self.request("/", self.bearer)[2])
        self.assertNotIn(b"<script", render(self.sample))
        self.assertNotIn(b"<a href", render(self.sample, standalone=True))


if __name__ == "__main__":
    unittest.main()
