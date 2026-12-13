"""Regression tests for the retirement of the unauthenticated API."""

import pytest

from core.api import create_app, serve


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/api/v1/scan"),
        ("GET", "/api/v1/scan/unused"),
        ("GET", "/api/v1/sessions"),
        ("GET", "/api/v1/sessions/demo"),
        ("GET", "/api/v1/findings"),
        ("GET", "/api/v1/health"),
        ("OPTIONS", "/api/v1/scan"),
    ],
)
def test_retired_endpoints_do_not_dispatch_or_read_data(method, path, tmp_path):
    db = tmp_path / "must-not-exist.db"
    client = create_app(None, db_path=str(db)).test_client()
    response = client.open(path, method=method)
    assert response.status_code == 410
    assert response.json == {"status": "retired"}
    assert response.headers["Cache-Control"] == "no-store"
    assert not db.exists()


def test_old_entry_point_exits_without_opening_a_listener():
    with pytest.raises(SystemExit, match="No listener started"):
        serve(None)
