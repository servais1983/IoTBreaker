"""Retired network API. The reporting service is isolated under production/.

An existing deployment importing the factory must never silently retain
access to raw records, jobs or the execution engine.
"""


def create_app(config=None, db_path: str = ""):
    """Compatibility tombstone for WSGI deployments still using this factory."""
    from flask import Flask, jsonify

    app = Flask("iotbreaker_retired", static_folder=None)

    @app.before_request
    def retired():
        response = jsonify({"status": "retired"})
        response.status_code = 410
        response.headers["Cache-Control"] = "no-store"
        return response

    return app


def serve(config, host: str = "127.0.0.1", port: int = 8888, db_path: str = ""):
    """Fail closed instead of opening the legacy development server."""
    raise SystemExit(
        "Legacy API retired. No listener started. "
        "See production/README.md for the isolated, read-only reporting service."
    )
