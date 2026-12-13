"""Offline publisher. Input reports and their paths are never used by the server."""

import argparse
import os
import re
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from snapshot import (
    LEVELS,
    LIMIT,
    SCHEMA,
    decode,
    encode,
    load,
    read_file,
    require,
    secret,
    signature,
    stamp,
    validate,
)

MAX_BYTES = 16 * 1024 * 1024


def atomic(path, content):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def initialize(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in ("access.token", "summary.key"):
        atomic(state / name, (secrets.token_hex(32) + "\n").encode())
    if os.name == "posix" and os.geteuid() != 0:
        ident = f"{os.geteuid()}:{os.getegid()}"
        atomic(state / "runtime.env", f"REPORT_UID={ident}\n".encode())


def reporting_time(value, zone):
    require(type(value) is str and 19 <= len(value) <= 40)
    require(
        re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?", value)
    )
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        require(zone)
        tz = ZoneInfo(zone)
        local = dt.replace(tzinfo=tz)
        # Reject ambiguous and nonexistent local times during DST changes.
        require(local.utcoffset() == local.replace(fold=1).utcoffset())
        require(local.astimezone(timezone.utc).astimezone(tz).replace(tzinfo=None) == dt)
        dt = local
    require(dt <= datetime.now(timezone.utc) + timedelta(minutes=5))
    return stamp(dt)


def aggregate(path, zone=None):
    raw = decode(read_file(path, MAX_BYTES))
    require(raw.get("tool_version") == "4.0.0")
    require(type(raw.get("session_id")) is str and raw["session_id"].strip())
    when = reporting_time(raw.get("generated_at"), zone)
    rows, stats = raw.get("findings"), raw.get("statistics")
    require(type(rows) is list and len(rows) <= LIMIT and type(stats) is dict)
    require(set(LEVELS[:-1]) <= stats.keys() <= set(LEVELS))
    counts = dict.fromkeys(LEVELS, 0)
    for row in rows:
        require(type(row) is dict and type(row.get("severity")) is str)
        level = row["severity"]
        require(level in LEVELS)
        counts[level] += 1
    require(all(type(n) is int and n >= 0 for n in stats.values()))
    require(all(stats.get(level, 0) == counts[level] for level in LEVELS))
    return {"at": when, "counts": counts}


def demo():
    now = datetime.now(timezone.utc)

    def row(days, amounts):
        return {"at": stamp(now - timedelta(days=days)), "counts": dict(zip(LEVELS, amounts))}

    return {
        "schema": SCHEMA,
        "demo": True,
        "current": row(0, [2, 7, 18, 12, 6, 1]),
        "previous": row(30, [5, 11, 14, 17, 7, 0]),
    }


def publish(state, data):
    validate(data)
    path = state / "summary.json"
    key = secret(state / "summary.key")
    if path.exists():
        previous = load(path, key)
        # A sample must never replace a real publication.
        require(previous["demo"] or not data["demo"])
        if not previous["demo"]:
            require(data["current"]["at"] > previous["current"]["at"] or data == previous)
    atomic(path, encode({"summary": data, "mac": signature(data, key)}) + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("state"))
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "demo", "verify", "rotate-token", "export-html"):
        commands.add_parser(name)
    cmd = commands.add_parser("publish")
    cmd.add_argument("report", type=Path)
    cmd.add_argument("--previous", type=Path)
    cmd.add_argument("--same-scope", action="store_true", help="Confirm comparable study scope")
    cmd.add_argument("--zone", help="IANA timezone for v4 timestamps without an offset")
    args = parser.parse_args()
    state = args.state
    try:
        if args.command == "init":
            initialize(state)
        elif args.command == "rotate-token":
            secret(state / "access.token")
            atomic(state / "access.token", (secrets.token_hex(32) + "\n").encode())
        elif args.command in ("verify", "export-html"):
            key = secret(state / "summary.key")
            require(key != secret(state / "access.token"))
            data = load(state / "summary.json", key)
            if args.command == "export-html":
                from dashboard import render

                atomic(state / "dashboard.html", render(data, standalone=True))
        elif args.command == "demo":
            publish(state, demo())
        else:
            require(not args.previous or args.same_scope)
            current = aggregate(args.report, args.zone)
            old = aggregate(args.previous, args.zone) if args.previous else None
            publish(state, {"schema": SCHEMA, "demo": False, "current": current, "previous": old})
    except FileExistsError:
        sys.exit("State directory already exists. No credentials were replaced.")
    except (OSError, ValueError, TypeError, OverflowError, ZoneInfoNotFoundError):
        sys.exit("Operation rejected. Check permissions, input format, dates, scope and integrity.")
    print("OK:", args.command)


if __name__ == "__main__":
    main()
