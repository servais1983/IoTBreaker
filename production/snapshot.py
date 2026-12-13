"""Narrow, signed hand-off between an offline publisher and a read-only viewer."""

import hashlib
import hmac
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
LIMIT = 100_000
SCHEMA = "iotbreaker.summary/1"


class Rejected(ValueError):
    """Generic validation error. Do not put report fields in this message."""


def require(condition):
    if not condition:
        raise Rejected("Invalid input")


def read_file(path: Path, limit: int, private=False):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_size <= limit)
        if private and os.name == "posix":
            require(meta.st_uid == os.geteuid() and meta.st_mode & 0o077 == 0)
        data = stream.read(limit + 1)
        require(0 < len(data) <= limit)
        return data


def secret(path):
    value = read_file(path, 65, private=True).removesuffix(b"\n")
    require(re.fullmatch(rb"[0-9a-f]{64}", value))
    return value


def decode(raw):
    def pairs(items):
        obj = dict(items)
        require(len(obj) == len(items))
        return obj

    def reject(_):
        raise Rejected("Invalid number")

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)
    except (ValueError, RecursionError, OverflowError):
        raise Rejected("Invalid JSON") from None
    require(type(data) is dict)
    return data


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def signature(data, key):
    return hmac.new(key, encode(data), hashlib.sha256).hexdigest()


def validate(summary):
    require(type(summary) is dict and set(summary) == {"schema", "current", "previous", "demo"})
    require(summary["schema"] == SCHEMA and type(summary["demo"]) is bool)
    last = None
    for name in ("current", "previous"):
        row = summary[name]
        if name == "previous" and row is None:
            continue
        require(type(row) is dict and set(row) == {"at", "counts"})
        at = row["at"]
        require(type(at) is str and len(at) == 25)
        dt = datetime.fromisoformat(at)
        require(dt.tzinfo and stamp(dt) == at and (last is None or dt < last))
        last = dt
        counts = row["counts"]
        require(type(counts) is dict and set(counts) == set(LEVELS))
        require(all(type(n) is int and n >= 0 for n in counts.values()))
        require(sum(counts.values()) <= LIMIT)


def load(path, key):
    wrapper = decode(read_file(path, 4096, private=True))
    require(set(wrapper) == {"summary", "mac"} and type(wrapper["mac"]) is str)
    data = wrapper["summary"]
    validate(data)
    require(hmac.compare_digest(signature(data, key).encode(), wrapper["mac"].encode()))
    return data
