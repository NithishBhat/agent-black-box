"""Append-only, hash-chained log (the "black box").

Each line of the log is one JSON record. Every record carries the hash of the
record before it (prev_hash) and its own hash, computed as

    hash = SHA-256( canonical_json(record without "hash") )

Editing, deleting or reordering any line breaks every hash after it.
The dashboard (web/index.html) re-implements the same canonical form in JS,
so keep the two in sync: sorted keys, no spaces, UTF-8, no ASCII escaping.

Limitation (say it in the demo): someone with write access can rewrite the
whole chain from scratch. Publishing the head hash somewhere else (a commit, a
Discord message, a chain) is what pins history. See verify.py --head.
"""

import hashlib
import json
import os
import time

GENESIS = "0" * 64


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(body):
    body = {k: v for k, v in body.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


class _Lock:
    """Cross-platform lock file so parallel tool calls don't fork the chain."""

    def __init__(self, path, timeout=5.0, stale=15.0):
        self.path = path + ".lock"
        self.timeout = timeout
        self.stale = stale
        self.fd = None

    def __enter__(self):
        deadline = time.time() + self.timeout
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                return self
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(self.path) > self.stale:
                        os.remove(self.path)
                        continue
                except OSError:
                    pass
                if time.time() > deadline:
                    raise TimeoutError("could not lock " + self.path)
                time.sleep(0.02)

    def __exit__(self, *exc):
        os.close(self.fd)
        try:
            os.remove(self.path)
        except OSError:
            pass


def _last_record(path):
    if not os.path.exists(path):
        return None
    last = None
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                last = line
    return json.loads(last) if last else None


def append(path, record):
    """Append one record to the chain and return it (with seq, prev_hash, hash)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with _Lock(path):
        last = _last_record(path)
        body = dict(record)
        body["seq"] = (last["seq"] + 1) if last else 0
        body["prev_hash"] = last["hash"] if last else GENESIS
        body["hash"] = record_hash(body)
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(canonical(body) + "\n")
        return body


def verify_lines(lines):
    """Check a list of JSON lines. Returns (ok, count, head_hash, problem)."""
    prev = GENESIS
    count = 0
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, count, prev, "line %d is not valid JSON" % (i + 1)
        if rec.get("seq") != count:
            return False, count, prev, "line %d: expected seq %d, found %r (deleted or reordered)" % (i + 1, count, rec.get("seq"))
        if rec.get("prev_hash") != prev:
            return False, count, prev, "line %d (seq %d): prev_hash does not match the previous record" % (i + 1, count)
        if record_hash(rec) != rec.get("hash"):
            return False, count, prev, "line %d (seq %d): contents were modified after logging" % (i + 1, count)
        prev = rec["hash"]
        count += 1
    return True, count, prev, None


def verify(path):
    with open(path, "r", encoding="utf-8") as f:
        return verify_lines(f.read().splitlines())


# --- Public checkpoints ("anchors") -------------------------------------------
# The chain alone proves a log is self-consistent, not that it is the original:
# whoever holds the file can delete it and build a brand-new chain. An anchor
# is {"log", "count", "head", "ts"} published somewhere the laptop can't rewrite
# later (here: a commit pushed to GitHub). Only the hash is published, so the
# anchor reveals nothing about what the agent did.

def load_anchors(path, log_name=None):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                a = json.loads(line)
                if log_name is None or a.get("log") == log_name:
                    out.append(a)
    return out


def check_anchors(lines, anchors):
    """Check a log against published anchors. Returns (ok, matched, problem)."""
    recs = [json.loads(l) for l in lines if l.strip()]
    matched = 0
    for a in sorted(anchors, key=lambda a: a["count"]):
        n = a["count"]
        if n == 0:
            continue
        if len(recs) < n:
            return False, matched, "log has %d records but %d were published at %s: records were removed" % (len(recs), n, a.get("ts"))
        if recs[n - 1].get("hash") != a["head"]:
            return False, matched, "record #%d does not match the hash published at %s: history was rewritten" % (n - 1, a.get("ts"))
        matched += 1
    return True, matched, None
