"""Publish a checkpoint of the black-box log to GitHub.

    python guard/anchor.py                      # anchor logs/blackbox.jsonl, commit and push
    python guard/anchor.py web/sample-log.jsonl
    python guard/anchor.py --no-push            # only append to anchors/anchors.jsonl

Appends {"log", "count", "head", "ts"} to anchors/anchors.jsonl. Once that line is
pushed, anyone who rebuilds the log from scratch can't match it any more, and
rewriting the anchors file means a force-push that GitHub shows to everyone.
Only the hash leaves the machine: the log itself stays private.

Run it by hand, at the end of a session, or on a timer (Task Scheduler / cron).
The agent itself can't run it or edit the anchors: both are protected in policy.json.
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain  # noqa: E402

ROOT = os.path.dirname(HERE)
ANCHORS = os.path.join(ROOT, "anchors", "anchors.jsonl")
DEFAULT_LOG = os.path.join(ROOT, "logs", "blackbox.jsonl")


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def main(argv):
    push = "--no-push" not in argv
    args = [a for a in argv if not a.startswith("--")]
    log = os.path.abspath(args[0] if args else DEFAULT_LOG)
    name = os.path.basename(log)

    if not os.path.exists(log):
        print("no log at %s" % log)
        return 1
    ok, count, head, problem = chain.verify(log)
    if not ok:
        print("refusing to anchor a broken chain: %s" % problem)
        return 1
    with open(log, encoding="utf-8") as f:
        ok, _, problem = chain.check_anchors(f.read().splitlines(), chain.load_anchors(ANCHORS, name))
    if not ok:
        print("refusing to anchor: log no longer matches an earlier checkpoint: %s" % problem)
        return 1

    previous = chain.load_anchors(ANCHORS, name)
    if previous and previous[-1]["count"] == count and previous[-1]["head"] == head:
        print("already anchored: %s #%d %s" % (name, count, head[:12]))
        return 0

    anchor = {"log": name, "count": count, "head": head,
              "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    os.makedirs(os.path.dirname(ANCHORS), exist_ok=True)
    with open(ANCHORS, "a", encoding="utf-8", newline="\n") as f:
        f.write(chain.canonical(anchor) + "\n")
    print("anchored %s: %d records, head %s" % (name, count, head))

    if push:
        rel = os.path.relpath(ANCHORS, ROOT).replace("\\", "/")
        steps = [("add", rel), ("commit", "-m", "anchor: %s #%d %s" % (name, count, head[:12]), "--", rel), ("push",)]
        for step in steps:
            r = git(*step)
            if r.returncode != 0:
                print("git %s failed; the anchor is saved locally but NOT public yet:\n%s" % (step[0], r.stderr.strip()))
                return 1
        print("published to GitHub")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
