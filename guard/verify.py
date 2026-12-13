"""Check the black-box log has not been edited, deleted, reordered or rebuilt.

    python guard/verify.py                     # verify logs/blackbox.jsonl
    python guard/verify.py path/to/log         # verify another log
    python guard/verify.py --head              # print only the head hash

Two checks:
  1. the hash chain: catches edits, deletions and reordering inside the log
  2. public checkpoints in anchors/anchors.jsonl (see anchor.py): catch a log
     that was thrown away and rebuilt from scratch with a fresh, valid chain
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain  # noqa: E402

ROOT = os.path.dirname(HERE)
DEFAULT = os.path.join(ROOT, "logs", "blackbox.jsonl")
ANCHORS = os.path.join(ROOT, "anchors", "anchors.jsonl")


def main(argv):
    head_only = "--head" in argv
    args = [a for a in argv if not a.startswith("--")]
    path = args[0] if args else DEFAULT
    if not os.path.exists(path):
        print("no log at %s" % path)
        return 1
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    ok, count, head, problem = chain.verify_lines(lines)
    if head_only:
        print(head)
        return 0 if ok else 1
    if not ok:
        print("TAMPERED  %s" % problem)
        print("first %d records are intact; last good hash %s" % (count, head))
        return 1
    print("OK  %d records, chain intact" % count)
    print("head %s" % head)

    anchors = chain.load_anchors(ANCHORS, os.path.basename(path))
    if not anchors:
        print("NOT ANCHORED  no public checkpoint for %s yet: a full rebuild would go unnoticed (run guard/anchor.py)" % os.path.basename(path))
        return 0
    ok, matched, problem = chain.check_anchors(lines, anchors)
    if not ok:
        print("FORGED  %s" % problem)
        return 1
    latest = max(a["count"] for a in anchors)
    print("ANCHORED  matches %d public checkpoint(s); %d record(s) since the latest one" % (matched, count - latest))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
