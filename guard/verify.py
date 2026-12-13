"""Check the black-box log has not been edited, deleted or reordered.

    python guard/verify.py                 # verify logs/blackbox.jsonl
    python guard/verify.py path/to/log     # verify another log
    python guard/verify.py --head          # print only the head hash (publish it somewhere to pin history)
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain  # noqa: E402

DEFAULT = os.path.join(os.path.dirname(HERE), "logs", "blackbox.jsonl")


def main(argv):
    head_only = "--head" in argv
    args = [a for a in argv if not a.startswith("--")]
    path = args[0] if args else DEFAULT
    if not os.path.exists(path):
        print("no log at %s" % path)
        return 1
    ok, count, head, problem = chain.verify(path)
    if head_only:
        print(head)
        return 0 if ok else 1
    if ok:
        print("OK  %d records, chain intact" % count)
        print("head %s" % head)
        return 0
    print("TAMPERED  %s" % problem)
    print("first %d records are intact; last good hash %s" % (count, head))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
