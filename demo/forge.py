"""Play the attacker: rebuild a black-box log without its blocked attempts.

The result is a brand-new chain where every hash and link is valid again, so the
chain check alone is fooled. Only the public checkpoint (anchors/anchors.jsonl)
can expose it. Same idea as the dashboard's "Forge whole log" button.

    python demo/forge.py web/demo-log.jsonl logs/forged/demo-log.jsonl
    python guard/verify.py logs/forged/demo-log.jsonl     # chain OK ... FORGED

Keep the file name the same as the original: checkpoints are matched by name.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "guard"))
import chain  # noqa: E402


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 1
    src, dst = argv
    with open(src, encoding="utf-8") as f:
        records = [json.loads(l) for l in f if l.strip()]
    kept = [r for r in records if r.get("decision") != "deny"]
    if os.path.exists(dst):
        os.remove(dst)
    for r in kept:
        chain.append(dst, {k: v for k, v in r.items() if k not in ("seq", "prev_hash", "hash")})
    print("erased %d blocked attempt(s), re-sealed %d records -> %s" % (len(records) - len(kept), len(kept), dst))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
