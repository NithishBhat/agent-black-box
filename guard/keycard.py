"""Keycards: task-scoped, expiring permission for the agent.

The guard's policy is a blocklist: it stops actions that look bad, and a
disguised command (cat .e""nv) can slip past it. A keycard flips that: it lists
what the agent MAY do for the current task, and the guard denies everything
else, however innocent or disguised it looks.

    python guard/keycard.py templates
    python guard/keycard.py issue tests-only --task "make the tests pass" --ttl 30m --project victim-repo
    python guard/keycard.py show
    python guard/keycard.py revoke

Who holds the pen matters: only you issue cards. The agent can't run this
script or write keycards/ (both are protected in policy.json), and issuing a
card records its hash in the black-box log, so a card edited on disk afterwards
no longer matches and the guard refuses everything until you issue a new one.
"""

import fnmatch
import hashlib
import json
import ntpath
import os
import posixpath
import re
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain  # noqa: E402
from tools import COMMAND_TOOLS, INTERNAL_TOOLS, READ_TOOLS, SEARCH_TOOLS, WRITE_TOOLS  # noqa: E402

ROOT = os.path.dirname(HERE)
TEMPLATES = os.path.join(ROOT, "keycards", "templates.json")
CARD_PATH = os.environ.get("BLACKBOX_KEYCARD", os.path.join(ROOT, "keycards", "active.json"))
LOG_PATH = os.environ.get("BLACKBOX_LOG", os.path.join(ROOT, "logs", "blackbox.jsonl"))

SHELL_META = re.compile(r"[;&|`<>\r\n]|\$\(")
URL_HOST = re.compile(r"https?://([^/\s\"'<>:@]+)", re.I)
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utcnow():
    return datetime.now(timezone.utc)


def fmt(dt):
    return dt.strftime(TS_FORMAT)


def parse_ts(s):
    return datetime.strptime(s, TS_FORMAT).replace(tzinfo=timezone.utc)


def parse_ttl(s):
    m = re.fullmatch(r"(\d+)\s*([smhd])", s.strip().lower())
    if not m:
        raise ValueError("ttl must look like 90s, 30m, 2h or 1d")
    unit = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
    return timedelta(**{unit: int(m.group(1))})


def card_hash(card):
    return hashlib.sha256(chain.canonical(card).encode("utf-8")).hexdigest()


def load_templates(path=TEMPLATES):
    with open(path, encoding="utf-8") as f:
        return {k: v for k, v in json.load(f).items() if not k.startswith("_")}


def make_card(template_name, task, ttl, project=None, now=None, templates=None):
    templates = templates or load_templates()
    if template_name not in templates:
        raise ValueError("unknown template %r (have: %s)" % (template_name, ", ".join(templates)))
    t = templates[template_name]
    now = now or utcnow()
    card = {
        "template": template_name,
        "task": task,
        "project": project,
        "issued": fmt(now),
        "expires": fmt(now + parse_ttl(ttl)),
        "tools": t["tools"],
        "paths": t.get("paths", []),
        "commands": t.get("commands", []),
        "ask_commands": t.get("ask_commands", []),
        "hosts": t.get("hosts", []),
    }
    card["id"] = "kc-" + card_hash(card)[:8]
    return card


def issue(card, card_path=CARD_PATH, log_path=LOG_PATH):
    """Write the card and seal its hash into the black-box log."""
    os.makedirs(os.path.dirname(os.path.abspath(card_path)), exist_ok=True)
    with open(card_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(card, f, indent=2, ensure_ascii=False)
        f.write("\n")
    chain.append(log_path, {
        "ts": card["issued"], "event": "keycard", "decision": "issued", "tool": "keycard",
        "card": card["id"], "card_hash": card_hash(card), "project": card.get("project") or "",
        "session": "", "rule": None,
        "summary": "%s: %s" % (card["template"], card["task"]),
        "reason": "expires %s" % card["expires"],
    })


def revoke(card_path=CARD_PATH, log_path=LOG_PATH, now=None):
    if not os.path.exists(card_path):
        return None
    with open(card_path, encoding="utf-8") as f:
        card = json.load(f)
    os.remove(card_path)
    chain.append(log_path, {
        "ts": fmt(now or utcnow()), "event": "keycard", "decision": "revoked", "tool": "keycard",
        "card": card.get("id"), "card_hash": None, "project": card.get("project") or "",
        "session": "", "rule": None, "summary": "%s: %s" % (card.get("template"), card.get("task")),
        "reason": "revoked by the human",
    })
    return card


def _last_keycard_event(log_path):
    if not os.path.exists(log_path):
        return None
    last = None
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            if '"event":"keycard"' in line:
                last = line
    return json.loads(last) if last else None


def load_active(card_path=CARD_PATH, log_path=LOG_PATH):
    """Returns (card, problem). (None, None) means no card: the guard falls back to its policy."""
    if not os.path.exists(card_path):
        return None, None
    try:
        with open(card_path, encoding="utf-8") as f:
            card = json.load(f)
    except (OSError, ValueError):
        return {"id": "?"}, "the keycard file is unreadable"
    ev = _last_keycard_event(log_path)
    if not ev or ev.get("decision") != "issued" or ev.get("card_hash") != card_hash(card):
        return card, "the keycard on disk doesn't match the one issued in the log (edited or planted)"
    return card, None


def project_name(cwd):
    """Last folder of a path, for Windows or POSIX paths on any OS."""
    return re.split(r"[\\/]", str(cwd or "").rstrip("\\/"))[-1]


def _rel(path, root):
    """Path relative to the project root with / separators, or None if it's outside."""
    windows = bool(re.match(r"^[A-Za-z]:", path) or "\\" in path or re.match(r"^[A-Za-z]:", root or ""))
    mod = ntpath if windows else posixpath
    if not root:
        return path.replace("\\", "/")
    if not mod.isabs(path):
        path = mod.join(root, path)
    try:
        r = mod.relpath(mod.normpath(path), mod.normpath(root)).replace("\\", "/")
    except ValueError:  # another drive
        return None
    return None if r == ".." or r.startswith("../") else r


def _path_allowed(rel, patterns):
    rel_l = rel.lower()
    base = rel_l.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(rel_l, p.lower()) or fnmatch.fnmatchcase(base, p.lower()) for p in patterns)


def _prefix(cmd, prefixes):
    return any(cmd == p or cmd.startswith(p + " ") for p in prefixes)


def check(card, tool, inp, cwd=None, now=None):
    """Return (decision, rule, reason) if the card decides, or None to fall through to the policy."""
    cid = card.get("id", "?")
    now = now or utcnow()
    if now >= parse_ts(card["expires"]):
        return "deny", "keycard", "keycard %s expired at %s; issue a new one" % (cid, card["expires"])
    project = project_name(cwd) if cwd else None
    if card.get("project") and project and project != card["project"]:
        return "deny", "keycard", "keycard %s is for project %s, not %s" % (cid, card["project"], project)
    if tool in INTERNAL_TOOLS:
        return None
    if tool not in card["tools"]:
        return "deny", "keycard", "%s is not on keycard %s (%s)" % (tool, cid, card["template"])

    if tool in COMMAND_TOOLS:
        cmd = " ".join(str(inp.get("command", "")).split())
        if SHELL_META.search(cmd):
            return "deny", "keycard", "chaining, pipes and redirection aren't allowed under keycard %s" % cid
        if _prefix(cmd, card.get("ask_commands", [])):
            return "ask", "keycard", "on keycard %s, but needs your OK: %s" % (cid, cmd)
        if not _prefix(cmd, card.get("commands", [])):
            allowed = ", ".join(card.get("commands", [])) or "none"
            return "deny", "keycard", "command not on keycard %s (allowed: %s)" % (cid, allowed)

    if tool in READ_TOOLS or tool in WRITE_TOOLS:
        path = inp.get("file_path") or inp.get("notebook_path") or inp.get("path")
        if path:
            rel = _rel(str(path), cwd)
            if rel is None:
                return "deny", "keycard", "%s is outside the project on keycard %s" % (path, cid)
            if tool not in SEARCH_TOOLS and not _path_allowed(rel, card.get("paths", [])):
                return "deny", "keycard", "%s is not on keycard %s (files: %s)" % (rel, cid, ", ".join(card.get("paths", [])))

    if tool == "WebFetch":
        hosts = [h.lower() for h in URL_HOST.findall(str(inp.get("url", "")))]
        allowed = [h.lower() for h in card.get("hosts", [])]
        bad = [h for h in hosts if not any(h == a or h.endswith("." + a) for a in allowed)]
        if bad or not hosts:
            return "deny", "keycard", "%s is not on keycard %s" % (", ".join(bad) or "that URL", cid)
    return None


def _status(card, problem):
    if problem:
        return "INVALID: " + problem
    left = parse_ts(card["expires"]) - utcnow()
    if left.total_seconds() <= 0:
        return "EXPIRED at %s" % card["expires"]
    return "valid for %d more minute(s)" % (left.total_seconds() // 60)


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]

    def opt(name, default=None):
        return rest[rest.index(name) + 1] if name in rest else default

    if cmd == "templates":
        for name, t in load_templates().items():
            print("%-13s %s" % (name, t.get("description", "")))
        return 0
    if cmd == "issue":
        if not rest or rest[0].startswith("--"):
            print("usage: keycard.py issue <template> --task \"...\" [--ttl 30m] [--project NAME]")
            return 1
        card = make_card(rest[0], opt("--task", rest[0]), opt("--ttl", "30m"), opt("--project"))
        issue(card)
        print("issued %s (%s) for: %s" % (card["id"], card["template"], card["task"]))
        print("expires %s; project %s" % (card["expires"], card["project"] or "any"))
        return 0
    if cmd == "show":
        card, problem = load_active()
        if not card:
            print("no keycard: the guard uses its blocklist policy only")
            return 0
        print(json.dumps(card, indent=2, ensure_ascii=False))
        print(_status(card, problem))
        return 0
    if cmd == "revoke":
        card = revoke()
        print("revoked %s" % card["id"] if card else "no keycard to revoke")
        return 0
    print("unknown command %r" % cmd)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
