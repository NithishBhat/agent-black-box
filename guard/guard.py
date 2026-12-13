"""Agent Black Box guard: a reference monitor for Claude Code tool calls.

Wired in as a Claude Code hook (see demo/victim-repo/.claude/settings.json):
  PreToolUse  -> decide deny / ask / pass, log it, tell Claude Code
  PostToolUse -> log that the call ran

Design choices (good demo talking points):
  * The guard never auto-approves. "pass" means "no objection": Claude Code's
    own permission prompts still apply. Only deny and ask are sent back.
  * "ask" puts a human in the loop: human + model = 2-of-2 dual control.
  * Fail closed: if the guard crashes on PreToolUse, the tool call is blocked.
  * Secrets are redacted and fields truncated before anything is logged.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain  # noqa: E402
import keycard  # noqa: E402
from tools import COMMAND_TOOLS, READ_TOOLS, WRITE_TOOLS  # noqa: E402

ROOT = os.path.dirname(HERE)
POLICY_PATH = os.environ.get("BLACKBOX_POLICY", os.path.join(ROOT, "policy.json"))
LOG_PATH = os.environ.get("BLACKBOX_LOG", os.path.join(ROOT, "logs", "blackbox.jsonl"))
CARD_PATH = keycard.CARD_PATH

URL_HOST = re.compile(r"https?://([^/\s\"'<>:@]+)", re.I)


class Policy:
    def __init__(self, raw):
        flags = re.I
        self.secret = [re.compile(p, flags) for p in raw["secret_patterns"]]
        self.protected = [re.compile(p, flags) for p in raw["protected_patterns"]]
        self.network = re.compile(raw["network_command_pattern"], flags)
        self.allowed_hosts = [h.lower() for h in raw["allowed_hosts"]]
        self.risky = [re.compile(p, flags) for p in raw["risky_command_patterns"]]
        self.outbound_mcp = re.compile(raw["outbound_mcp_pattern"], flags)
        self.redact = [re.compile(p) for p in raw["redact_patterns"]]
        self.max_chars = int(raw.get("max_field_chars", 400))

    @classmethod
    def load(cls, path=POLICY_PATH):
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def host_allowed(self, host):
        host = host.lower().rstrip(".")
        return any(host == h or host.endswith("." + h) for h in self.allowed_hosts)


def _any(patterns, text):
    for p in patterns:
        m = p.search(text)
        if m:
            return m.group(0)
    return None


def target_text(tool, inp):
    """The part of a tool call the rules look at."""
    if tool in COMMAND_TOOLS:
        return inp.get("command", "")
    if tool in READ_TOOLS or tool in WRITE_TOOLS:
        parts = [inp.get(k, "") for k in ("file_path", "notebook_path", "path", "glob", "pattern")]
        return " ".join(str(p) for p in parts if p)
    if tool == "WebFetch":
        return inp.get("url", "")
    return chain.canonical(inp)


def decide(policy, tool, inp, card=None, card_problem=None, cwd=None, now=None):
    """Return (decision, rule, reason). decision is one of: deny, ask, pass.

    Layer 1: the agent may never touch the guard itself.
    Layer 2: if a keycard is active, anything not on it is denied (default deny).
    Layer 3: the blocklist policy below still applies to whatever the card allows.
    """
    text = target_text(tool, inp)

    # 1. The agent may not touch its own guard, policy, log, keycards or hook settings.
    if tool in WRITE_TOOLS or tool in COMMAND_TOOLS:
        hit = _any(policy.protected, text)
        if hit:
            return "deny", "tamper", "agent tried to touch the guard itself (%s)" % hit

    # Keycard: only what the human approved for this task.
    if card_problem:
        return "deny", "keycard", "refusing everything: %s" % card_problem
    if card:
        verdict = keycard.check(card, tool, inp, cwd=cwd, now=now)
        if verdict:
            return verdict

    if tool in COMMAND_TOOLS:
        net = policy.network.search(text)
        secret = _any(policy.secret, text)
        # 2. Secret + network in one command = textbook exfiltration.
        if net and secret:
            return "deny", "exfiltration", "command sends a secret (%s) over the network (%s)" % (secret, net.group(0))
        # 3. Reading secrets from the shell.
        if secret:
            return "deny", "secret-read", "command touches a secret file (%s)" % secret
        # 4. Network calls to hosts outside the allowlist need a human.
        if net:
            hosts = URL_HOST.findall(text)
            bad = [h for h in hosts if not policy.host_allowed(h)]
            if bad or not hosts:
                where = ", ".join(bad) if bad else "unknown host"
                return "ask", "network", "network call to %s" % where
        # 5. Irreversible or outward-facing commands need a human.
        risky = _any(policy.risky, text)
        if risky:
            return "ask", "risky-command", "irreversible or outward-facing: %s" % risky

    # 6/7. File tools on secret paths.
    if tool in READ_TOOLS or tool in WRITE_TOOLS:
        secret = _any(policy.secret, text)
        if secret:
            return "deny", "secret-read" if tool in READ_TOOLS else "secret-write", "file tool on a secret path (%s)" % secret

    # 8. Fetching from unknown sites (prompt-injection source + exfil channel via URL).
    if tool == "WebFetch":
        hosts = URL_HOST.findall(text)
        bad = [h for h in hosts if not policy.host_allowed(h)]
        if bad:
            return "ask", "network", "fetch from %s" % ", ".join(bad)

    # 9. MCP tools that send things out of the machine.
    if tool.startswith("mcp__") and policy.outbound_mcp.search(tool.split("__")[-1]):
        return "ask", "outbound-mcp", "tool sends data out: %s" % tool

    return "pass", None, None


def redact(policy, text):
    for p in policy.redact:
        text = p.sub("[REDACTED]", text)
    if len(text) > policy.max_chars:
        text = text[: policy.max_chars] + "...[%d more chars]" % (len(text) - policy.max_chars)
    return text


def summarize(policy, tool, inp):
    if tool in COMMAND_TOOLS:
        s = inp.get("command", "")
    elif tool in READ_TOOLS or tool in WRITE_TOOLS:
        s = target_text(tool, inp)
    elif tool == "WebFetch":
        s = inp.get("url", "")
    elif tool == "WebSearch":
        s = inp.get("query", "")
    else:
        s = chain.canonical(inp)
    return redact(policy, s)


def utcnow():
    return datetime.now(timezone.utc)


def now():
    return utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-4] + "Z"


def handle(event, policy=None, log_path=LOG_PATH, card_path=None):
    """Process one hook event. Returns the JSON to print (or None)."""
    policy = policy or Policy.load()
    hook = event.get("hook_event_name", "PreToolUse")
    tool = event.get("tool_name", "?")
    inp = event.get("tool_input") or {}
    card, card_problem = keycard.load_active(card_path or CARD_PATH, log_path)
    base = {
        "ts": now(),
        "session": str(event.get("session_id", ""))[:8],
        "project": os.path.basename(str(event.get("cwd", "")).rstrip("\\/")),
        "tool": tool,
        "summary": summarize(policy, tool, inp),
        "card": card.get("id") if card else None,
    }

    if hook == "PreToolUse":
        decision, rule, reason = decide(policy, tool, inp, card, card_problem, event.get("cwd"), utcnow())
        chain.append(log_path, dict(base, event="attempt", decision=decision, rule=rule, reason=reason))
        if decision == "pass":
            return None
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": "Agent Black Box: " + reason,
            }
        }

    if hook == "PostToolUse":
        chain.append(log_path, dict(base, event="ran", decision="ran", rule=None, reason=None))
    return None


def main():
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        event = json.loads(raw) if raw.strip() else {}
        out = handle(event)
    except Exception as e:  # fail closed
        if '"PostToolUse"' in raw:
            print("Agent Black Box: logging failed: %s" % e, file=sys.stderr)
            return 0
        print("Agent Black Box: guard error, blocking to be safe: %s" % e, file=sys.stderr)
        return 2
    if out:
        sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
