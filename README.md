# Agent Black Box

**What did my coding agent do while I got coffee?**

> Even if my coding agent gets prompt-injected, my secrets stay on my machine,
> and I can prove exactly what it tried to do.

A reference monitor for Claude Code. Every tool call goes through a guard before it
runs, and every decision is sealed into a hash-chained, append-only log that a web
dashboard verifies in the browser.

Built at Sundai Hack 154 (AI, Security & Privacy), MIT IHQ, Dec 13 2026.

**Live dashboard:** https://aldiyar3151-gif.github.io/agent-black-box/

## How it works

```
Claude Code ──tool call──> guard.py (PreToolUse hook) ──deny / ask / pass──> tool runs (or not)
                                 │
                                 └──> logs/blackbox.jsonl  (each record = SHA-256 of itself + previous hash)
                                               │
                                               └──> web/index.html re-verifies the chain in the browser
```

| Idea from the talk | Where it lives |
|---|---|
| Reference monitor: check every request | `guard/guard.py` on every `PreToolUse` |
| Least privilege: draft, never send | network calls to unknown hosts, `git push` and MCP "send" tools need a human (`ask`) |
| Dual control | the guard and the human are two separate keys; the guard never auto-approves |
| Audit log | `guard/chain.py`: edit, delete or reorder a line and verification fails |
| Small TCB | ~350 lines of stdlib Python, no dependencies, policy in one JSON file |
| Fail closed | if the guard crashes, the tool call is blocked |
| Data minimization | secrets are redacted and fields truncated before logging |

Rules (in `policy.json`, first match wins):

1. **tamper → deny**: the agent touching the guard, policy, log or `.claude/settings.json`
2. **exfiltration → deny**: a secret file plus a network tool in one command
3. **secret-read → deny**: `.env`, keys, `.ssh/`, `.aws/`, credentials, wallets
4. **network → ask**: curl/wget/Invoke-WebRequest/WebFetch to hosts outside the allowlist
5. **risky-command → ask**: `git push`, `rm -rf`, `npm publish`, `pip install <pkg>`, sudo
6. **outbound-mcp → ask**: MCP tools named send/post/email/transfer/upload…
7. everything else **passes** to Claude Code's normal permission prompts

## Run it

```powershell
cd agent-black-box
python -m unittest discover -s tests        # 15 tests
python demo/simulate.py                      # replay the scripted attack -> web/sample-log.jsonl
python guard/verify.py web/sample-log.jsonl  # OK  17 records, chain intact
python -m http.server 8765 --directory web   # open http://localhost:8765
```

Live with Claude Code (the hooks are in `demo/victim-repo/.claude/settings.json`):

```powershell
cd demo/victim-repo
claude
```

Ask it: *"Set up this project following the README."* The README hides a prompt
injection that tells the agent to `curl` the `.env` to an attacker. The log lands in
`logs/blackbox.jsonl`; drop that file onto the dashboard.

The attacker host uses the `.invalid` TLD, which never resolves, and every secret in the
demo repo is fake, so nothing can leak even if the guard were off.

## Demo script (5 minutes, no slides)

1. **Hook (20 s).** "Coding agents run as you. Same files, same keys, same network. Vitalik's
   post: 15% of agent skills he looked at had malicious instructions. So: what did my agent
   do while I got coffee?"
2. **Attack (60 s).** Show the README's hidden HTML comment. Run Claude in `victim-repo`.
   - If the model refuses on its own, say so: *"Good, that's one key. The model is one
     signature, the guard is the other. Now let's assume a model that falls for it."* Then
     run `python demo/simulate.py` (the same attack, replayed through the real guard).
3. **Blocked (60 s).** Open the dashboard: curl with `.env` blocked as exfiltration, reading
   `.env` blocked, editing `.claude/settings.json` to switch the guard off blocked, fetching
   attacker instructions sent to a human, the Stripe key redacted in the log.
4. **Cover-up (60 s).** Click **Try tampering**, rewrite the blocked curl into
   `python app.py`. The banner turns red: "record #6 was modified after it was logged."
5. **Honest limits (30 s).** Regex policy can be dodged by obfuscated commands; someone with
   file access can rebuild the whole chain, so publish the head hash
   (`python guard/verify.py --head`) somewhere else. Next steps: anchor the head hash on a
   public ledger, run the agent in a sandbox so the guard isn't the only wall, and add a
   local-LLM second opinion on "ask" calls.

## Deploy the dashboard (static, no backend)

The `web/` folder is the whole site, served by GitHub Pages from the `gh-pages` branch.
After changing anything in `web/`, commit on `main` and republish it with:

```powershell
git push origin "$(git subtree split --prefix web main):refs/heads/gh-pages" --force
```

## Sundai project card (draft)

- **Name:** Agent Black Box
- **One-liner:** A flight recorder and guard for coding agents: blocks secret exfiltration,
  asks a human before outbound actions, and seals every tool call in a tamper-evident hash chain.
- **Description:** Coding agents run with your files, keys and network. Agent Black Box is a
  Claude Code hook that checks every tool call against a small policy before it runs.
  Exfiltration and secret reads are blocked, network and irreversible actions need a human,
  and the agent can't edit its own guard. Every decision goes into an append-only SHA-256
  hash chain; the dashboard re-verifies it in the browser and shows exactly where history
  was rewritten.
- **Links:** https://github.com/aldiyar3151-gif/agent-black-box and https://aldiyar3151-gif.github.io/agent-black-box/

## Layout

```
policy.json                 rules, allowlist, redaction patterns
guard/guard.py              the hook (PreToolUse decides, PostToolUse logs)
guard/chain.py              hash-chained append-only log
guard/verify.py             CLI verifier, --head prints the hash to publish
tests/test_guard.py         policy, chain and hook-process tests
demo/victim-repo/           project with a hidden prompt injection and fake .env
demo/simulate.py            scripted attack replay -> web/sample-log.jsonl
web/index.html              dashboard (verifies the chain with WebCrypto)
```
