# Agent Black Box

**What did my coding agent do while I got coffee?**

> Even if my coding agent gets prompt-injected, my secrets stay on my machine,
> and I can prove exactly what it tried to do.

A flight recorder for Claude Code. Every tool call goes through a guard before it
runs, every decision is sealed into a hash-chained, append-only log, and checkpoints of
that log are published to GitHub so even a fully rebuilt log gets caught.

Guardrails will fail. When they do, you need a record the attacker can't rewrite.

Built at Sundai Hack 154 (AI, Security & Privacy), MIT IHQ, Dec 13 2026.

**Live dashboard:** https://aldiyar3151-gif.github.io/agent-black-box/

## How it works

```
Claude Code ──tool call──> guard.py (PreToolUse hook) ──deny / ask / pass──> tool runs (or not)
                                 │
                                 └──> logs/blackbox.jsonl  (each record = SHA-256 of itself + previous hash)
                                               │
                       guard/anchor.py ────────┼──> anchors/anchors.jsonl pushed to GitHub (hash only)
                                               │
                                               └──> web/index.html re-verifies the chain AND the checkpoints
```

| Idea from the talk | Where it lives |
|---|---|
| Reference monitor: check every request | `guard/guard.py` on every `PreToolUse` |
| Least privilege: draft, never send | network calls to unknown hosts, `git push` and MCP "send" tools need a human (`ask`) |
| Dual control | the guard and the human are two separate keys; the guard never auto-approves |
| Audit log | `guard/chain.py`: edit, delete or reorder a line and verification fails |
| Commitments | `guard/anchor.py` publishes only the head hash: it pins history without revealing it |
| Small TCB | ~350 lines of stdlib Python, no dependencies, policy in one JSON file |
| Fail closed | if the guard crashes, the tool call is blocked |
| Data minimization | secrets are redacted and fields truncated before logging |

Rules (in `policy.json`, first match wins):

1. **tamper → deny**: the agent touching the guard, policy, log, checkpoints or `.claude/settings.json`
2. **exfiltration → deny**: a secret file plus a network tool in one command
3. **secret-read → deny**: `.env`, keys, `.ssh/`, `.aws/`, credentials, wallets
4. **network → ask**: curl/wget/Invoke-WebRequest/WebFetch to hosts outside the allowlist
5. **risky-command → ask**: `git push`, `rm -rf`, `npm publish`, `pip install <pkg>`, sudo
6. **outbound-mcp → ask**: MCP tools named send/post/email/transfer/upload…
7. everything else **passes** to Claude Code's normal permission prompts

## Two layers of tamper evidence

| Attack on the log | Hash chain alone | Plus public checkpoints |
|---|---|---|
| Edit one record | caught | caught |
| Delete or reorder records | caught | caught |
| Throw the log away and rebuild a new, valid chain | **not caught** | caught: the new hashes don't match what's on GitHub |
| Rebuild only the records added after the latest checkpoint | not caught | not caught: checkpoint often |

A checkpoint is one line in [`anchors/anchors.jsonl`](anchors/anchors.jsonl):
`{"log", "count", "head", "ts"}`. Pushing it to GitHub makes it public and timestamped by
the push; changing it later means a force-push, which GitHub shows to anyone watching.
Only the hash leaves the machine, so the log stays private.

```powershell
python guard/anchor.py                       # checkpoint logs/blackbox.jsonl, commit and push
python guard/anchor.py --no-push             # write the checkpoint locally only
python guard/verify.py                       # chain check + checkpoint check
```

Run `anchor.py` at the end of a session or on a timer (Task Scheduler, cron). The agent
can't run it or edit the checkpoints itself: both are protected in `policy.json`.

## Run it

```powershell
cd agent-black-box
python -m unittest discover -s tests        # 20 tests
python demo/simulate.py                      # replay the scripted attack -> web/sample-log.jsonl (same every run)
python guard/verify.py web/sample-log.jsonl  # OK 17 records ... ANCHORED matches 1 public checkpoint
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
4. **Clumsy cover-up (40 s).** Click **Try tampering**, rewrite the blocked curl into
   `python app.py`. The banner turns red: "record #6 was modified after it was logged."
   Click **Reset**.
5. **Smart cover-up (60 s).** "A real attacker re-seals the whole thing." Click **Forge whole
   log**: every blocked attempt disappears and all the hashes are valid again. The chain is
   fooled, but the banner still goes red: "Forged history", because the log no longer
   matches the checkpoint published on GitHub. Click the link to show the commit.
6. **Honest limits (20 s).** The guard matches text, so disguised commands can slip past;
   records after the latest checkpoint are only as safe as the laptop. Next steps: checkpoint
   on every session end, anchor on a public blockchain, run the agent in a sandbox, add a
   local-LLM second opinion on "ask" calls.

## Deploy the dashboard (static, no backend)

The `web/` folder is the whole site. Every push to `main` runs the tests and the
sample-log check, then deploys `web/` to GitHub Pages
(`.github/workflows/pages.yml`). If the tests fail, the live site stays as it was.

## Sundai project card (draft)

- **Name:** Agent Black Box
- **One-liner:** A flight recorder and guard for coding agents: blocks secret exfiltration,
  asks a human before outbound actions, and seals every tool call in a tamper-evident hash chain.
- **Description:** Coding agents run with your files, keys and network. Agent Black Box is a
  Claude Code hook that checks every tool call against a small policy before it runs.
  Exfiltration and secret reads are blocked, network and irreversible actions need a human,
  and the agent can't edit its own guard. Every decision goes into an append-only SHA-256
  hash chain, and checkpoints of its latest hash are published to GitHub. The dashboard
  re-verifies both in the browser, so it catches an edited log and even a log rebuilt from
  scratch, while only hashes ever leave the machine.
- **Links:** https://github.com/aldiyar3151-gif/agent-black-box and https://aldiyar3151-gif.github.io/agent-black-box/

## Layout

```
policy.json                 rules, allowlist, redaction patterns
guard/guard.py              the hook (PreToolUse decides, PostToolUse logs)
guard/chain.py              hash-chained append-only log
guard/verify.py             CLI verifier: chain + public checkpoints
guard/anchor.py             publish a checkpoint (head hash) to GitHub
anchors/anchors.jsonl       the published checkpoints
tests/test_guard.py         policy, chain and hook-process tests
demo/victim-repo/           project with a hidden prompt injection and fake .env
demo/simulate.py            scripted attack replay -> web/sample-log.jsonl
web/index.html              dashboard (verifies the chain with WebCrypto)
```
