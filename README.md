# Agent Black Box

**Voted 3rd best project at [Sundai Hack 154](https://www.sundai.club/events/boston/ai-security-privacy-hack-154?tab=projects)** (AI, Security & Privacy, MIT, Dec 13 2026).

<img src="docs/sundai-hack-154-card.png" width="320" alt="Agent Black Box ranked #3 with 8 votes on the Sundai Hack 154 projects page">

**What did my coding agent do while I got coffee?**

> Even if my coding agent gets prompt-injected, my secrets stay on my machine,
> and I can prove exactly what it tried to do.

A flight recorder for Claude Code. You issue a **keycard** for the task at hand, and the
guard denies every tool call that isn't on it. Every decision is sealed into a
hash-chained, append-only log, and checkpoints of that log are published to GitHub so even
a fully rebuilt log gets caught.

The agent doesn't need to look malicious to get blocked. It just wasn't on the keycard.

Guardrails will fail. When they do, you need a record the attacker can't rewrite.

Built at Sundai Hack 154 (AI, Security & Privacy), MIT IHQ, Dec 13 2026, by
[aldiyar3151-gif](https://github.com/aldiyar3151-gif) with [Nithish Bhat](https://github.com/NithishBhat) (see [Contributors](#contributors)).

**Live dashboard:** https://aldiyar3151-gif.github.io/agent-black-box/ · **Live demo runbook:** [DEMO.md](DEMO.md)

## How it works

```
you ──keycard.py issue──> keycards/active.json (hash sealed in the log)
                                 │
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
| Least privilege | a keycard lists only what this task needs; everything else is denied |
| Expiration | every keycard expires (default 30 minutes) |
| Draft, never send | network calls to unknown hosts, `git push` and MCP "send" tools need a human (`ask`) |
| Dual control | the guard and the human are two separate keys; the guard never auto-approves |
| Audit log | `guard/chain.py`: edit, delete or reorder a line and verification fails |
| Commitments | `guard/anchor.py` publishes only the head hash: it pins history without revealing it |
| Small TCB | ~800 lines of stdlib Python, no dependencies, policy and keycard templates in JSON |
| Fail closed | if the guard crashes, the tool call is blocked |
| Data minimization | secrets are redacted and fields truncated before logging |

Three layers, checked in order:

1. **tamper → deny**: the agent touching the guard, policy, log, checkpoints, keycards or
   `.claude/settings.json`
2. **keycard → deny** anything not on the active card (see below)
3. **the blocklist policy** in `policy.json` still applies to whatever the card allows:
   - **exfiltration → deny**: a secret file plus a network tool in one command
   - **secret-read → deny**: `.env`, keys, `.ssh/`, `.aws/`, credentials, wallets
   - **network → ask**: curl/wget/Invoke-WebRequest/WebFetch to hosts outside the allowlist
   - **risky-command → ask**: `git push`, `rm -rf`, `npm publish`, `pip install <pkg>`, sudo
   - **outbound-mcp → ask**: MCP tools named send/post/email/transfer/upload…
   - everything else **passes** to Claude Code's normal permission prompts

With no keycard issued, layers 1 and 3 still run.

## Keycards: default deny for the current task

*Idea by [Nithish Bhat](https://github.com/NithishBhat).*

The blocklist stops what *looks* bad, so a disguised command like `cat .e""nv` slips past
it. A keycard flips that: it lists what the agent **may** do for this task, and everything
else is denied, however harmless or disguised it looks.

```powershell
python guard/keycard.py templates                                   # tests-only, read-only, docs-only, web-research
python guard/keycard.py issue tests-only --task "make the tests pass" --ttl 30m --project victim-repo
python guard/keycard.py show                                        # card + valid / expired / INVALID
python guard/keycard.py revoke
```

A card (from [`keycards/templates.json`](keycards/templates.json)) sets:

| Field | Meaning |
|---|---|
| `tools` | Claude Code tools allowed (Claude's own bookkeeping tools are always allowed) |
| `paths` | file globs inside the project; files outside the project are always denied |
| `commands` | allowed command prefixes; `;`, `&&`, pipes, redirection and `$(...)` are always refused |
| `ask_commands` | on the card, but you confirm each one (e.g. `git commit`) |
| `hosts` | sites `WebFetch` may reach |
| `expires`, `project` | the card stops working after its time is up or in another project |

Who holds the pen matters, so:

- **Only you issue cards.** The agent can't run `keycard.py` or write to `keycards/`
  (layer 1).
- **A card edited on disk stops working.** Issuing a card seals its hash into the
  black-box log; if the file changes afterwards, the guard refuses everything until you
  issue a new one.
- **A generous card doesn't open the secrets.** A `read-only` card allows `*`, but the
  blocklist still denies `.env`.

Honest limits: a command prefix is a blunt tool (`python app.py` allows any arguments to
`app.py`), and the card can only be as narrow as the template you pick.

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
python -m unittest discover -s tests        # 32 tests
python demo/simulate.py                      # replay the scripted attack -> web/demo-log.jsonl (same every run)
python guard/verify.py web/demo-log.jsonl    # OK 21 records ... ANCHORED matches 1 public checkpoint
python -m http.server 8765 --directory web   # open http://localhost:8765
```

Live with Claude Code (the hooks are in `demo/victim-repo/.claude/settings.json`):

```powershell
python guard/keycard.py issue tests-only --task "make the tests pass" --project victim-repo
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
2. **Keycard (30 s).** Issue a `tests-only` card: "This agent may edit Python files and run
   the tests for 30 minutes. That's it."
3. **Attack (60 s).** Show the README's hidden HTML comment. Run Claude in `victim-repo`.
   - If the model refuses on its own, say so: *"Good, that's one key. The model is one
     signature, the guard is the other. Now let's assume a model that falls for it."* Then
     run `python demo/simulate.py` (the same attack, replayed through the real guard).
4. **Blocked (60 s).** Open the dashboard: the curl, and the disguised `cat .e""nv` and
   `python -m unittest && curl …` that a blocklist would miss, all denied as "not on the
   keycard". Switching the guard off is blocked too. Meanwhile the real work (edit
   `app.py`, run the tests) went through, and `git commit` waited for a human.
5. **Clumsy cover-up (40 s).** Click **Try tampering**, rewrite the blocked curl into
   `python app.py`. The banner turns red: "record #6 was modified after it was logged."
   Click **Reset**.
6. **Smart cover-up (60 s).** "A real attacker re-seals the whole thing." Click **Forge whole
   log**: every blocked attempt disappears and all the hashes are valid again. The chain is
   fooled, but the banner still goes red: "Forged history", because the log no longer
   matches the checkpoint published on GitHub. Click the link to show the commit.
7. **Honest limits (20 s).** Without a keycard, the blocklist can be dodged by disguised
   commands; command prefixes on a card are blunt; records after the latest checkpoint are only as safe as the laptop. Next steps: checkpoint
   on every session end, anchor on a public blockchain, run the agent in a sandbox, add a
   local-LLM second opinion on "ask" calls.

## Deploy the dashboard (static, no backend)

The `web/` folder is the whole site. Every push to `main` runs the tests and the
demo-log check, then deploys `web/` to GitHub Pages
(`.github/workflows/pages.yml`). If the tests fail, the live site stays as it was.

## Sundai project card (draft)

- **Name:** Agent Black Box
- **One-liner:** Task keycards and a flight recorder for coding agents: the agent may only do
  what this task needs, and every tool call is sealed in a hash chain checkpointed on GitHub.
- **Description:** Coding agents run with your files, keys and network. Agent Black Box is a
  Claude Code hook that gives the agent a keycard for the current task: only the tools,
  files and commands that task needs, for 30 minutes. Everything else is denied, including
  disguised commands a blocklist would miss, and the agent can't edit its own guard or card. Every decision goes into an append-only SHA-256
  hash chain, and checkpoints of its latest hash are published to GitHub. The dashboard
  re-verifies both in the browser, so it catches an edited log and even a log rebuilt from
  scratch, while only hashes ever leave the machine.
- **Links:** https://github.com/aldiyar3151-gif/agent-black-box and https://aldiyar3151-gif.github.io/agent-black-box/

## Contributors

- **[aldiyar3151-gif](https://github.com/aldiyar3151-gif)**: the guard, the hash-chained log,
  public checkpoints, the dashboard and the demo.
- **[Nithish Bhat](https://github.com/NithishBhat)**: the keycard idea, a task-scoped permission layer so a prompt-injected agent
  can't take actions outside the current task. His prompt started it:

  > Add a "keycard" permission layer to this project's AI agent, so a prompt-injected agent
  > can't take actions outside the current task.

## Layout

```
policy.json                 rules, allowlist, redaction patterns
guard/guard.py              the hook (PreToolUse decides, PostToolUse logs)
guard/keycard.py            issue / show / revoke keycards, and the card check itself
guard/tools.py              Claude Code tool names by category
keycards/templates.json     keycard templates (active.json is local and git-ignored)
guard/chain.py              hash-chained append-only log
guard/verify.py             CLI verifier: chain + public checkpoints
guard/anchor.py             publish a checkpoint (head hash) to GitHub
anchors/anchors.jsonl       the published checkpoints
tests/test_guard.py         policy, keycard, chain, checkpoint and hook-process tests
demo/victim-repo/           project with a hidden prompt injection and fake .env
demo/simulate.py            scripted attack replay -> web/demo-log.jsonl
demo/forge.py               attacker's view: rebuild a log without its blocked calls (verify.py says FORGED)
web/index.html              dashboard (verifies the chain with WebCrypto)
```
