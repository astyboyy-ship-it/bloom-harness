# Bloom Harness

[![test](https://github.com/astyboyy-ship-it/bloom-harness/actions/workflows/test.yml/badge.svg)](https://github.com/astyboyy-ship-it/bloom-harness/actions/workflows/test.yml)

**Bloom** · [Gate](https://github.com/astyboyy-ship-it/bloom-gate) · [Boundary](https://github.com/astyboyy-ship-it/bloom-boundary) · [Harness](https://github.com/astyboyy-ship-it/bloom-harness) · [Exchange](https://github.com/astyboyy-ship-it/bloom-exchange) · [Scout Match](https://github.com/astyboyy-ship-it/bloom-scout-match) · [Run the chain](https://github.com/astyboyy-ship-it/bloom-scout/blob/main/TESTING.md#the-black-box-chain-without-npm-install) · [Where it broke?](https://github.com/astyboyy-ship-it/bloom-harness/issues/new?title=Where%20it%20broke%3A%20&body=Command%3A%0A%0ALast%20lines%20of%20output%3A%0A%0AOS%20and%20Node%20version%3A%0A)

**Run it with no npm install** (Node 22.18+, git):

```sh
git clone --depth 1 https://github.com/astyboyy-ship-it/bloom-harness && cd bloom-harness
node bin/bloom-harness.mjs demo runtime --out harness-runtime-demo   # ends: Every boundary held, and every altered copy was refused.
```

A gate at the tool-call boundary of agent and workflow runs. It has two layers:

- **The runtime boundary** wraps a coding agent's session. Before each tool call, `check-action` decides it against
  `bloom.policy.json`: the same file `bloom-boundary check` reads. A call that touches a shell, a credential file,
  an undeclared host or the gate's own files is blocked before it runs. So is egress after the session has read
  private or untrusted input. Budgets and loop breakers end a runaway session, and every error blocks. At the end
  the session is signed into a packet that anyone can check offline. [Details below](#runtime-boundary).
- **The mandate kernel** is for agents you build yourself. A principal signs a **mandate** saying what one run may
  do, deterministic **clamps** check every call against it, and signed, hash-chained **receipts** record each
  decision and result. A run can be **verified** offline from the mandate and the receipts alone.

In both, nothing the agent says about its own run is an input. Neither has runtime dependencies (Node built-ins
only), model calls or network access.

```sh
node bin/bloom-harness.mjs demo runtime   # runtime boundary: a scripted agent, its signed packet, four forgeries refused
node bin/bloom-harness.mjs demo           # mandate kernel: a refund agent, its receipts, three forgeries caught
```

Both demos need only Node 22.18 or newer: nothing to install.

## Runtime boundary

Three Bloom tools cover three moments of an agent's change. Each signs under its own domain, and each verifier
refuses the other two tools' files.

| Tool | When | What it checks | What it signs |
|---|---|---|---|
| [bloom-boundary](https://github.com/astyboyy-ship-it/bloom-boundary) | before the session | the workspace's agent tool configuration: what can run code, reach the network or read secrets, and how it is gated | `boundary-proof.json` |
| **bloom-harness** (this) | during the session | each tool call, against the same `bloom.policy.json`, the session's taint and its budgets | `harness-proof.json` |
| [bloom-gate](https://github.com/astyboyy-ship-it/bloom-gate) | after the change | that the tests really pass, on a clean tree | a gate attestation |

### Wiring it into Claude Code

1. Write a `bloom.policy.json` in the schema `bloom-boundary-policy/1`. The harness adds no fields to it.
   ```json
   {
     "schema": "bloom-boundary-policy/1",
     "trusted_hosts": ["docs.example.org", "registry.npmjs.org"],
     "servers": { "tickets": { "capabilities": ["read", "untrusted_input"] } },
     "deny_capabilities": ["spend"]
   }
   ```
2. Add the hooks to the project's `.claude/settings.json`. `check-action` decides each call before it runs;
   `record-outcome` records what happened to it afterwards (see [Decision and outcome](#decision-and-outcome)):
   ```json
   { "hooks": {
       "PreToolUse":         [ { "matcher": "*", "hooks": [ { "type": "command", "command": "node /path/to/bloom-harness/bin/bloom-harness.mjs check-action", "timeout": 30, "onFailure": "block" } ] } ],
       "PostToolUse":        [ { "matcher": "*", "hooks": [ { "type": "command", "command": "node /path/to/bloom-harness/bin/bloom-harness.mjs record-outcome", "timeout": 30 } ] } ],
       "PostToolUseFailure": [ { "matcher": "*", "hooks": [ { "type": "command", "command": "node /path/to/bloom-harness/bin/bloom-harness.mjs record-outcome", "timeout": 30 } ] } ],
       "PermissionRequest":  [ { "matcher": "*", "hooks": [ { "type": "command", "command": "node /path/to/bloom-harness/bin/bloom-harness.mjs record-outcome", "timeout": 30 } ] } ]
   } }
   ```
3. Run the agent inside a session, then sign it and check it:
   ```sh
   bloom-harness run --max-calls 150 --max-wall 45m -- claude -p "fix the failing test"
   bloom-harness packet --key signing.pem
   bloom-harness verify bloom-harness-packet/harness-proof.json --trust <public key>
   ```
   `run` starts the agent without a shell. On Windows, a CLI installed by npm is a `.cmd` file: run it as
   `-- cmd /c claude -p "..."`.

Three properties of the hook:

- **It never widens access.** `check-action` exits 0 with no output, which leaves the call to Claude Code's
  own permission rules and prompts. It never answers "allow". To block a call it exits 2, the code that blocks a
  hook, and stderr tells the agent why.
- **Outside a session, it blocks every call.** If `BLOOM_HARNESS_SESSION` is not set (it is set when the agent
  runs under `bloom-harness run`), there is no session to decide against.
- **A crash or timeout blocks too.** `onFailure: "block"` makes Claude Code block the call when the hook
  crashes or times out (observed on Claude Code 2.1.334). Without it, a hook that fails lets the call run.

This setup was checked live on Claude Code 2.1.334 with `claude -p ... --allowedTools "Read" "Bash(echo:*)"`.
The hook still blocked `echo hello` (`EXEC_UNAPPROVED`) and the read of `.env` (`SECRET_ACCESS`), and the session
then packeted and verified.

`bloom-harness run --boundary-proof boundary-proof.json --boundary-trust <key>` binds the session to a signed
posture check. The proof must be intact, signed by that key under Boundary's domain, record PASS, and name the
digest of this exact policy. Otherwise the session does not start.

A proof says what the workspace was when it was signed. So `run` also runs Bloom Boundary again, strict and against
that proof as the lock, before the agent starts and before the session closes:

- **At the start,** drift since the lock, or a high finding nobody approved (a hook, a folder-open task, a Cursor
  rule), means the agent is not started. With `--key`, the answer is signed either way: `start-decision.json`. For
  something that starts by itself, it names the trigger, such as `folder-open`.
- **Who may approve such a finding:** the operator, in a signed file outside the workspace that `bloom-boundary approve`
  writes (`--boundary-approvals <file>` names another one), or an auditor's criteria. The workspace's own
  `bloom.policy.json` approves nothing of this: whoever can commit can write it.
- **At the end,** anything but PASS halts the session as `CONFIG_DRIFT`. No approval lifts it.

A check that cannot be completed counts as a failure. Boundary is found in a checkout beside this one, or with
`--boundary-bin`. `--no-boundary-recheck` starts without the check, and the trace and the packet say so.

### The decision service: `serve`

Under `run`, the hook decides as the agent's own OS user, on the agent's machine. `serve` moves the decision out:

```sh
# in the controls container
bloom-harness serve --listen 0.0.0.0:7070 --workspace /workspace --policy /controls/bloom.policy.json \
  --session /controls/session --key /controls/controls.pem \
  --boundary-proof /controls/lock/boundary-proof.json --boundary-trust <key>
# in the agent's container, as the PreToolUse hook
bloom-harness check-action --remote controls:7070
# in the controls container, when the agent has finished
bloom-harness stop --session /controls/session
bloom-harness packet --session /controls/session --key /controls/controls.pem
```

- **The service holds everything that decides:** the policy, the session's taint and budgets, the trace and the key.
  It refuses to start if any of them is inside the workspace. Mount the workspace read-only, at the same path.
- **The hook is a thin client.** It reads no policy and holds no key. No answer, a late one, or anything that is
  not exactly a recorded allow is a block (exit 2).
- **Every entry is numbered and holds the hash of the one before it.** `packet` and `verify` refuse a trace with a
  missing, repeated or reordered entry.
- **Runtime drift.** Boundary runs at the start, every `--check-every` (30 s), on a call that touches a config path
  and before the close; the watched files are looked at every second and on every call. The first failure halts the
  session as `CONFIG_DRIFT`. No call is decided while a check is running.
- **The close record lists the workspace files that changed,** with their SHA-256 as the session left them. So a change
  that no allowed write names can be told, and so can a release that is not what the session left.

The traffic is plain http and carries tool inputs: use an internal network that only these two containers share.

**An agent that needs a hosted model** has no route out of that network. `relay`, in the controls plane, is the one it
gets: it forwards to a single https origin, under the paths you allow, with a key the agent never sees.

```sh
bloom-harness relay --listen 0.0.0.0:7072 --upstream https://api.anthropic.com --path /v1/messages \
  --key-env MODEL_KEY --key-header x-api-key --log /session/relay.jsonl
```

The relay takes off every credential the agent sends, follows no redirect, and logs time, path, status, sizes and the
SHA-256 of each request, never its content. It does not read prompts: whatever the agent can read, it can send to that
provider. Tested against a stand-in upstream, not against a live provider.

### Under an auditor's acceptance criteria

With `--criteria <file> --criteria-trust <auditor's key>`, `run` and `serve` read a `bloom-acceptance/1` file that the
auditor signed before the work, and write its SHA-256 into the first record of the trace. The Boundary lock must have
been made under the same file, and hooks and auto-run files are then approved only there. `packet --results <dir>`
signs one `bloom-evaluation-result/1` file per `harness.*` criterion:

| Check | Observes |
|---|---|
| `harness.verdict` | the session's verdict |
| `harness.blocked_calls` | calls blocked with one code, or `ANY` |
| `harness.usage` | `calls`, `cost` or `wall_ms` used |
| `harness.decision_point` | `service` or `local` |
| `harness.config_drift` | Boundary checks during the session that did not pass |
| `harness.unexplained_changes` | changed files that no allowed write names (a decision service only) |

A criterion with nothing to observe is `NOT_EVALUATED`, never `PASS`. That includes `harness.unexplained_changes` once
a shell call was allowed and files changed: the shell names no file, so nothing can be said. `verify --criteria ...
--results <dir>` works each result out again, and refuses a proof made under other criteria or outside their dates.
The file's fields are described in Bloom Gate's `docs/criteria.md`.

### What it decides

Every call is classified from the hook payload: its capabilities (Boundary's `read`, `write`, `egress`, `exec`,
`secrets`, `spend`, `untrusted_input`), egress hosts, path facts and a digest. The call is then decided against
the policy and the session so far.

| Code | Blocks when | Approvable |
|---|---|---|
| `EXEC_UNAPPROVED` | a shell or subprocess (`Bash`, `PowerShell`, an MCP server declared with `exec`) | per call |
| `SECRET_ACCESS` | a credential file (`.env` but not its templates, SSH and cloud keys, `*.pem`, `.npmrc`, ...) or a secret variable (`$GITHUB_TOKEN`) | per call |
| `EGRESS_UNDECLARED` | a host not in `trusted_hosts`, or egress whose host the harness cannot see | per call |
| `TOXIC_CHAIN` | any egress, even to a trusted host, after the session took in private input (a secret, a file outside the workspace, an MCP server declared `read`, an approved shell) or untrusted input (web content, an MCP server declared `untrusted_input`) | per call |
| `WRITE_OUTSIDE_WORKSPACE` | a write outside the workspace, links resolved | per call |
| `UNDECLARED_SERVER`, `UNKNOWN_TOOL`, `SPEND_UNAPPROVED` | an MCP server the policy does not declare; a tool the harness does not know; spending | per call |
| `APPROVAL_USED` | the approval for this exact payment has already let one payment through | one more line |
| `DENIED_CAPABILITY` | a capability in `deny_capabilities` | never: deny wins over any approval |
| `PROTECTED_PATH` | touching `.claude/`, `.git/`, `.mcp.json`, `.cursor/`, `.cursorrules`, `.vscode/mcp.json`, `.vscode/tasks.json`, `.github/workflows/`, `.github/actions/`, the policy or the session | never |
| `CREDENTIAL_IN_INPUT` | a credential's shape anywhere in the tool input (a token in a command or in file content) | never |
| `LOOP_REPEAT` | the same call made `--max-repeats` times (default 5) in the last 20 | never |
| `BUDGET_CALLS`, `BUDGET_COST`, `BUDGET_WALL` | the call, cost or wall-clock budget is spent; halts the session | never |
| `CIRCUIT_OPEN` | `--max-blocks` blocked calls in a row (default 5); halts the session | never |
| `CONFIG_DRIFT` | in a session bound to a Boundary proof, a re-check did not pass or could not be completed; halts the session | never |

**Approvals** reuse the policy's own `approvals` list, unchanged. Each entry approves one code for one exact
call: `{"code": "EXEC_UNAPPROVED", "subject": "Bash", "digest": "<that exact call>", "reason": "..."}`, with
`expires` optional. Three places print the line to add, all from the same code:

- **The hook's block message.** The agent sees it.
- **`bloom-harness audit`.** In a `claude -p` session it is the only one the operator sees. Every approvable block
  gets an `approve:` line, and every other block says why no approval can lift it. `audit --json` lists them as
  `approvals` and `not_approvable`.
- **`bloom-harness approval --tool <name> --command "<text>"`** (or `--input '<tool_input json>'`). It previews a
  call *before* it is made, with the hook's own classification and decision, against the live session or the
  workspace policy. It prints the digest, what the hook would decide, and the lines that would let exactly that
  call through.

A person adds the line, and the next identical call runs. **An approval for spending (`SPEND_UNAPPROVED`) lets one
payment through, then it is used up**: the same payment again is blocked as `APPROVAL_USED` until a person adds one more
line, and it stays used if the payment fails, because a failed payment may still have paid. It counts per session. Every
other approval holds for each identical call. The agent cannot approve itself:
the policy file is a protected path, and the shell is gated. Each policy change mid-session is recorded in the
trace. A session bound to a Boundary proof refuses any policy change. After the policy changes, every call is
blocked with `POLICY_ERROR`, and the message names both digests and what to do: end the session, re-run
`bloom-boundary packet` on the new policy, and start a new session with the new proof. `run` refuses to start a
bound session from a proof that names another policy, with the same guidance.

Under `run` the policy lies in the workspace, so a commit can bring approvals along. A session bound to a Boundary proof
therefore starts only when the operator has approved that list: Boundary raises `POLICY_APPROVALS_IN_REPO` for it, and
`bloom-boundary approve` accepts this exact list from outside. A session without a proof has no such check.

**What the digest covers.** It is the sha256 of the tool name and the whole tool input, except `description`, the
free text the model rewrites on every retry. So the same intent can be three different calls. In one real job,
"run the tests" came out as:

| Session | Tool | Command | Digest |
|---|---|---|---|
| 1 | `Bash` | `cd "<absolute workspace path>" && git ls-files && cat package.json && npm test 2>&1 \| tail -40` | `d756375a…` |
| 2 | `PowerShell` | `npm test` | `412addbe…` |
| 3 | `PowerShell` | `npm test` | `412addbe…` (the approval from session 2 matched) |

- **The shell is part of the call.** `Bash` + `npm test` is `51ef6c0b…`, not `412addbe…`.
- **A compound command is one call.** A `cd "<absolute path>" &&` prefix also ties the digest to one machine.
- **Every extra field is part of the call.** A `timeout` or `run_in_background` added to the input changes the
  digest.

Preview the exact form the agent sends with `bloom-harness approval`. There are no wildcards, by design: an
approval is a person's decision about one call.

**Budgets** are flags on `run`, not policy fields:

- `--max-calls` (200) and `--max-wall` (30m);
- `--max-cost` (500 units). An allowed call costs the largest weight among its capabilities: read 1, write 2,
  egress 3, exec 5, secrets 5, spend 10;
- `--max-repeats` (5) and `--max-blocks` (5).

`run` stops the agent's whole process tree when the wall clock runs out. The hook also refuses every call after
the deadline.

### Decision and outcome

"Allowed" is the harness's decision, not a fact about the call. Claude Code still applies its own permission rules
after the hook allows a call, and an allowed call can fail or be interrupted. In one real job, the harness allowed
an approved `PowerShell npm test`. Claude Code then refused it, because only `Bash(npm test:*)` was allowed in its
own rules.

From 0.3.0 on, a session also records what happened next. `record-outcome` is the hook on `PostToolUse`,
`PostToolUseFailure` and `PermissionRequest`. Each allowed call ends the session with one of these:

| Outcome | What Claude Code reported |
|---|---|
| `executed` | the call ran (`PostToolUse`) |
| `failed` | it ran and failed (`PostToolUseFailure`) |
| `interrupted` | it was interrupted (`PostToolUseFailure` with `is_interrupt`) |
| `host_denied` | Claude Code asked for permission (`PermissionRequest`) and never ran it |
| `unknown` | no outcome reached the harness (for example, the outcome hooks are not configured) |

- **Matching an event to its call.** A post event matches its call by a digest of Claude Code's `tool_use_id`.
  `PermissionRequest` carries no such id, so it matches the latest allowed call with the same digest.
- **What is stored.** No tool output is kept. A failure's error text is stored only as its sha256.
- **Where the counts appear.** The run summary, `audit`, the packet and the signed proof show "allowed N
  (executed X, failed Y, interrupted Z, host denied W, unknown V)". `verify` recomputes the counts from the trace,
  and replay rejects an outcome that answers a blocked or unknown call, one that comes twice, or one whose event
  and status disagree.
- **Outcomes never change a decision.** Budgets stay charged when a call is allowed: they are a ceiling on what was
  authorized.
- **It fails open.** Unlike `check-action`, `record-outcome` always exits 0: on bad input, with no session, on a
  held lock, even on a crash. It records evidence after the call and must never affect it.

**Mirror approvals in Claude Code's permissions.** For an approved call to run in a `claude -p` session, Claude
Code must allow the same tool and form too. The harness approval for `PowerShell npm test` needs
`--allowedTools "PowerShell(npm test)"` (or the matching settings rule) as well; `Bash(npm test:*)` does not
cover it. `host_denied` is how a missing mirror shows up in the packet.

Sessions recorded by 0.2.0 have no outcome records. Their traces, proofs and packets verify exactly as before.

### The watch: what `run` sees from outside the agent

The hook sees each tool call, but not what an approved shell command does, what that command starts, or what any
other process does. `run` is the agent's parent, so it watches two things the agent should never change. Every
250 ms, and once more at the end, it checks:

- **The boundary's own configuration**:
  - in Claude Code settings: the hooks, `disableAllHooks` and the MCP server switches;
  - `.mcp.json`, `.cursor/mcp.json`, `.cursor/hooks.json` and `.vscode/mcp.json`;
  - files that act by themselves: `.vscode/tasks.json`, `.cursorrules`, `.cursor/rules/`, `.github/workflows/` and
    `.github/actions/`;
  - the git hooks;
  - the git config keys that run code (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`).

  Tool calls that name these paths are always blocked, so a change came from outside the inspected calls. What
  Claude Code and git write in ordinary use is not compared: a permission rule saved to `settings.local.json`, or
  the branch tracking `git push -u` adds.
- **The trace.** `run` remembers every record it has read. If any of them changes, even with the whole chain
  rehashed so that it still replays cleanly, the trace was rewritten.

At the first change, `run` stops the agent and closes the session `TAMPERED`. The close record names what changed,
by path only: the digests stay in `run`'s memory and are never written. When the agent exits on POSIX, `run` also
stops whatever the agent left running in its process group.

The session's layout (where the workspace and the policy are) lives only in the chained start record, so nothing
unchained can redirect the hook to another policy. A Stop hook was considered and not used. It runs inside the
agent's turn, it cannot undo a side effect, and a Stop hook that fails closed keeps the agent from finishing.

### Fail closed

| Situation | Result |
|---|---|
| No session, or a trace that does not open with a valid start record | the call is blocked (exit 2), nothing recorded |
| The hook input is not a PreToolUse payload, or cannot be classified (not plain JSON, nested too deep) | blocked; `INPUT_ERROR` recorded |
| The policy is missing, invalid, or not the one a bound Boundary proof signed | blocked; `POLICY_ERROR` recorded, with what to do; at `run`, the session does not start |
| The trace does not verify (an edited, reordered or rehashed record) | every call blocked until the session ends; nothing appended |
| The trace cannot be written, or the session lock is held for 5 s | blocked |
| The harness cannot load, throws, or hits a closed pipe | exit 2 from the entry point; with `onFailure: "block"`, a hard crash or a timeout blocks too |
| A budget is spent, or the circuit opens | the session is halted: every later call blocked |
| Boundary, run again against the lock, does not pass, cannot be found or gives no clear answer | at the start: nothing starts; during the session: halted as `CONFIG_DRIFT` |
| `check-action --remote`: no answer, a late one, or one that is not exactly a recorded allow | blocked |
| The boundary's configuration or the trace changes out of band | `run` stops the agent; the session closes `TAMPERED` |

`--json` (for scripts and the demo) writes `harness_decision`. That is never one of the keys Claude Code reads from
a hook's JSON output, so the hook cannot answer "allow" even by accident.

### Leak firewall

- **The harness reads no file a call names.** Classification is by path. `.env` files are never opened.
- **No trace record holds a raw tool input.** It holds the tool, its capabilities, hosts, path facts, a redacted
  target (`<REPO_ROOT>/...`, `<HOME>/...`) and a digest. When the input carries a credential's shape, the digest is
  withheld too.
- **Everything is scanned before it is written or printed.** That covers every trace record, the packet, the
  proof, console output and every hook message. The scan looks for credential shapes, this machine's
  workspace and home paths in any slash style, and any user-home path. One hit and nothing is written: the
  command exits 4, and the hook blocks the call. A hit is named by artifact, line and kind, never by the matched
  text.
- **The patterns are Boundary's**, checked by `test/runtime-conformance.test.ts`.

### The packet, and verifying it offline

`bloom-harness packet --key <pem>` writes three files to `./bloom-harness-packet/`:

- `RUNTIME_EXECUTION_PACKET.md`: the verdict, budgets against usage, the blocked calls and what the packet does
  not prove;
- `trace.jsonl`: an exact copy of the trace;
- `harness-proof.json`: signed with Ed25519 under `BLOOM-HARNESS-PROOF-v1`. It binds the policy digests and any
  Boundary proof, the budgets, the counts, the outcome counts (sessions from 0.3.0 on), the watch result, the
  terminal verdict and the trace head. It also
  binds the sha256 of both files. The verdict is one of `PASS`, `BLOCKED`, `HALTED`, `TAMPERED` (the watch saw an
  out-of-band change; any halt is still reported) or `INCOMPLETE` (the session never closed).

Keys from `bloom-harness keygen` and from `bloom-boundary keygen` both work. `packet` refuses to sign a trace that
does not verify, and a key inside the output folder.

`bloom-harness verify <harness-proof.json> --trust <key>` checks, offline:

- the signature, under the harness domain only;
- the pinned signer;
- both files' sha256;
- the trace's hash chain;
- **every decision, recomputed** from the policy and the records before it;
- the counts and verdict, recomputed;
- that the Markdown says what the proof says.

| Tampering | Caught by |
|---|---|
| A block in trace.jsonl edited to an allow | the file's sha256 |
| A count edited in the proof | the digest |
| The verdict rewritten to PASS and re-signed (by another key, or even by the trusted one) | the verdict recomputed from the trace |
| A block rewritten as an allow, the chain rehashed, the packet re-rendered and re-signed with the trusted key | the decision recomputed from the policy |
| A harness proof signed under Boundary's or Gate's domain; a Boundary proof or a Gate attestation | the domain, then the schema |
| During the session, a blocked call's record erased and the chain rehashed so it replays cleanly | `run`'s watch: the session closes `TAMPERED` |

### Limits of the runtime boundary

- **Shell classification is a heuristic.** Egress is recognized from program names (curl, ssh, git push, npm
  install, ...) and URLs; secrets from file names and variable names. A shell call is blocked unless approved in
  any case, so the heuristic only adds codes. Once approved, the command can do whatever it does, and the
  subprocesses it starts are not seen.
- **Under `run`, one machine and one OS user is still the old limit.** The hook, the policy, the trace and the agent
  share an account. Only `serve`, in a container the agent cannot reach into, changes that.
- **The service decides the calls it is sent.** An agent process that skips its hook is not decided, and the outcomes
  it reports are its own word. Outside this tool, hold the hook settings read-only and allow no other network; inside
  it, `harness.unexplained_changes` shows files that no allowed call wrote.
- **A change made and undone between two checks is not seen:** a second for the watched files, `--check-every` for
  what only Boundary reads. Files in `.git` and `node_modules` are not in the list of changed files.
- **The hook sees what Claude Code routes through it.** What a process outside the agent's tools does is seen
  only where the watch looks: the boundary's configuration and the trace. Other files it changes are not.
- **Classification is attested, not recomputed.** Raw inputs are not recorded, so `verify` recomputes each
  decision from the recorded classification, which the signer attests.
- **Before signing, the trace has three guards.** Tool calls cannot touch the session folder; an edited record
  breaks the chain; and `run` catches a rewrite of any record it has read. The watch cannot catch:
  - a process of the same user that reads `run`'s memory;
  - a record rewritten in the 250 ms before `run` reads it;
  - a change made after the session closes and before `packet` signs.

  Once signed, the trace is tamper-evident.
- **On Windows, nothing the agent left running is stopped when it exits normally.** `run` stops the whole process
  tree only on the wall clock, a signal or a detected change.
- **`Grep` over a folder relies on ripgrep's ignore rules to skip `.env`.** Add Boundary's recommended
  `Read(**/.env*)` deny rule as well.
- **Taint is per session and coarse.** It is never cleared, and an approved shell command taints the session
  both ways.

The rest of this README describes the mandate kernel.

## What it is, and what it is not

The harness decides whether each call may run, runs it with a timeout, and proves what was asked and what came
back. It deliberately does **not**:

- **orchestrate:** no agent loop, planning or retries;
- **interpret anything with a model:** every check is a comparison over integers, strings, keys and timestamps;
- **have a policy language:** the mandate is data, and the checks are fixed code;
- **sandbox tools:** a tool can still do more than its name says. Tools must be the only path to side effects;
- **manage keys or store data:** you pass in the keys and a sink.

## Why it exists

Run-level limits such as turn caps, token budgets and timeouts bound how long an agent runs, not what it does.
Three gaps remain:

- **Authority checked per call.** Each tool call is decided against a signed grant before it runs. An approval
  rule written into a prompt holds only as far as the model follows it. Here an approval is a signature over that
  exact call, checked by code.
- **Evidence a third party can check.** A log that the agent's host can rewrite proves nothing to anyone else.
  Here every decision and result is signed and hash-chained, and the verifier recomputes the decisions itself.
- **Facts instead of self-reports.** What the run did comes from the receipts. What the agent says it did is not
  an input to anything.

Every side effect passes through a tool call, so the tool call is the boundary the harness guards.

## Encoding

Receipts use the canonical JSON of [bloom-exchange](https://github.com/astyboyy-ship-it/bloom-exchange)'s core
(`packages/core/src/canonical.ts`). They are signed the same way as that repository's certificates: Ed25519 over
`domain + "\n" + sha256 hex`, with base64url signatures and raw public keys. The harness's signing domains are its
own (`BLOOM-HARNESS-*`), so a harness receipt can never pass as an exchange certificate. A conformance test in
`test/canonical.test.ts` checks this byte for byte against that code whenever bloom-exchange is checked out beside
this repository.

## Using it

```ts
import { issueMandate, Harness, MemorySink, MemoryRevocations, approve, verifyRun } from "bloom-harness";

const mandate = issueMandate(
  {
    mandate_id: "refund-desk-2026-01-15",
    purpose: "Resolve the refund tickets for orders A-1001 and A-1002",
    harness: harnessKey.publicKey,
    approvers: [approverKey.publicKey],
    issued_at: "2026-01-15T12:00:00.000Z",
    expires_at: "2026-01-15T20:00:00.000Z",
    tools: {
      "orders.lookup": { args: { order_id: { type: "string", max_length: 16 } }, max_calls: 4, cost_cents: 0, requires_approval: false },
      "refunds.issue": {
        args: { order_id: { type: "string", max_length: 16 }, amount_cents: { type: "integer", min: 1, max: 50000 } },
        max_calls: 2, cost_cents: 0, cost_arg: "amount_cents", requires_approval: true,
      },
    },
    limits: { max_calls: 6, max_spend_cents: 20000, max_refusals: 3, max_failures: 1, timeout_ms: 2000 },
  },
  principalKey,
);

const harness = new Harness({ mandate, principal: principalKey.publicKey, signer: harnessKey, sink: new MemorySink(), revocations: new MemoryRevocations() });

const r = await harness.call({ action_id: "toolu_01", tool: "refunds.issue", args: { order_id: "A-1001", amount_cents: 4500 } }, refundTool, { approval });
// r.ok: the tool ran and passed its postconditions. Otherwise r.error says why, for the model to read.
// A call that halts the run (revoked, expired, call limit, too many refusals) throws RunHalted.

verifyRun({ mandate, receipts, trust: { principal: principalKey.publicKey, harness: harnessKey.publicKey } });
// { valid, failures: [...], facts: { permitted, refused, calls_by_tool, spend_cents, outcomes, halted, ... } }
```

To use existing tools unchanged, wrap them: `guardTools(harness, tools, { idFor, approvalFor })`. A tool is
anything with a `name` and an `execute(raw)` that returns `{ ok, output }` or `{ ok, error }`, the shape most
tool-calling loops already use. A refusal comes back as `{ ok: false, error }` for the model to read, and a halt
throws, which ends the loop. Pass the model's tool_use id through `idFor`, so a call refused for want of
approval can be approved and retried under the same id.

## The mandate

Signed by the principal over canonical JSON. It is strict by default:

| Field | Meaning |
|---|---|
| `tools.<name>.args` | Every argument the tool may receive, with a bound. Undeclared arguments are refused; use `{}` for none. Argument types: `string` (with `max_length` and optional `one_of`), `integer` (with `min` and `max`), `boolean`, and `json` (any value up to `max_bytes`). |
| `tools.<name>.max_calls` | The most permitted calls of this tool in the run. |
| `tools.<name>.cost_cents`, `cost_arg` | A fixed cost per call, plus the value of one required integer argument such as `amount_cents`. Always whole cents. |
| `tools.<name>.requires_approval` | Each call needs an approval signed by one of the `approvers`, for that exact action. |
| `limits` | `max_calls`, `max_spend_cents`, `max_refusals`, `max_failures` and `timeout_ms`: all required whole numbers. |
| `harness` | The only key allowed to enforce this mandate and sign its receipts. |
| `issued_at`, `expires_at` | The window in which calls may be permitted. |

## Enforcement: the clamps

Every call goes through these checks, in this order (`src/clamps.ts`). The first failing check gives the reason
code. All of them are evaluated where they apply, so the receipt shows the full picture.

| Check | Reason code | Halts the run? |
|---|---|---|
| The mandate has not been revoked (read from the registry before every call) | `REVOKED`, or `REVOCATION_UNKNOWN` if the registry cannot be read | `REVOKED` halts; an unreadable registry refuses the call |
| The window has started; it has not expired | `NOT_YET_VALID` / `EXPIRED` | `EXPIRED` halts |
| Calls under `limits.max_calls` | `CALL_LIMIT_REACHED` | yes |
| The action is well formed plain JSON, within 64 KiB | `MALFORMED_ACTION` | no |
| The `action_id` has not already run | `DUPLICATE_ACTION` | no |
| The tool is in the mandate | `TOOL_NOT_ALLOWED` | no |
| Every argument is within its rule | `ARG_OUT_OF_BOUNDS` | no |
| The tool's own call budget | `TOOL_BUDGET_EXHAUSTED` | no |
| Spend plus this call's cost stays within `max_spend_cents` (whole cents, overflow-safe) | `SPEND_CAP_EXCEEDED` | no |
| Approval, where required: present, signed by a listed approver, bound to this mandate and action, dated before the call | `APPROVAL_REQUIRED`, `APPROVAL_INVALID`, `HUMAN_DECLINED` | no |

The refusal that goes past `max_refusals` halts the run, which bounds probing. So does the failed outcome that
goes past `max_failures`. No approval lifts a limit: an approved call that would break the spend cap is still
refused.

## Receipts and failure behavior

Each mandate has one hash chain, starting from `GENESIS`.

- **AUTHORIZATION** is signed and stored **before** the tool runs. It records:
  - the action exactly as checked, and the approval it relied on;
  - the revocation read;
  - every check, the cost, and the run's counters after the decision.
- **OUTCOME** is signed and stored after the call. It records:
  - its status: `OK`, `TOOL_ERROR`, `THREW`, `TIMEOUT`, `OUTPUT_NOT_JSON` or `POSTCONDITION_FAILED`;
  - the hash of the output, or of the error text, but never the text itself;
  - the results of the postconditions.

| Situation | What the harness does |
|---|---|
| Refusal | The tool is never called; the call returns `{ ok: false, error }`. |
| Halt | The call that halts throws `RunHalted` with its receipt. Every later call throws without running or recording anything. Outcomes of calls already running are still recorded. |
| The tool outlives `timeout_ms` | `TIMEOUT` is recorded, the tool's `AbortSignal` fires, and a late result is ignored. The receipt says the call *may still take effect*: a timeout cannot undo anything. |
| Postcondition fails or throws | `POSTCONDITION_FAILED`; the output is withheld from the caller. |
| The AUTHORIZATION cannot be stored | The tool never runs; the run halts with `EVIDENCE_LOST`. |
| The OUTCOME cannot be stored | The run halts with `EVIDENCE_LOST`. The verifier reports that call as incomplete. |
| The caller changes the action during the call | Nothing changes: the harness checks, records and passes on a copy taken at the call. |
| The clock steps back | Receipt times never go backwards. |
| Concurrent calls | Decisions and receipt writes are serialized, so budgets hold exactly and the chain stays linear. The tools themselves run concurrently. |

## Verifying a run offline

```sh
node bin/bloom-harness.mjs verify --mandate mandate.json --receipts receipts.jsonl --principal <key> [--harness <key>] [--revocation notice.json] [--json]
```

The verifier checks:

- the mandate against the pinned principal;
- every receipt's hash and harness signature;
- the chain: sequence numbers, links, no duplicates, times only moving forward;
- every decision, **recomputed from the mandate with the same clamps**;
- that every outcome answers exactly one earlier permitted call, and that every permitted call has an outcome;
- that counters and halts follow from what came before;
- given the principal's signed revocation notice, that nothing was permitted after the revocation.

Exit codes: 0 valid, 1 invalid, 2 a usage or input error. The demo writes three tampered copies of its receipts,
and each is caught at a different layer:

| Tampering | Caught by |
|---|---|
| An amount edited after signing | the hash |
| The same edit, re-signed with another key | the signature |
| A refusal rewritten as a permit, signed with the harness's own key | the decision recomputed from the mandate |

## Threat model and limits

**Trusted:**
- the principal's and approvers' keys;
- the harness process and its key;
- the sink, which stores a receipt or throws.

**Untrusted:**
- the agent and its reports;
- tool outputs;
- anyone holding the receipts afterwards.

**What it does not cover:**

- **What the harness never saw.** A tool reached by any path other than the harness is invisible to it.
- **A stolen harness key.** Whoever holds it can fabricate a chain of calls that never happened, as long as each
  decision is one the mandate allows. The verifier still catches any decision the mandate would not give.
- **Postconditions offline.** They are code, so the verifier checks that they agree with the recorded status but
  cannot re-run them.
- **One harness per mandate.** Two instances running one mandate would each enforce its budgets in full. The
  verifier catches this only when it checks all of the mandate's receipts together.
- **Revocation scope.** `MemoryRevocations` serves one process; a shared deployment needs a shared registry
  behind the `RevocationSource` interface.
- **Privacy of arguments.** Receipts hold each action's arguments in full, which is what lets anyone recheck
  every decision. Outputs and error texts are stored only as hashes.
- **Timeouts cannot undo.** A call that outlives `timeout_ms` is recorded as `TIMEOUT` and its result is
  ignored, but its side effect may still happen. The harness cannot cancel work that ignores its `AbortSignal`.
- **Encoding conformance.** The harness carries its own copy of the canonical JSON and signing code, about 60
  lines, rather than depending on bloom-exchange. The test that keeps the two identical runs only where
  bloom-exchange is checked out beside this repository; CI has no such checkout and skips it.

## Development

```sh
npm ci
npm run typecheck   # tsc, strict
npm test            # node --test: unit, invariant, failure-case, end-to-end CLI and conformance tests
```

Node 22.18 or newer runs the TypeScript directly; `typescript` and `@types/node` are dev dependencies only. CI
runs typecheck, tests and both demos on Linux, macOS and Windows, on Node 22.18 and 24.

The suite has 152 tests. On Windows, with bloom-boundary and bloom-gate checked out beside it, 150 pass and 2 skip:
one needs bloom-exchange, and one checks that leftover processes are stopped, which needs POSIX process groups. The
14 tests that run Bloom Boundary for real skip where it is not checked out beside this repository, as in CI, and so do
the conformance tests. `test/fixtures/packet-0.2.0/` is a packet made by 0.2.0, and it must keep verifying. `.gitattributes`
keeps Git from changing its bytes.

Layout:

```
src/
  canonical.ts, keys.ts   canonical JSON, hashing and Ed25519 (see Encoding)
  acceptance.cjs, evaluation.cjs  the auditor's criteria and EvaluationResults: the same bytes in every Bloom tool
  action.ts               the action and what the harness records of it
  mandate.ts              terms, validation, issue and verify
  approval.ts             human decisions bound to one action
  clamps.ts               the pure decision function, shared by the harness and the verifier
  receipts.ts             the two receipt types, their invariants, minting
  harness.ts              the runtime: decide, record, run, record
  verify.ts               the offline verifier
  revocation.ts           the live registry interface and signed revocation notices
  sinks.ts                memory and JSON Lines sinks
  adapter.ts              wrapping existing tool lists
  cli.ts, demo.ts         the command line, and the mandate kernel's demo
  runtime/
    policy.ts             bloom-boundary-policy/1 and the Boundary proof binding
    classify.ts           a PreToolUse payload to capabilities, hosts, path facts and a digest
    decide.ts             the pure decision, budgets and breakers, and the replay every verifier runs
    firewall.ts           credential shapes, machine paths, redaction
    session.ts            the session folder, the hash-chained trace (its start record is the layout) and its lock
    approvals.ts          the approval lines that the hook, audit and the approval preview print
    outcomes.ts           what happened to an allowed call after the decision, and the outcome counts
    watch.ts              what run watches from outside the agent: the boundary's configuration and the trace
    packet.ts             the packet, harness-proof.json and the offline verifier
    start.ts, boundary.ts  what happens before a session: the policy, the lock, the criteria, Boundary run again
    hook.ts               check-action and record-outcome: one call decided and recorded
    service.ts, remote.ts  the decision service, and the hook as its client
    close.ts              the last look and the close record, for run and serve
    criteria.ts           the auditor's criteria and what each harness.* check observes
    commands.ts, args.ts  run, approval, audit, packet, verify, keygen, and their options
    demo.ts, demo-agent.ts  `bloom-harness demo runtime`
```
