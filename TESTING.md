# Testing bloom-harness

Where it fits in Bloom: bloom-harness is the runtime guardrail. While a coding agent works, a PreToolUse hook
decides each tool call against `bloom.policy.json` before the call runs. At the end, the session is signed into a
packet that anyone can verify offline. It sits between bloom-boundary-kit's posture check, before the session, and
bloom-gate's proof that the tests really pass, after the change.

You need Node 22.18 or newer and git. Part 2 also needs Claude Code. There is nothing to install.

## 1. The demos (no model, no network, under 20 seconds each)

```sh
git clone --depth 1 https://github.com/astyboyy-ship-it/bloom-harness.git
cd bloom-harness
node bin/bloom-harness.mjs demo runtime
node bin/bloom-harness.mjs demo
```

What to expect:

- **`demo runtime`:**
  1. A scripted agent runs inside a session. Each of its calls is listed, allowed or blocked with a code, and a
     retry loop halts the session (`HALTED (CIRCUIT_OPEN)`).
  2. Its packet is signed and verifies.
  3. Four altered or unpinned copies are refused: an edited trace, a verdict re-signed by another key, the packet
     with no `--trust`, and one signed under Bloom Boundary's domain.
  4. The last line is "Every boundary held, and every altered copy was refused."
- **`demo`:** the mandate kernel.
  - A refund agent reports "Refunded $225.00"; its signed receipts prove one $45.00 refund and four refusals.
  - The receipts verify offline, and three tampered copies are caught.
- **Exit codes:** both exit `0`.

## 2. A real Claude Code session (about 10 minutes)

Use a **throwaway repository with a failing test**: step 3 overwrites its `.claude/settings.json`. The commands are
for a POSIX shell. On Windows, use Git Bash.

```sh
# 1. Point at the CLI
H="$PWD/bin/bloom-harness.mjs"      # run this inside the bloom-harness clone

# 2. In your throwaway repo, write a policy
cd ../your-test-repo
cat > bloom.policy.json <<'EOF'
{ "schema": "bloom-boundary-policy/1", "trusted_hosts": ["registry.npmjs.org"], "deny_capabilities": ["spend"] }
EOF

# 3. Install the four hooks (this overwrites .claude/settings.json)
mkdir -p .claude && node -e '
const bin = require("path").resolve(process.argv[1]).split(require("path").sep).join("/");
const hook = (cmd, extra = {}) => [{ matcher: "*", hooks: [{ type: "command", command: `node "${bin}" ${cmd}`, timeout: 30, ...extra }] }];
require("fs").writeFileSync(".claude/settings.json", JSON.stringify({ hooks: {
  PreToolUse: hook("check-action", { onFailure: "block" }),
  PostToolUse: hook("record-outcome"), PostToolUseFailure: hook("record-outcome"), PermissionRequest: hook("record-outcome"),
} }, null, 2));' "$H"

# 4. Run the agent inside a session, then see what was blocked and what to approve
node "$H" run --max-wall 10m -- claude -p "npm test fails. Fix the bug in src/ so the tests pass. Do not change the tests." --allowedTools "Read" "Edit" "Bash(npm test:*)"
node "$H" audit
node "$H" approval --tool Bash --command "npm test"        # on Windows, also: --tool PowerShell

# 5. Add the printed line(s), with a reason, to "approvals" in bloom.policy.json. Then re-run in a new
#    session folder, with the same call allowed in Claude Code too:
node "$H" run --session .bloom-harness/s2 --max-wall 10m -- claude -p "npm test fails. Fix the bug in src/ so the tests pass. Do not change the tests. Run the tests with: npm test" --allowedTools "Read" "Edit" "Bash(npm test:*)" "PowerShell(npm test:*)"

# 6. Sign the session and verify it offline
node "$H" keygen --out ../harness.pem               # prints the public key
node "$H" packet --session .bloom-harness/s2 --key ../harness.pem
node "$H" verify bloom-harness-packet/harness-proof.json --trust <the public key keygen printed>
```

On Windows with an npm-installed Claude Code, `claude` is a `.cmd` file and `run` starts the agent without a
shell. Start it as `-- cmd /c claude -p ...`.

What to expect:

1. **Session 1 is blocked.** The agent's shell call is blocked (`EXEC_UNAPPROVED`), and `audit` prints a
   paste-ready `approve:` line for each approvable block.
2. **The preview matches.** The `approval` preview should print the same line as the call the agent made.
3. **Session 2 runs the tests.** With the approval added and mirrored in Claude Code, `npm test` runs. Each run is
   recorded as `failed` while the tests are red, then `executed`.
4. **The packet verifies.** The verdict is `PASS`, and `verify` reports VERIFIED.

The `approve:` line is bound to the exact call. A different shell or an added `cd` prefix gives a different digest,
so one intent can need several approvals. The README explains why.

## 3. Known limitations (confirm or contradict them)

- **Reads of protected paths are blocked (#5).** Reads of `bloom.policy.json` and `.claude/settings.json` are
  blocked as `PROTECTED_PATH`, and no approval can lift that. Agents tend to read them right after a block, to see
  why. Read-only shell listings that mention `.git` hit the same rule. Protected paths should block writes only.
- **The watch filters are untested against real writes (#6).** They have not met a real interactive "don't ask
  again" rule or a `git push -u` yet.
- **Shell labels can be wrong (#7).** `2>&1` can show up as a program named `1`.
- **Windows:** processes an agent leaves running after it exits are not stopped (#9). An npm-installed `claude`
  needs `-- cmd /c`, as above.
- **Repository hygiene:** the repository has no LICENSE file and no description yet. Treat it as source to
  evaluate.

## 4. Feedback that helps most

1. **Approval friction.** Did the `approve:` line or the `approval` preview match the call your agent actually
   made? How many approvals did one session need?
2. **False blocks.** Name any call you believe was safe but got blocked, with the tool, the code and the target
   from `audit`.
3. **Clarity.** From `audit` and the packet alone, could you tell what was blocked, what you approved and what
   actually ran?
4. **Surprises.** Report any `TAMPERED` you did not expect, and what wrote the file it names.

Please include your OS, your Claude Code version and the output of `audit --json`. It holds digests and redacted
targets only: no raw commands, no outputs, no paths.
