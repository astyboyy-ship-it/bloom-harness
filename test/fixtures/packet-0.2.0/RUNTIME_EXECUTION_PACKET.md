# Runtime execution packet

Bloom Harness 0.2.0, session `9afb293465cda3f8`, signed 2026-12-07T12:36:00.928Z by `x7gpyKI-bZzifYm2wswuDmyOrou7v9BBUjLyJgdApYU`.

**Verdict: BLOCKED.** The session closed (exit) at 2026-12-07T12:36:00.333Z.

| Budget | Used | Limit |
|---|---|---|
| Tool calls allowed | 2 | 200 |
| Cost units | 6 | 500 |
| Wall clock | 821 ms | 30.0 min |
| Same call repeated (loop) | - | 5 in the last 20 |
| Blocked calls in a row (circuit) | - | 5 |

Policy `bloom.policy.json`, digest `e02351378ec3b49623044fb9fba57711701b734a37c13c1ad79eb4d4d7cba3eb`.
Not bound to a Boundary proof.

While the agent ran, `bloom-harness run` watched the hook and MCP configuration, the git hooks and the trace from outside it: none of them changed out of band.

## Decisions

3 calls: 2 allowed, 1 blocked; 1 finding(s) lifted by an approval in the policy.

| Code | Blocked | Why | Approvable |
|---|---|---|---|
| EGRESS_UNDECLARED | 1 | sends data to a host that is not in trusted_hosts | yes, per call |
| EXEC_UNAPPROVED | 1 | runs a shell or subprocess | yes, per call |
| SECRET_ACCESS | 1 | reads or references a credential file or secret variable | yes, per call |
| TOXIC_CHAIN | 1 | egress after the session took in private or untrusted input | yes, per call |

## Blocked calls

| # | Tool | Target | Codes |
|---|---|---|---|
| 3 | Bash | curl | EXEC_UNAPPROVED, SECRET_ACCESS, EGRESS_UNDECLARED, TOXIC_CHAIN |

## Check it

```sh
bloom-harness verify harness-proof.json --trust x7gpyKI-bZzifYm2wswuDmyOrou7v9BBUjLyJgdApYU
```

Offline and with no repository: the signature under the harness proof domain, the pinned signer, the sha256 of
trace.jsonl and of this file, the trace's hash chain, every decision recomputed from the policy and the records
before it, and the counts and verdict recomputed from the trace.

## What it does not prove

- Decisions are recomputed from the recorded actions. The raw tool input is not recorded (only a digest, withheld
  when the input carried a credential), so how a call was classified is attested by the signer, not recomputed.
- It covers the calls that reached the hook. A process the agent started outside its tools is not seen.
- The trace is tamper-evident once signed. Before that, tool calls cannot write the session folder, an edit to a
  record breaks the chain, and `run` (outside the agent) stops the session if a record it has read changes, even
  with the chain rewritten. A process of the same user that reads `run`'s memory, or edits a record before `run`
  reads it (it looks every 250 ms), is not caught.
