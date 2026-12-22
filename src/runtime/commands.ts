import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { signerFromPem as resultSigner } from "../acceptance.cjs";
import { hashOf } from "../canonical.ts";
import { agilityProblems, algFields, checkerOf, cosign, cosignerFromPem, newCosigner, pinText, type Cosigner } from "../agility.ts";
import { DOMAIN, newKeyPem, signerFromPem, verifySignature, withCosigner } from "../keys.ts";
import { approvalsFor, entryLine } from "./approvals.ts";
import { clean, homeOf, inside, keys, now, one, parseArgs, pinFlags, posix, readJson, real, UsageError, type Parsed, type RuntimeIo } from "./args.ts";
import { START_SCHEMA, findingLine, startProblems, type StartDecision } from "./boundary.ts";
import { classify } from "./classify.ts";
import { closeSession, closeText } from "./close.ts";
import { criteriaProblems, loadCriteria, writeHarnessResults } from "./criteria.ts";
import { CODE_TEXT, DEFAULT_BUDGETS, decide, initState, replay, watchBroken, type ActionRecord, type StartRecord, type State, type TraceRecord } from "./decide.ts";
import { outcomeText } from "./outcomes.ts";
import { LeakBlocked, redactor } from "./firewall.ts";
import { checkAction, protectedFor, recordOutcome, sessionFrom } from "./hook.ts";
import { facts, PACKET_MD, PROOF_SCHEMA, renderPacket, verifyHarnessProof, type Proof, type ProofBody } from "./packet.ts";
import { PolicyError, policyFromText } from "./policy.ts";
import { relay, RELAY_FLAGS } from "./relay.ts";
import { recordCheck, serve, SERVE_FLAGS, stop } from "./service.ts";
import { chain, lineOf, readTrace, SESSION_ENV, SessionError, TOOL, TRACE } from "./session.ts";
import { begin, START_FLAGS } from "./start.ts";
import { changedPaths, snapshot, TraceWitness } from "./watch.ts";

export async function runtimeMain(argv: string[], io: RuntimeIo): Promise<number> {
  const [cmd = "", ...rest] = argv;
  if (cmd === "check-action") return checkAction(rest, io);
  if (cmd === "record-outcome") return recordOutcome(rest, io);
  try {
    if (cmd === "approval") return approval(parseArgs(rest, ["--tool", "--command", "--input", "--cwd", "--policy", "--session"], ["--json"]), io);
    if (cmd === "run") return await run(parseArgs(rest, START_FLAGS, ["--json", "--no-boundary-recheck"]), io);
    if (cmd === "relay") return await relay(parseArgs(rest, RELAY_FLAGS), io);
    if (cmd === "serve") return await serve(parseArgs(rest, SERVE_FLAGS, ["--json"]), io);
    if (cmd === "stop") return await stop(parseArgs(rest, ["--session"]), io);
    if (cmd === "audit") return audit(parseArgs(rest, ["--session"], ["--json"]), io);
    if (cmd === "packet") return packet(parseArgs(rest, ["--key", "--pq-key", "--session", "--out", "--criteria", "--criteria-trust", "--results"], ["--json"]), io);
    if (cmd === "verify") return verify(parseArgs(rest, ["--trust", "--trust-pq", "--criteria", "--criteria-trust", "--criteria-sha256", "--results"], ["--json"]), io);
    if (cmd === "keygen") return keygen(parseArgs(rest, ["--out", "--pq"]), io);
    if (cmd === "demo") {
      const { runtimeDemo } = await import("./demo.ts");
      return await runtimeDemo(parseArgs(rest.slice(1), ["--out"]), io);
    }
    throw new UsageError(`unknown command "${cmd}"`);
  } catch (e) {
    if (e instanceof LeakBlocked) {
      io.stderr(`bloom-harness: ${e.message}; nothing was written.\n${e.describe()}\n`);
      return 4;
    }
    if (e instanceof PolicyError) {
      io.stderr(`bloom-harness: ${e.message}; nothing was started:\n${e.problems.map((x) => `  - ${x}`).join("\n")}\n${e.hint ? `${e.hint}\n` : ""}`);
      return 2;
    }
    if (e instanceof UsageError || e instanceof SessionError) {
      io.stderr(`bloom-harness: ${e.message}\nRun bloom-harness --help for usage.\n`);
      return 2;
    }
    io.stderr(`bloom-harness: ${cmd} failed and gives no verdict: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }
}

async function run(p: Parsed, io: RuntimeIo): Promise<number> {
  if (!p.rest.length) throw new UsageError("run needs the agent command after --: bloom-harness run [options] -- <command> [args...]");
  if (p.pos.length) throw new UsageError(`unexpected argument "${p.pos[0]}" (put the agent command after --)`);
  const root = real(io.cwd);
  const home = homeOf(io);
  const machine = [root, home];
  const redact = redactor(root, home);

  const policyPath = real(resolve(io.cwd, one(p, "--policy") ?? "bloom.policy.json"));
  if (!inside(root, policyPath)) throw new UsageError("--policy must be inside the workspace (the directory run starts in)");
  const policyRel = posix(relative(root, policyPath));
  const dir = real(resolve(io.cwd, one(p, "--session") ?? join(".bloom-harness", "session")));
  if (!inside(root, dir) || dir === root) throw new UsageError("--session must be a folder inside the workspace");
  if (existsSync(dir) && (!statSync(dir).isDirectory() || readdirSync(dir).length)) throw new UsageError("a session already exists in that folder: packet it and remove it, or choose another --session");

  // The watch: the boundary's own configuration as it was before the agent started, and the trace as it grows.
  const before = snapshot(root);
  const begun = begin(p, io, { root, machine, policyPath, policyShown: policyRel, decisionFile: resolve(io.cwd, one(p, "--start-decision") ?? join(dirname(dir), "start-decision.json")), what: "the agent" });
  if (!begun) return 1;
  const { boundary, budgets } = begun;
  const start = chain(null, { kind: "start" as const, at: now(), session_id: randomBytes(8).toString("hex"), tool: { ...TOOL }, root: posix(relative(dir, root)), policy: { path: policyRel, digest: begun.digest, content: begun.policy, boundary }, budgets, outcomes: true as const, spend_once: true as const, ...(begun.criteria ? { criteria: begun.criteria } : {}) });
  clean(machine, [{ path: TRACE, content: lineOf(start as TraceRecord) }]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, TRACE), lineOf(start as TraceRecord));
  io.stderr(`bloom-harness: session ${start.session_id} started under ${policyRel}${boundary ? " (bound to the Boundary proof)" : ""}; the agent's hooks find it through ${SESSION_ENV}\n`);

  if (begun.first) recordCheck({ dir, machine }, "start", begun.first);
  const witness = new TraceWitness(join(dir, TRACE));
  witness.check();
  let changed: string[] = [];
  let rewritten = false;
  const look = (): boolean => {
    changed = [...new Set([...changed, ...changedPaths(before, snapshot(root))])].sort();
    if (!witness.check()) rewritten = true;
    return changed.length > 0 || rewritten;
  };

  const [command, ...args] = p.rest as [string, ...string[]];
  // Set from the child's callbacks, so declared through a cast: flow analysis would pin it to "exit".
  let reason = "exit" as "exit" | "wall_clock" | "signal" | "spawn_error" | "tampered";
  let exitCode: number | null = null;
  let child: ChildProcess | null = null;
  const kill = () => {
    if (!child?.pid) return;
    if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
    else
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
  };
  const ticker = setInterval(() => {
    if (reason === "exit" && look()) {
      reason = "tampered";
      kill();
    }
  }, 250);
  const onSignal = () => {
    reason = "signal";
    kill();
  };
  await new Promise<void>((done) => {
    try {
      child = spawn(command, args, { cwd: io.cwd, env: { ...io.env, [SESSION_ENV]: dir }, stdio: "inherit", detached: process.platform !== "win32", windowsHide: true });
    } catch {
      reason = "spawn_error";
      return done();
    }
    // Node timers can fire a millisecond early; the margin keeps the close record after the budget, as replay checks.
    const timer = setTimeout(() => {
      reason = "wall_clock";
      kill();
    }, budgets.max_wall_ms + 50);
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);
    child.once("error", () => {
      reason = "spawn_error";
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
      exitCode = reason === "spawn_error" ? null : code; // an agent that never started has no exit code
      // The session ends with its agent: on POSIX, whatever it left running in its process group is stopped too.
      if (process.platform !== "win32" && child?.pid)
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          /* the group is already gone */
        }
      done();
    });
  });
  clearInterval(ticker);

  // Drift at the end of the session: Boundary once more, against the same lock, before the verdict is written.
  if (begun.again) recordCheck({ dir, machine }, "close", begun.again());
  const closed = closeSession({ dir, machine }, { reason, exitCode, look: () => (look(), { changed, rewritten }) });
  const { sum, watch } = closed;
  if (watchBroken(watch))
    io.stderr(`bloom-harness: something outside the agent's inspected tool calls ${[watch.changed.length ? `changed ${watch.changed.join(", ")}` : "", watch.trace === "rewritten" ? "rewrote trace records already written" : ""].filter(Boolean).join(" and ")}${reason === "tampered" ? "; the agent was stopped" : ""}. The session is TAMPERED.\n`);
  if (reason === "spawn_error")
    io.stderr(`bloom-harness: the agent command could not be started. Check that it is on PATH${process.platform === "win32" ? "; on Windows a CLI installed by npm is a .cmd file, so run it through cmd: -- cmd /c <command> [args...]" : ""}\n`);
  const text2 = closeText(closed, `bloom-harness run: session ${start.session_id} closed (${reason}${exitCode !== null ? `, agent exit ${exitCode}` : ""})`, `Sign it: bloom-harness packet --key <file.pem>${one(p, "--session") ? ` --session ${redact(one(p, "--session") as string)}` : ""}`);
  clean(machine, [{ path: "(console output)", content: text2 }]);
  io.stdout(p.bools.has("--json") ? `${JSON.stringify(sum, null, 2)}\n` : text2);
  return sum.verdict.result === "PASS" && exitCode === 0 ? 0 : 1;
}

function audit(p: Parsed, io: RuntimeIo): number {
  const c = sessionFrom(p, io);
  const { records } = readTrace(c.dir);
  const rp = replay(records);
  const st = rp.state;
  const L: string[] = [];
  let result = "UNKNOWN";
  // Every blocked call, with the approval lines that would let it through, or why none can.
  const blocks = records.filter((r): r is ActionRecord => (r as ActionRecord)?.kind === "action" && (r as ActionRecord).decision === "block");
  const where = (r: ActionRecord) => ({ seq: r.seq, tool: r.action.tool, target: r.action.target });
  const approvals = blocks.flatMap((r) => approvalsFor(r.action, r).entries.map((e) => ({ ...where(r), ...e })));
  const notApprovable = blocks.flatMap((r) => {
    const v = approvalsFor(r.action, r);
    return v.cannot ? [{ ...where(r), codes: r.findings.filter((x) => x.approved === undefined).map((x) => x.code), reason: v.cannot }] : [];
  });
  if (rp.start && st) {
    const f = facts(rp);
    result = f.verdict.result;
    const b = f.budgets;
    L.push(`bloom-harness audit: session ${f.session.id}, ${rp.close ? `closed (${rp.close.reason})` : "open"}`);
    L.push(`  Trace: ${records.length} records, ${rp.problems.length ? "DOES NOT VERIFY" : "chain intact, every decision recomputed"}`);
    L.push(`  Verdict${rp.close ? "" : " so far"}: ${f.verdict.result}${f.verdict.halt ? ` (${f.verdict.halt})` : ""}`);
    const w = rp.close?.watch;
    if (w) L.push(`  Watch (by run, outside the agent): ${watchBroken(w) ? `changed out of band: ${[...w.changed, ...(w.trace === "rewritten" ? [`${TRACE} rewritten`] : [])].join(", ")}` : "hook and MCP config, git hooks, auto-run files and the trace unchanged"}`);
    L.push(`  Budgets: calls ${f.usage.calls}/${b.max_calls}, cost ${f.usage.cost}/${b.max_cost}, wall ${Math.round(f.usage.wall_ms / 1000)}s/${Math.round(b.max_wall_ms / 1000)}s; loop ${b.max_repeats} in ${b.loop_window}, circuit ${b.max_consecutive_blocks}`);
    L.push(`  Taint: private input ${st.private ? "yes" : "no"}, untrusted input ${st.untrusted ? "yes" : "no"}${st.private || st.untrusted ? " (egress now needs an approval per call)" : ""}`);
    L.push(`  Decisions: ${f.counts.allowed} allowed${f.outcomes ? ` (${outcomeText(f.outcomes)})` : ""}, ${f.counts.blocked} blocked, ${f.counts.approved} approved finding(s)`);
    for (const [code, n] of Object.entries(f.counts.by_code)) L.push(`    ${code} ${n}: ${CODE_TEXT[code] ?? ""}`);
    const shown = blocks.slice(-AUDIT_SHOWN);
    if (shown.length) {
      L.push(blocks.length > shown.length ? `  Last ${shown.length} of ${blocks.length} blocked calls (all of them: audit --json):` : "  Blocked calls:");
      for (const r of shown) {
        L.push(`    #${r.seq} ${r.action.tool} ${r.action.target}: ${r.findings.filter((x) => x.approved === undefined).map((x) => x.code).join(", ")}`);
        const v = approvalsFor(r.action, r);
        L.push(...(v.entries.length ? v.entries.map((e) => `      approve: ${entryLine(e)}`) : [`      cannot be approved: ${v.cannot}`]));
      }
      if (approvals.length) L.push(`  To allow one exact call, a person adds its approve line, with a reason, to the approvals in ${c.policyRel}.`);
    }
  } else L.push("bloom-harness audit: the trace has no valid start record");
  for (const x of rp.problems) L.push(`  - ${x}`);
  const text = p.bools.has("--json") ? `${JSON.stringify({ ok: !rp.problems.length, problems: rp.problems, ...(rp.start && st ? facts(rp) : {}), approvals, not_approvable: notApprovable }, null, 2)}\n` : `${L.join("\n")}\n`;
  clean(c.machine, [{ path: "(console output)", content: text }]);
  io.stdout(text);
  return !rp.problems.length && (result === "PASS" || (result === "INCOMPLETE" && st?.blocked === 0 && !st.halted)) ? 0 : 1;
}

const AUDIT_SHOWN = 20;

/**
 * `bloom-harness approval`: what the hook would decide for one call, and the approval lines that would let it
 * through, before the call is made. It classifies and decides with the hook's own code: against the live session
 * when there is one (its policy, taint and budgets), otherwise against the workspace's policy and a fresh session.
 */
function approval(p: Parsed, io: RuntimeIo): number {
  const tool = one(p, "--tool");
  if (!tool || !TOOL_NAME.test(tool)) throw new UsageError("approval needs --tool <name>, as Claude Code names it: Bash, PowerShell, Write, WebFetch, mcp__server__tool, ...");
  const command = one(p, "--command");
  const inputArg = one(p, "--input");
  if ((command === undefined) === (inputArg === undefined)) throw new UsageError("approval needs one of --command <text> (a shell tool's command) or --input <json> (the whole tool_input)");
  let input: Record<string, unknown> = { command };
  if (inputArg !== undefined) {
    let v: unknown;
    try {
      v = JSON.parse(inputArg);
    } catch {
      throw new UsageError("--input is not JSON");
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new UsageError("--input must be a JSON object: the tool_input Claude Code sends");
    input = v as Record<string, unknown>;
  }
  let w: { root: string; policyRel: string; policyPath: string; dir: string | null; machine: string[]; redact: (s: string) => string };
  let st: State;
  if (one(p, "--session") ?? io.env[SESSION_ENV]) {
    const c = sessionFrom(p, io);
    if (c.service) throw new UsageError("this session belongs to a decision service, which keeps its policy to itself: preview with --policy <file> instead");
    const rp = replay(readTrace(c.dir).records);
    if (rp.problems.length || !rp.state) throw new SessionError(`the session trace does not verify (${rp.problems[0] ?? "no start record"})`);
    w = { ...c, dir: c.dir };
    st = rp.state;
  } else {
    const root = real(io.cwd);
    const home = homeOf(io);
    const policyPath = real(resolve(io.cwd, one(p, "--policy") ?? "bloom.policy.json"));
    if (!inside(root, policyPath)) throw new UsageError("--policy must be inside the workspace (the directory approval runs in)");
    w = { root, policyRel: posix(relative(root, policyPath)), policyPath, dir: null, machine: [root, home], redact: redactor(root, home) };
    st = initState(chain(null, { kind: "start" as const, at: now(), session_id: "preview", tool: { ...TOOL }, root: "..", policy: { path: w.policyRel, digest: "", content: { schema: "bloom-boundary-policy/1" }, boundary: null }, budgets: DEFAULT_BUDGETS }) as StartRecord);
  }
  let text: string;
  try {
    text = readFileSync(w.policyPath, "utf8");
  } catch {
    throw new PolicyError([`${w.policyRel} cannot be read`]);
  }
  st.policy = policyFromText(text); // the policy as the hook would load it for the next call
  const cwd = one(p, "--cwd") ? real(resolve(io.cwd, one(p, "--cwd") as string)) : w.root;
  const action = classify({ tool_name: tool, tool_input: input, cwd }, { root: w.root, protectedPaths: protectedFor(w.root, w.policyRel, w.dir), policy: st.policy, redact: w.redact });
  const d = decide(st, action, now());
  const view = approvalsFor(action, d);
  const open = d.findings.filter((f) => f.approved === undefined).map((f) => f.code);
  const approved = d.findings.flatMap((f) => (f.approved === undefined ? [] : [{ code: f.code, reason: f.approved }]));
  const out = p.bools.has("--json")
    ? `${JSON.stringify({ tool, subject: action.subject, target: action.target, digest: action.digest, would: d.decision, codes: open, approved, halt: d.halt, approvals: view.entries, cannot: view.cannot }, null, 2)}\n`
    : `${[
        `bloom-harness approval: ${tool} ${action.target}`,
        `  digest ${action.digest ?? "withheld: the input carries a credential"}`,
        d.decision === "allow" ? `  would be allowed${approved.length ? ` (${approved.map((a) => `${a.code} approved: ${a.reason}`).join("; ")})` : ""}` : `  would be blocked: ${open.join(", ")}`,
        ...(view.entries.length ? [`  To allow this exact call, add to the approvals in ${w.policyRel}:`, ...view.entries.map((e) => `    ${entryLine(e)}`)] : view.cannot ? [`  cannot be approved: ${view.cannot}`] : []),
        "  The digest covers the tool name and every input field but description: another shell, flag or field is another call.",
      ].join("\n")}\n`;
  clean(w.machine, [{ path: "(console output)", content: out }]);
  io.stdout(out);
  return 0;
}

const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,128}$/;
const MARKER = ".bloom-harness-packet";
const actionsOf = (records: unknown[]): ActionRecord[] => records.filter((r): r is ActionRecord => (r as ActionRecord)?.kind === "action");

function packet(p: Parsed, io: RuntimeIo): number {
  const keyFile = one(p, "--key");
  if (!keyFile) throw new UsageError("packet needs --key <file.pem> to sign the proof (bloom-harness keygen --out <file.pem> makes one)");
  const c = sessionFrom(p, io);
  const out = real(resolve(io.cwd, one(p, "--out") ?? "bloom-harness-packet"));
  const keyPath = real(resolve(io.cwd, keyFile));
  if (keyPath.startsWith(out + sep)) throw new UsageError("--key is inside the --out folder: keep the signing key out of what you hand over");
  const bound = loadCriteria(one(p, "--criteria"), keys(p, "--criteria-trust"), io.cwd, now());
  const results = one(p, "--results");
  if (results && !bound) throw new UsageError("--results needs --criteria: each result answers one criterion");
  const { records, text: traceText } = readTrace(c.dir);
  const rp = replay(records);
  if (bound && rp.start?.criteria?.sha256 !== bound.sha256) throw new UsageError("the session did not run under these criteria: start it with the same --criteria file");
  if (rp.problems.length || !rp.state) {
    io.stderr(`bloom-harness: the session trace does not verify, so nothing was signed:\n${rp.problems.map((x) => `  - ${x}`).join("\n")}\n`);
    return 1;
  }
  let pem: string;
  try {
    pem = readFileSync(keyPath, "utf8");
  } catch {
    throw new UsageError("--key cannot be read");
  }
  let signer;
  try {
    signer = signerFromPem(pem);
  } catch (e) {
    throw new UsageError(`--key: ${(e as Error).message}`);
  }
  const pqFile = one(p, "--pq-key");
  if (pqFile) {
    const pqPath = real(resolve(io.cwd, pqFile));
    if (pqPath.startsWith(out + sep)) throw new UsageError("--pq-key is inside the --out folder: keep the signing key out of what you hand over");
    let pqPem: string;
    try {
      pqPem = readFileSync(pqPath, "utf8");
    } catch {
      throw new UsageError("--pq-key cannot be read");
    }
    try {
      signer = withCosigner(signer, cosignerFromPem(null, pqPem));
    } catch (e) {
      throw new UsageError(`--pq-key: ${(e as Error).message}`);
    }
  }
  const body: ProofBody = { schema: PROOF_SCHEMA, tool: { ...TOOL }, issued_at: now(), ...facts(rp), trace: { file: TRACE, records: records.length, head: rp.head }, signer: { kind: "key-file", label: "Ed25519 key file (--key)", public_key: signer.publicKey }, ...algFields(signer), checker: checkerOf() };
  const md = renderPacket(body, actionsOf(records));
  const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
  const unsigned = { ...body, artifacts: [{ path: PACKET_MD, sha256: sha(md) }, { path: TRACE, sha256: sha(traceText) }] };
  const digest = hashOf(unsigned);
  const proof: Proof = { ...unsigned, digest, signature: signer.sign(DOMAIN.proof, digest), ...cosign(signer, DOMAIN.proof, digest) };
  if (!verifySignature(proof.signer.public_key, DOMAIN.proof, digest, proof.signature) || agilityProblems(proof as unknown as Record<string, unknown>, DOMAIN.proof, digest).length)
    throw new Error("the signature does not verify under the key it was made with; nothing was written");
  const proofText = `${JSON.stringify(proof, null, 2)}\n`;
  // A folder under the working directory is shown as the relative path to type; anything else, redacted.
  const cwd = real(io.cwd);
  const shown = (s: string) => (inside(cwd, s) ? posix(relative(cwd, s)) || "." : posix(c.redact(s)));
  const v = body.verdict;
  const summary = p.bools.has("--json") ? proofText : `bloom-harness packet: ${v.result}${v.halt ? ` (${v.halt})` : ""}; ${body.counts.allowed} allowed, ${body.counts.blocked} blocked\nPacket: ${shown(out)}/${PACKET_MD}, harness-proof.json and ${TRACE}, signed by ${signer.publicKey}\nVerify: bloom-harness verify ${shown(out)}/harness-proof.json --trust ${signer.publicKey}\n`;
  clean(c.machine, [
    { path: PACKET_MD, content: md },
    { path: "harness-proof.json", content: proofText },
    { path: TRACE, content: traceText },
    { path: "(console output)", content: summary },
  ]);
  if (existsSync(out)) {
    if (!statSync(out).isDirectory()) throw new UsageError("--out is a file");
    const entries = readdirSync(out);
    if (entries.length && !entries.includes(MARKER)) throw new UsageError("--out already holds other files: choose a new or empty folder");
  }
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, MARKER), "This folder is written by bloom-harness packet and is replaced on every run.\n");
  writeFileSync(join(out, PACKET_MD), md);
  writeFileSync(join(out, "harness-proof.json"), proofText);
  writeFileSync(join(out, TRACE), traceText);
  io.stdout(summary);
  if (bound && results) {
    const lines = writeHarnessResults(bound, resolve(io.cwd, results), join(out, "harness-proof.json"), proof, actionsOf(records), resultSigner(pem));
    if (!p.bools.has("--json")) io.stdout(`EvaluationResults under ${bound.criteria.criteria_id} version ${bound.criteria.version}:\n${lines.join("\n")}\n`);
  }
  return v.result === "PASS" ? 0 : 1;
}

function verify(p: Parsed, io: RuntimeIo): number {
  if (p.pos.length !== 1) throw new UsageError("verify needs the proof file: bloom-harness verify <harness-proof.json> --trust <key>");
  const file = resolve(io.cwd, p.pos[0] as string);
  const doc = readJson(file, basename(file));
  const dir = dirname(file);
  const trust = keys(p, "--trust");
  if ((doc as { schema?: unknown } | null)?.schema === START_SCHEMA) {
    const bad = startProblems(doc, trust);
    const d = doc as StartDecision;
    const told = `${[`bloom-harness verify ${basename(file)}`, ...(bad.length ? ["NOT VERIFIED:", ...bad.map((x) => `  - ${x}`)] : [`VERIFIED: intact, signed by a trusted key (${d.signer.public_key}); ${d.decision} at ${d.at}, as its Boundary result says (${d.boundary.result}).`, ...d.boundary.findings.map(findingLine)])].join("\n")}\n`;
    clean([homeOf(io)], [{ path: "(console output)", content: told }]);
    io.stdout(p.bools.has("--json") ? `${JSON.stringify({ ok: !bad.length, problems: bad, decision: bad.length ? null : d.decision }, null, 2)}\n` : told);
    return bad.length ? 1 : 0;
  }
  const bound = loadCriteria(one(p, "--criteria"), keys(p, "--criteria-trust"), io.cwd, null);
  const wanted = one(p, "--criteria-sha256") ?? bound?.sha256;
  const results = one(p, "--results");
  if (results && !bound) throw new UsageError("--results needs --criteria: each result answers one criterion");
  if (bound && wanted !== bound.sha256) throw new UsageError("--criteria and --criteria-sha256 name different files");
  const r = verifyHarnessProof(doc, trust, (name) => {
    try {
      return readFileSync(join(dir, name));
    } catch {
      return null;
    }
  }, pinFlags(p, "--trust-pq", trust, "--trust"));
  if (r.ok && wanted !== undefined) {
    const trace = readTrace(dir).records; // its bytes were just checked against the proof
    r.problems.push(...criteriaProblems(doc as Proof, actionsOf(trace), bound, wanted, results ? resolve(io.cwd, results) : null, file));
    r.ok = !r.problems.length;
    if (r.ok) r.notes.push(`made under the acceptance criteria ${wanted.slice(0, 12)}${results ? "; every harness.* EvaluationResult is what the evidence gives" : ""}`);
  }
  const text = p.bools.has("--json")
    ? `${JSON.stringify(r, null, 2)}\n`
    : `${[`bloom-harness verify ${basename(file)}`, r.ok ? `VERIFIED: intact, signed by a trusted key (${r.signer}); terminal verdict ${r.verdict}, recomputed from the trace.` : "NOT VERIFIED:", ...r.problems.map((x) => `  - ${x}`), ...r.notes.map((n) => `  note: ${n}`)].join("\n")}\n`;
  clean([homeOf(io)], [{ path: "(console output)", content: text }]);
  io.stdout(text);
  return r.ok ? 0 : 1;
}

function keygen(p: Parsed, io: RuntimeIo): number {
  const outFile = one(p, "--out");
  if (!outFile || p.pos.length) throw new UsageError("keygen needs --out <file.pem>");
  const out = resolve(io.cwd, outFile);
  const pqAlg = one(p, "--pq");
  // The post-quantum key is made first, so a runtime that cannot make it writes nothing at all.
  let pq: { cosigner: Cosigner; pem: string } | null = null;
  if (pqAlg !== undefined) {
    try {
      pq = newCosigner(pqAlg);
    } catch (e) {
      throw new UsageError(`--pq: ${(e as Error).message}; nothing was written`);
    }
  }
  const pqOut = out.replace(/\.pem$/i, "") + ".pq.pem";
  if (pq && existsSync(pqOut)) throw new UsageError("the post-quantum key file already exists; nothing was overwritten");
  const { pem, publicKey } = newKeyPem();
  try {
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, pem, { mode: 0o600, flag: "wx" });
  } catch (e) {
    throw new UsageError((e as NodeJS.ErrnoException).code === "EEXIST" ? "the key file already exists; nothing was overwritten" : "the key file could not be written");
  }
  if (pq) {
    try {
      writeFileSync(pqOut, pq.pem, { mode: 0o600, flag: "wx" });
    } catch {
      throw new UsageError("the post-quantum key file could not be written (the Ed25519 key was written)");
    }
  }
  io.stdout(`Wrote an Ed25519 signing key (PKCS#8 PEM). Keep it out of version control and out of any packet folder.\nPublic key (give this to whoever verifies, through a separate channel):\n${publicKey}\n${pq ? `Wrote a ${pq.cosigner.alg} key beside it: ${basename(pqOut)}. Sign with --pq-key ${basename(pqOut)}.\nPost-quantum pin (verifiers pass it as --trust-pq):\n${pinText(pq.cosigner)}\n` : ""}`);
  return 0;
}
