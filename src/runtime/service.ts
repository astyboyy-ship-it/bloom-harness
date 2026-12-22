import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { basename, dirname, join, resolve } from "node:path";
import { clean, duration, homeOf, inside, now, one, real, UsageError, type Parsed, type RuntimeIo } from "./args.ts";
import { closeSession, closeText } from "./close.ts";
import { replay, type BoundaryCheck, type BoundaryCheckRecord, type StartRecord, type TraceRecord } from "./decide.ts";
import { LeakBlocked, redactor } from "./firewall.ts";
import { decideCall, nextAt, recordCall, type Session } from "./hook.ts";
import { addressOf, ANSWER_SCHEMA, MAX_BODY } from "./remote.ts";
import { appendRecord, chain, lineOf, readTrace, SessionError, TOOL, TRACE, withLock } from "./session.ts";
import { begin, START_FLAGS } from "./start.ts";
import { changedPaths, snapshot, TraceWitness, workspaceChanges, workspaceFiles } from "./watch.ts";

/**
 * `bloom-harness serve`: the decision point as its own process, meant for another container than the agent's. It
 * holds the policy, the session, the trace and the signing key, and the workspace read-only. The agent's hook sends
 * each call here and does what the answer says. Everything is one thread: no call is decided while a Boundary check
 * is running, so there is no moment when a changed configuration is being looked at and calls still pass.
 */
export const SERVE_FLAGS = ["--listen", "--workspace", "--check-every", ...START_FLAGS];
const STOP = "stop";
const LOOK_MS = 1_000;

export async function serve(p: Parsed, io: RuntimeIo): Promise<number> {
  const need = (k: string, why: string): string => {
    const v = one(p, k);
    if (!v) throw new UsageError(`serve needs ${k} ${why}`);
    return v;
  };
  if (p.pos.length || p.rest.length) throw new UsageError("serve starts no agent: it answers the hook of one that runs elsewhere");
  const listen = addressOf(need("--listen", "<host:port>, where the agent's hook sends each call"));
  const root = real(resolve(io.cwd, need("--workspace", "<dir>, the agent's workspace (mount it read-only, at the same path)")));
  const policyPath = real(resolve(io.cwd, need("--policy", "<file>")));
  const dir = real(resolve(io.cwd, need("--session", "<dir>, a new folder for the trace")));
  need("--key", "<file.pem>, to sign whether the session may start");
  need("--boundary-proof", "<file>, the signed lock the workspace is checked against");
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new UsageError("--workspace is not a folder");
  const decisionFile = real(resolve(io.cwd, one(p, "--start-decision") ?? join(dirname(dir), "start-decision.json")));
  const held: [string, string | undefined][] = [["--policy", policyPath], ["--session", dir], ["--start-decision", decisionFile], ...["--key", "--boundary-proof", "--criteria"].map((k): [string, string | undefined] => [k, one(p, k) && real(resolve(io.cwd, one(p, k) as string))])];
  for (const [k, f] of held) if (f && inside(root, f)) throw new UsageError(`${k} is inside the workspace, where the agent can write: keep it with the service`);
  if (existsSync(dir) && (!statSync(dir).isDirectory() || readdirSync(dir).length)) throw new UsageError("a session already exists in that folder: choose another --session");
  const every = duration(p, "--check-every", 30_000);

  const home = homeOf(io);
  const machine = [root, home];
  const before = snapshot(root); // first, so a change made while Boundary runs is seen too
  const begun = begin(p, io, { root, machine, policyPath, policyShown: basename(policyPath), decisionFile, what: "the session" });
  if (!begun?.again || !begun.first) return 1;
  const again = begun.again;
  const session: Session = { dir, root, home, policyPath, policyRel: basename(policyPath), service: true, redact: redactor(root, home), machine };

  const start = chain(null, { kind: "start" as const, at: now(), session_id: randomBytes(8).toString("hex"), tool: { ...TOOL }, root: null, policy: { path: session.policyRel, digest: begun.digest, content: begun.policy, boundary: begun.boundary }, budgets: begun.budgets, outcomes: true as const, spend_once: true as const, decision_point: "service" as const, ...(begun.criteria ? { criteria: begun.criteria } : {}) }) as StartRecord;
  clean(machine, [{ path: TRACE, content: lineOf(start) }]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, TRACE), lineOf(start));

  const files = workspaceFiles(root);
  const witness = new TraceWitness(join(dir, TRACE));
  witness.check();
  let changed: string[] = [];
  let halted = false;
  const note = (when: BoundaryCheckRecord["when"], c: BoundaryCheck) => {
    recordCheck(session, when, c);
    halted ||= c.result !== "PASS";
  };
  note("start", begun.first);
  /** The watched files, looked at directly: quicker than Boundary, and it sees git hooks too. */
  const look = () => {
    const seen = changedPaths(before, snapshot(root)).filter((f) => !changed.includes(f));
    if (!seen.length) return;
    changed = [...changed, ...seen].sort();
    note("watch", { result: "BLOCKED", findings: seen.map((f) => ({ code: "WATCHED_FILE_CHANGED", subject: f })) });
  };

  let closing = false;
  const server = createServer((req, res) => {
    const answer = (status: number, body: object) => {
      res.writeHead(status, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify({ schema: ANSWER_SCHEMA, ...body }));
    };
    if (req.method === "GET" && req.url === "/v1/health") return answer(200, { ok: !closing });
    if (req.method !== "POST" || (req.url !== "/v1/check" && req.url !== "/v1/outcome")) return answer(404, {});
    const check = req.url === "/v1/check";
    bodyOf(req)
      .then((input) => {
        if (closing) return answer(503, {});
        const out: string[] = [];
        const err: string[] = [];
        const quiet: RuntimeIo = { ...io, stdout: (s) => out.push(s), stderr: (s) => err.push(s) };
        if (!check) {
          recordCall(session, input, quiet);
          return answer(200, { recorded: !err.length, message: err.join("") });
        }
        look();
        const code = decideCall(session, input, true, quiet);
        const record = JSON.parse(out.join("")) as { findings?: { code: string }[] };
        answer(200, { decision: code === 0 ? "allow" : "block", message: err.join(""), record });
        // A call that names a config path is blocked already; what it was after is checked at once.
        if (!halted && record.findings?.some((f) => f.code === "PROTECTED_PATH")) note("config_call", again());
      })
      .catch(() => answer(500, {}));
  });
  await new Promise<void>((ok, fail) => server.once("error", (e: NodeJS.ErrnoException) => fail(new UsageError(`--listen: ${e.code ?? "it cannot listen there"}`))).listen(listen.port, listen.host, ok));
  const { address, port } = server.address() as AddressInfo;
  io.stderr(`bloom-harness serve: session ${start.session_id} open, listening on ${address.includes(":") ? `[${address}]` : address}:${port}; end it with bloom-harness stop\n`);

  const reason = await new Promise<"stopped" | "signal" | "tampered">((done) => {
    let checked = Date.now();
    const finish = (r: "stopped" | "signal" | "tampered") => {
      clearInterval(ticker);
      done(r);
    };
    const ticker = setInterval(() => {
      if (!witness.check()) return finish("tampered");
      if (existsSync(join(dir, STOP))) return finish("stopped");
      if (halted) return;
      look();
      if (!halted && Date.now() - checked >= every) {
        note("interval", again());
        checked = Date.now();
      }
    }, LOOK_MS);
    process.once("SIGINT", () => finish("signal"));
    process.once("SIGTERM", () => finish("signal"));
  });
  closing = true;
  look();
  note("close", again());
  const r = closeSession(session, { reason, exitCode: null, look: () => ({ changed, rewritten: !witness.check() }), workspace: workspaceChanges(files, workspaceFiles(root)) });
  rmSync(join(dir, STOP), { force: true });
  server.close();
  server.closeAllConnections();
  const text = closeText(r, `bloom-harness serve: session ${start.session_id} closed (${reason})`, "Sign it: bloom-harness packet --key <file.pem> --session <dir>");
  clean(machine, [{ path: "(console output)", content: text }]);
  io.stdout(p.bools.has("--json") ? `${JSON.stringify(r.sum, null, 2)}\n` : text);
  return r.sum.verdict.result === "PASS" ? 0 : 1;
}

/** Appends one Boundary check under the lock. A subject the firewall stops is withheld; the result never is. */
export function recordCheck(c: Pick<Session, "dir" | "machine">, when: BoundaryCheckRecord["when"], k: BoundaryCheck): void {
  withLock(c.dir, () => {
    const { records } = readTrace(c.dir);
    const write = (findings: BoundaryCheck["findings"]) => appendRecord(c.dir, chain(records.at(-1) as TraceRecord, { kind: "boundary_check" as const, at: nextAt(records), when, result: k.result, findings }) as TraceRecord, c.machine);
    try {
      write(k.findings);
    } catch (e) {
      if (!(e instanceof LeakBlocked)) throw e;
      write(k.findings.map((f) => ({ code: f.code, subject: "(withheld: it names a machine path or a credential)" })));
    }
  });
}

function bodyOf(req: IncomingMessage): Promise<string> {
  return new Promise((done, fail) => {
    const parts: Buffer[] = [];
    let size = 0;
    req.on("data", (d: Buffer) => {
      size += d.length;
      if (size > MAX_BODY) return req.destroy(new Error("too long"));
      parts.push(d);
    });
    req.on("end", () => done(Buffer.concat(parts).toString("utf8")));
    req.on("error", fail);
  });
}

/** Asks a running service to close its session, and waits until the close record is written. */
export async function stop(p: Parsed, io: RuntimeIo): Promise<number> {
  const given = one(p, "--session");
  if (!given) throw new UsageError("stop needs --session <dir>, the folder the service was started with");
  const dir = real(resolve(io.cwd, given));
  const closed = () => {
    const rp = replay(readTrace(dir).records);
    if (rp.start?.decision_point !== "service") throw new SessionError("that folder holds no decision service's session");
    return rp.close;
  };
  if (!closed()) writeFileSync(join(dir, STOP), "");
  for (const until = Date.now() + 90_000; Date.now() < until; await new Promise((r) => setTimeout(r, 200))) {
    const c = closed();
    if (!c) continue;
    io.stdout(`bloom-harness stop: the session is closed: ${c.verdict.result}${c.verdict.halt ? ` (${c.verdict.halt})` : ""}\n`);
    return c.verdict.result === "PASS" ? 0 : 1;
  }
  rmSync(join(dir, STOP), { force: true });
  io.stderr("bloom-harness stop: the service did not close the session in 90 s; is it running?\n");
  return 1;
}
