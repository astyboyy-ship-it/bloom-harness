import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { signerFromPem } from "../keys.ts";
import { budgetsFrom, BUDGET_FLAGS, clean, keys, now, one, pinFlags, readJson, UsageError, type Parsed, type RuntimeIo } from "./args.ts";
import { findBoundary, findingLine, runBoundary, signStart, type Checked } from "./boundary.ts";
import { loadCriteria, refOf } from "./criteria.ts";
import type { Budgets, CriteriaRef } from "./decide.ts";
import { bindBoundaryProof, PolicyError, policyDigest, policyFromText, type BoundaryBinding, type Policy } from "./policy.ts";

/**
 * What `run` and `serve` do before a session exists: read the policy, bind it to the signed Boundary lock, read the
 * auditor's criteria, and run Boundary again on the workspace as it is. On anything but a PASS nothing starts.
 */
export const START_FLAGS = ["--policy", "--session", "--boundary-proof", "--boundary-trust", "--boundary-trust-pq", "--boundary-bin", "--boundary-approvals", "--criteria", "--criteria-trust", "--key", "--start-decision", ...BUDGET_FLAGS];
export type Begun = { policy: Policy; digest: string; boundary: BoundaryBinding | null; criteria: CriteriaRef | null; budgets: Budgets; first: Checked | null; again: (() => Checked) | null };

export function begin(p: Parsed, io: RuntimeIo, o: { root: string; machine: string[]; policyPath: string; policyShown: string; decisionFile: string; what: string }): Begun | null {
  let text: string;
  try {
    text = readFileSync(o.policyPath, "utf8");
  } catch {
    throw new PolicyError([`${o.policyShown} cannot be read: a session needs a policy (bloom-boundary-policy/1)`]);
  }
  const policy = policyFromText(text);
  const digest = policyDigest(policy);
  const at = (f: string) => resolve(io.cwd, f);
  const lock = one(p, "--boundary-proof");
  const trust = keys(p, "--boundary-trust");
  const pins = pinFlags(p, "--boundary-trust-pq", trust, "--boundary-trust");
  const auditor = keys(p, "--criteria-trust");
  const bound = loadCriteria(one(p, "--criteria"), auditor, io.cwd, now());
  const skip = p.bools.has("--no-boundary-recheck");
  if (!lock) {
    for (const f of ["--boundary-trust", "--boundary-trust-pq", "--boundary-bin", "--boundary-approvals"]) if (p.flags.has(f)) throw new UsageError(`${f} needs --boundary-proof`);
    if (skip) throw new UsageError("--no-boundary-recheck needs --boundary-proof");
    if (bound) throw new UsageError("--criteria needs --boundary-proof: the lock made under the same criteria, which names the policy this session enforces");
  }
  if (skip && bound) throw new UsageError("--no-boundary-recheck cannot be used with --criteria");
  const boundary = lock ? bindBoundaryProof(readJson(at(lock), "--boundary-proof"), trust, digest, pins, bound?.sha256 ?? null) : null;
  const begun: Begun = { policy, digest, boundary: boundary && skip ? { ...boundary, rechecked: false } : boundary, criteria: bound && refOf(bound), budgets: budgetsFrom(p), first: null, again: null };
  if (!lock || !boundary || skip) return begun;

  const bin = findBoundary(one(p, "--boundary-bin") && at(one(p, "--boundary-bin") as string));
  if (!bin) throw new UsageError("Bloom Boundary was not found, so the workspace cannot be checked against its lock: pass --boundary-bin <path to bin/boundary.mjs>, or --no-boundary-recheck to start without the check (the trace says so)");
  const many = (flag: string, vs: string[]) => vs.flatMap((v) => [flag, v]);
  const approvals = one(p, "--boundary-approvals");
  const flags = [...many("--trust", trust), ...(approvals ? ["--approvals", at(approvals)] : []), ...many("--trust-pq", p.flags.get("--boundary-trust-pq") ?? []), ...(bound ? ["--criteria", at(one(p, "--criteria") as string), ...many("--criteria-trust", auditor)] : [])];
  begun.again = () => runBoundary({ bin, root: o.root, lock: at(lock), policy: o.policyPath, flags });
  const first = begun.again();
  begun.first = first;

  const key = one(p, "--key");
  let kept = "Pass --key <file.pem> to keep a signed record of this.";
  if (key) {
    let signer;
    try {
      signer = signerFromPem(readFileSync(at(key), "utf8"));
    } catch (e) {
      throw new UsageError(`--key: ${(e as NodeJS.ErrnoException).code ? "it cannot be read" : (e as Error).message}`);
    }
    const doc = `${JSON.stringify(signStart({ at: now(), lock: { digest: boundary.digest, signer: boundary.signer }, policy_sha256: digest, criteria_sha256: bound?.sha256 ?? null, boundary: { result: first.result, findings: first.findings, version: first.version } }, signer), null, 2)}\n`;
    clean(o.machine, [{ path: "start-decision.json", content: doc }]);
    mkdirSync(dirname(o.decisionFile), { recursive: true });
    writeFileSync(o.decisionFile, doc);
    kept = "The refusal is signed: start-decision.json.";
  }
  if (first.result === "PASS") return begun;
  const why = `bloom-harness: REFUSED, ${o.what} was not started: the workspace does not pass Bloom Boundary against its signed lock.\n${first.findings.map((f, i) => `${findingLine(f)}\n${first.why?.[i] ? `      ${first.why[i]}\n` : ""}`).join("")}${first.message ? `  ${first.message.split("\n")[0]}\n` : ""}Review each one. Remove it, or approve it from outside the repository (bloom-boundary approve), then lock again with bloom-boundary packet. ${kept}\n`;
  clean(o.machine, [{ path: "(console output)", content: why }]);
  io.stderr(why);
  return null;
}
