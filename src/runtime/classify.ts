import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { hashOf } from "../canonical.ts";
import { looksLikeToken } from "./firewall.ts";
import type { Cap, Policy } from "./policy.ts";

/**
 * What one tool call is, as the runtime decides and records it. Built from a Claude Code PreToolUse payload
 * (tool_name, tool_input, cwd). The raw input is never kept: a record holds the tool, its capabilities, a redacted
 * target, the egress hosts, a set of facts, and a digest that approvals name. The digest is withheld when the
 * input carries a credential shape, so not even a hash of a secret is written.
 */
export type RuntimeAction = {
  tool: string;
  /** What an approval names, with the digest: the tool, or mcp:<server>/<tool>. */
  subject: string;
  caps: Cap[];
  /** A short, redacted description: a workspace-relative path, a host, or the programs a command runs. */
  target: string;
  hosts: string[];
  facts: Fact[];
  digest: string | null;
};
export const FACTS = ["credential_in_input", "declared_egress", "mcp_read", "outside_workspace", "protected_path", "secret_path", "undeclared_server", "unknown_tool"] as const;
export type Fact = (typeof FACTS)[number];

export type Payload = { tool_name: string; tool_input: Record<string, unknown>; cwd?: string };
export type ClassifyContext = {
  root: string;
  /** Workspace-relative folders and files no tool call may write: hook settings, git state, the policy, the session. */
  protectedPaths: string[];
  policy: Policy;
  redact: (s: string) => string;
};

/** Tools that touch nothing beyond the conversation and the session's own state. */
const BENIGN = new Set(["TodoWrite", "Task", "Agent", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "ToolSearch", "Skill", "BashOutput", "KillShell", "KillBash", "TaskStop", "ListMcpResourcesTool"]);
const READS: Record<string, string> = { Read: "file_path", NotebookRead: "notebook_path", Grep: "path", Glob: "path", LS: "path" };
const WRITES: Record<string, string> = { Write: "file_path", Edit: "file_path", MultiEdit: "file_path", NotebookEdit: "notebook_path" };
const SHELLS = new Set(["Bash", "PowerShell"]);

const ENV_FILE = /^\.env(?:\..+)?$|^.+\.env$|^\.envrc$/i;
const ENV_TEMPLATE = /(?:^|\.)(?:example|sample|template|dist|defaults)(?:\.env)?$/i;
const SECRET_FILE = /^(?:id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:pem|key|p12|pfx|jks|keystore)|\.npmrc|\.pypirc|\.netrc|_netrc|\.git-credentials|\.htpasswd|credentials(?:\.json)?|.*service[-_]?account.*\.json)$/i;
const SECRET_DIR = /(?:^|[\\/])(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|gcloud)(?:[\\/]|$)/i;

/** A file whose contents are credentials: .env (not a template), SSH and cloud keys, token files, key stores. */
export function isSecretPath(p: string): boolean {
  const n = basename(p.replace(/[\\/]+$/, ""));
  if (ENV_FILE.test(n)) return !ENV_TEMPLATE.test(n);
  return SECRET_FILE.test(n) || SECRET_DIR.test(p);
}

/**
 * The real path, following links (and Windows short names) in the part that exists, so a link cannot carry a path
 * out of the workspace and two spellings of one folder compare equal.
 */
export function realish(abs: string): string {
  let head = abs;
  const tail: string[] = [];
  while (!existsSync(head)) {
    const up = dirname(head);
    if (up === head) return abs;
    tail.unshift(basename(head));
    head = up;
  }
  try {
    return join(realpathSync.native(head), ...tail);
  } catch {
    return abs;
  }
}

const fold = (s: string) => (process.platform === "win32" || process.platform === "darwin" ? s.toLowerCase() : s);

type PathFacts = { label: string; inside: boolean; protectedPath: boolean; secret: boolean };
/**
 * Where a path really points decides inside, protected and secret, so a link cannot escape or disguise a file;
 * the path as the agent gave it counts too, so naming a protected or secret file is enough. An outside path is
 * shown as given, redacted: a resolved form can be one the leak firewall does not recognize (on macOS, /home
 * resolves under /System/Volumes/Data), and a path the firewall does not pass is never written.
 */
function pathFacts(p: string, cwd: string, ctx: ClassifyContext, rootReal: string): PathFacts {
  const given = resolve(cwd, p);
  const real = realish(given);
  const within = (rel: string) => rel === "" || (rel.split(sep)[0] !== ".." && !isAbsolute(rel));
  const prot = (rel: string) => {
    const r = fold(rel.split(sep).join("/"));
    return within(rel) && ctx.protectedPaths.some((q) => r === fold(q.replace(/\/$/, "")) || r.startsWith(fold(q.endsWith("/") ? q : `${q}/`)));
  };
  const rel = relative(rootReal, real);
  const inside = within(rel);
  return {
    label: inside ? rel.split(sep).join("/") || "." : ctx.redact(given).split(sep).join("/"),
    inside,
    protectedPath: prot(rel) || prot(relative(ctx.root, given)),
    secret: isSecretPath(real) || isSecretPath(given),
  };
}

// With any arguments, these send data off the machine; package managers reach their registry.
const NET = new Set(["curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "gh", "aws", "gcloud", "az", "kubectl"]);
const NET_SUB: Record<string, { subs: string[]; host: string | null }> = {
  git: { subs: ["push", "pull", "fetch", "clone", "ls-remote"], host: null },
  npm: { subs: ["install", "i", "ci", "add", "publish", "update"], host: "registry.npmjs.org" },
  pnpm: { subs: ["install", "i", "add", "publish", "update"], host: "registry.npmjs.org" },
  yarn: { subs: ["install", "add", "publish", "upgrade"], host: "registry.yarnpkg.com" },
  pip: { subs: ["install", "download"], host: "pypi.org" },
  pip3: { subs: ["install", "download"], host: "pypi.org" },
  docker: { subs: ["pull", "push", "login"], host: null },
};
const WRAPPERS = new Set(["sudo", "env", "time", "nohup", "exec", "command", "xargs", "nice"]);
const ENV_DUMP = new Set(["printenv", "env", "set"]);
const URL_HOST = /\b[a-z][a-z0-9+.-]*:\/\/(?:[^\s/@'"]+@)?(\[[^\]\s]+\]|[^\s/:?#'"]+)/gi;
const SCP_HOST = /(?:^|\s)[\w.-]+@([\w-]+(?:\.[\w-]+)+)(?=[:\s]|$)/g;

/** A shell word naming a protected file or folder, relative or absolute, in either slash style. */
function mentionsProtected(word: string, protectedPaths: string[]): boolean {
  const w = fold(word.replace(/\\/g, "/").replace(/^\.\//, ""));
  return protectedPaths.some((q) => {
    const p = fold(q);
    if (p.endsWith("/")) {
      const dir = p.slice(0, -1);
      return w === dir || w.startsWith(p) || w.endsWith(`/${dir}`) || w.includes(`/${p}`);
    }
    return w === p || w.endsWith(`/${p}`);
  });
}

// A variable holding a credential by convention (GITHUB_TOKEN, DB_PASSWORD), not one pointing at it (TOKEN_URL).
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTHORIZATION|COOKIE|(^|_)PAT($|_)|(^|_)AUTH($|_))/i;
const POINTER_NAME = /_(PATH|FILE|DIR|URL|URI|ENDPOINT|HOST|PORT|REGION|NAME|USER|USERNAME|TYPE|MODE|HELPER)$/i;
const VAR_REF = /\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%/g;

type ShellFacts = { programs: string[]; egress: boolean; hosts: string[]; secret: boolean; mentions: string[] };
export function shellFacts(command: string): ShellFacts {
  const programs: string[] = [];
  const hosts = new Set<string>();
  let egress = false;
  let secret = false;
  for (const seg of command.split(/\|\||&&|[|;&\n`]|\$\(|\)/)) {
    const words = seg.trim().split(/\s+/).filter(Boolean);
    while (words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0] as string) || WRAPPERS.has((words[0] as string).toLowerCase()))) {
      const w = (words.shift() as string).toLowerCase();
      if (w === "env" && (!words.length || words.every((x) => /^-|=/.test(x)))) secret = true;
    }
    const prog = basename(words[0] ?? "").toLowerCase().replace(/\.exe$/, "");
    if (!prog) continue;
    programs.push(prog);
    if (ENV_DUMP.has(prog) && words.length === 1) secret = true;
    if (NET.has(prog)) egress = true;
    const sub = NET_SUB[prog];
    if (sub && words.slice(1).some((w) => sub.subs.includes(w))) {
      egress = true;
      if (sub.host) hosts.add(sub.host);
    }
  }
  if (/\/dev\/(?:tcp|udp)\//.test(command)) egress = true;
  if (/\b(?:gci|dir|ls|get-childitem)\s+env:/i.test(command)) secret = true;
  for (const m of command.matchAll(VAR_REF)) {
    const name = (m[1] ?? m[2]) as string;
    if (SECRET_NAME.test(name) && !POINTER_NAME.test(name)) secret = true;
  }
  for (const m of command.matchAll(URL_HOST)) {
    egress = true;
    hosts.add((m[1] as string).toLowerCase());
  }
  if (egress) for (const m of command.matchAll(SCP_HOST)) hosts.add((m[1] as string).toLowerCase());
  const mentions: string[] = [];
  for (const raw of command.split(/[\s|;&<>()`"']+/)) {
    const t = raw.replace(/^[@=]+/, "").replace(/^-[-\w]*=/, "");
    if (!t) continue;
    if (isSecretPath(t)) secret = true;
    mentions.push(t);
  }
  return { programs: [...new Set(programs)], egress, hosts: [...hosts].sort(), secret, mentions };
}

function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, out);
  else if (v && typeof v === "object") for (const x of Object.values(v)) strings(x, out);
  return out;
}

/**
 * What an approval names: the tool and its whole input, but for `description` (free text the model rewrites on
 * every retry). Another shell, flag or field gives another digest; that is what keeps an approval to one call.
 */
export function inputDigest(tool: string, input: Record<string, unknown>): string {
  const { description: _d, ...rest } = input;
  return hashOf({ tool, input: rest });
}

const uniq = <T>(xs: T[]): T[] => [...new Set(xs)].sort() as T[];

export function classify(payload: Payload, ctx: ClassifyContext): RuntimeAction {
  const tool = payload.tool_name;
  const input = payload.tool_input;
  const cwd = typeof payload.cwd === "string" && isAbsolute(payload.cwd) ? payload.cwd : ctx.root;
  const rootReal = realish(ctx.root);
  const caps: Cap[] = [];
  const facts: Fact[] = [];
  const hosts: string[] = [];
  let subject = tool;
  let target = "";
  const path = (p: string) => {
    const f = pathFacts(p, cwd, ctx, rootReal);
    if (!f.inside) facts.push("outside_workspace");
    if (f.protectedPath) facts.push("protected_path");
    if (f.secret) {
      facts.push("secret_path");
      caps.push("secrets");
    }
    return f.label;
  };

  if (tool in READS) {
    caps.push("read");
    const p = input[READS[tool] as string];
    target = path(typeof p === "string" && p ? p : ".");
    const glob = tool === "Grep" ? input.glob : tool === "Glob" ? input.pattern : undefined;
    if (typeof glob === "string" && (isSecretPath(glob) || isSecretPath(glob.replace(/\*+/g, "")))) {
      facts.push("secret_path");
      caps.push("secrets");
    }
  } else if (tool in WRITES) {
    caps.push("write");
    const p = input[WRITES[tool] as string];
    target = path(typeof p === "string" && p ? p : ".");
  } else if (SHELLS.has(tool)) {
    caps.push("exec");
    const sh = shellFacts(typeof input.command === "string" ? input.command : "");
    if (sh.egress) caps.push("egress");
    if (sh.secret) {
      caps.push("secrets");
      facts.push("secret_path");
    }
    hosts.push(...sh.hosts);
    if (sh.mentions.some((m) => mentionsProtected(m, ctx.protectedPaths))) facts.push("protected_path");
    target = sh.programs.join(", ") || "(empty command)";
  } else if (tool === "WebFetch" || tool === "WebSearch") {
    caps.push("egress", "untrusted_input");
    if (tool === "WebFetch") {
      const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^\s/@]+@)?(\[[^\]\s]+\]|[^\s/:?#]+)/i.exec(String(input.url ?? ""));
      if (m) hosts.push((m[1] as string).toLowerCase());
      target = m ? (m[1] as string).toLowerCase() : "(no host)";
    } else target = "(web search)";
  } else if (tool.startsWith("mcp__") || tool === "ReadMcpResourceTool") {
    const m = /^mcp__(.+?)__(.*)$/.exec(tool);
    const server = tool === "ReadMcpResourceTool" ? String(input.server ?? "") : m ? (m[1] as string) : tool.slice(5);
    const name = tool === "ReadMcpResourceTool" ? "read_resource" : m ? (m[2] as string) : "";
    subject = `mcp:${server}/${name}`;
    target = subject;
    const declared = ctx.policy.servers?.[server];
    if (!declared) facts.push("undeclared_server");
    else {
      caps.push(...declared.capabilities);
      if (declared.capabilities.includes("egress")) facts.push("declared_egress");
      if (declared.capabilities.includes("read")) facts.push("mcp_read");
    }
  } else if (!BENIGN.has(tool)) {
    facts.push("unknown_tool");
    target = "(unknown tool)";
  } else target = "-";

  const credential = strings(input).some(looksLikeToken);
  if (credential) facts.push("credential_in_input");
  return { tool, subject, caps: uniq(caps), target, hosts: uniq(hosts), facts: uniq(facts), digest: credential ? null : inputDigest(tool, input) };
}
