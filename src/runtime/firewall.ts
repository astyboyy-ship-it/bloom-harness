/**
 * The pre-write leak firewall. Every artifact the runtime writes or prints (trace records, the session file, the
 * packet, the proof, console and hook messages) is scanned in full before it is written: one hit and nothing is
 * written. A hit is named by artifact, line and kind, never by the matched text.
 *
 * The credential shapes and the machine-path rules are bloom-boundary-kit's (src/posture/secrets.ts and
 * firewall.ts); test/runtime-conformance.test.ts runs both on the same corpus when that repository is checked out
 * beside this one.
 */

// Not preceded by a token character, so a pattern never fires inside a longer base64url string (a signature).
const B = "(?<![A-Za-z0-9_-])";

export const TOKEN_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "private key block", re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/ },
  { name: "GitHub token", re: new RegExp(`${B}(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})`) },
  { name: "API key (sk-)", re: new RegExp(`${B}sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`) },
  { name: "AWS access key id", re: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/ },
  { name: "Slack token", re: new RegExp(`${B}xox[abposr]-[A-Za-z0-9-]{10,}`) },
  { name: "Google API key", re: new RegExp(`${B}AIza[0-9A-Za-z_-]{35}`) },
  { name: "Stripe key", re: new RegExp(`${B}(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}`) },
  { name: "npm token", re: new RegExp(`${B}npm_[A-Za-z0-9]{36}`) },
  { name: "GitLab token", re: new RegExp(`${B}glpat-[A-Za-z0-9_-]{20,}`) },
  { name: "Hugging Face token", re: new RegExp(`${B}hf_[A-Za-z]{30,}`) },
  { name: "JWT", re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  { name: "bearer credential", re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}/ },
  { name: "credential in URL", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@<>"']+:[^\s/@<>"']+@/i },
];

export const looksLikeToken = (s: string): boolean => TOKEN_PATTERNS.some((p) => p.re.test(s));

const GENERIC_HOME: { name: string; re: RegExp }[] = [
  { name: "Windows user path", re: /\b[A-Za-z]:[\\/]+Users[\\/]+(?!<)[^\\/\s"'<>]+/i },
  { name: "macOS user path", re: /(?<![\w.:/-])\/Users\/(?!<)[^/\s"'<>]+/ },
  { name: "Linux home path", re: /(?<![\w.:/-])\/home\/(?!<)[^/\s"'<>]+/ },
  { name: "MSYS user path", re: /(?<![\w.:/-])\/[a-z]\/Users\/(?!<)[^/\s"'<>]+/i },
];

/** A folder in any slash style: C:\Users\x, C:/Users/x, /c/Users/x, and JSON's doubled backslashes. */
function pathSource(p: string): string | null {
  const segs = p.replace(/[\\/]+$/, "").split(/[\\/]+/).filter(Boolean);
  if (segs.length < 2) return null; // a drive or the file system root alone is not a leak
  const esc = segs.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const first = segs[0] as string;
  if (/^[A-Za-z]:$/.test(first)) return `(?:${esc[0]}|/${first[0]})[\\\\/]+${esc.slice(1).join("[\\\\/]+")}`;
  return `/${esc.join("[\\\\/]+")}`;
}
const pathRe = (p: string, flags: string): RegExp | null => {
  const src = pathSource(p);
  return src === null ? null : new RegExp(src, flags);
};

export type Leak = { artifact: string; line: number; kind: string };
export type Artifact = { path: string; content: string };

export function scan(artifacts: Artifact[], machinePaths: string[]): Leak[] {
  const leaks: Leak[] = [];
  const paths = machinePaths.map((p) => pathRe(p, "i")).filter((r): r is RegExp => r !== null);
  for (const a of artifacts)
    a.content.split("\n").forEach((line, i) => {
      const hit = (kind: string) => leaks.push({ artifact: a.path, line: i + 1, kind });
      for (const p of TOKEN_PATTERNS) if (p.re.test(line)) hit(p.name);
      if (paths.some((re) => re.test(line))) hit("a machine path");
      else for (const p of GENERIC_HOME) if (p.re.test(line)) hit(p.name);
    });
  return leaks;
}

export class LeakBlocked extends Error {
  readonly leaks: Leak[];
  constructor(leaks: Leak[]) {
    super(`the leak firewall stopped the write: ${leaks.length} finding${leaks.length > 1 ? "s" : ""}`);
    this.leaks = leaks;
  }
  /** Names each hit by artifact, line and kind: never the matched text. */
  describe(): string {
    return this.leaks.map((l) => `  - ${l.artifact} line ${l.line}: ${l.kind}`).join("\n");
  }
}

export function assertClean(artifacts: Artifact[], machinePaths: string[]): void {
  const leaks = scan(artifacts, machinePaths);
  if (leaks.length) throw new LeakBlocked(leaks);
}

/** Replaces the workspace root, then the home folder, in any slash style, with <REPO_ROOT> and <HOME>. */
export function redactor(root: string, home: string): (s: string) => string {
  const pairs = [
    [pathRe(root, "gi"), "<REPO_ROOT>"],
    [pathRe(home, "gi"), "<HOME>"],
  ] as const;
  return (s) => pairs.reduce((t, [re, label]) => (re ? t.replace(re, label) : t), s);
}
