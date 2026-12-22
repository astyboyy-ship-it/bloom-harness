import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { canonicalize } from "../canonical.ts";
import type { WorkspaceChanges } from "./decide.ts";

/**
 * What `run` watches while the agent works. `run` is the agent's parent, outside its tool calls, so it sees what
 * the hook cannot: a change made by an approved shell command, by something that command started, or by any other
 * process. Every tool call that would write these paths is already blocked as PROTECTED_PATH, so any change here
 * came from outside the inspected calls. `run` stops the agent at the first one and closes the session TAMPERED.
 *
 * Only what turns the boundary off, or runs code later, is compared, so Claude Code's own writes (the permission
 * rules it saves to settings.local.json when a person answers "don't ask again") are not mistaken for tampering:
 * - Claude Code settings: the hooks, the switch that disables them, and the MCP server switches;
 * - MCP server configs and Cursor hooks, whole;
 * - git: the hook scripts, and the config keys that run code (core.hooksPath, core.fsmonitor, core.sshCommand);
 * - files that act by themselves: VS Code tasks, Cursor rules, GitHub workflows and actions, whole.
 *
 * Digests stay in this process's memory. Nothing read here is written anywhere: only the changed paths are.
 */
export const WATCHED = [".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".cursor/mcp.json", ".cursor/hooks.json", ".vscode/mcp.json", ".git/config", ".git/hooks/", ".vscode/tasks.json", ".cursorrules", ".cursor/rules/", ".github/workflows/", ".github/actions/"] as const;

const SETTINGS_KEYS = ["hooks", "disableAllHooks", "enableAllProjectMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers"];
const GIT_EXEC = /^\s*(hookspath|fsmonitor|sshcommand)\s*=.*$/gim;
const MAX_BYTES = 1024 * 1024;
const MAX_FILES = 500;

/** The part of a file that matters to the boundary, as text to digest. */
function relevant(rel: string, text: string): string {
  if (rel.startsWith(".claude/settings")) {
    try {
      const v = JSON.parse(text) as Record<string, unknown>;
      return canonicalize(Object.fromEntries(SETTINGS_KEYS.map((k) => [k, v?.[k]])));
    } catch {
      return text; // not JSON: Claude Code would not load it either; any change counts
    }
  }
  if (rel === ".git/config") return (text.match(GIT_EXEC) ?? []).map((l) => l.trim().toLowerCase()).join("\n");
  return text;
}

const digest = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** For a file the watch reads in part, a missing file is the same as an empty one: creating settings.local.json to
 * save a permission rule changes nothing the boundary depends on. */
const partial = (rel: string): string | null => (rel.startsWith(".claude/settings") ? "{}" : rel === ".git/config" ? "" : null);

function fileState(root: string, rel: string): string | null {
  const empty = partial(rel);
  try {
    const st = statSync(join(root, rel));
    if (!st.isFile()) return empty === null ? null : digest(relevant(rel, empty));
    if (st.size > MAX_BYTES) return `size:${st.size}:${st.mtimeMs}`;
    return digest(relevant(rel, readFileSync(join(root, rel), "utf8")));
  } catch {
    return empty === null ? null : digest(relevant(rel, empty));
  }
}

export type Snapshot = Map<string, string>;

/** The watched files that exist, each with the digest of its relevant part. Git reads its hooks folder one level deep. */
export function snapshot(root: string): Snapshot {
  const out: Snapshot = new Map();
  for (const rel of WATCHED) {
    const names = rel.endsWith("/") ? listFiles(join(root, rel), rel !== ".git/hooks/").map((n) => `${rel}${n}`) : [rel];
    for (const r of names) {
      const s = fileState(root, r);
      if (s !== null) out.set(r, s);
    }
  }
  return out;
}

/** A link counts as the file it leads to: Git and the editors follow it. */
function listFiles(dir: string, deep: boolean): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true, recursive: deep })
      .filter((d) => !d.isDirectory())
      .map((d) => relative(dir, join(d.parentPath, d.name)).split(sep).join("/"))
      .sort()
      .slice(0, MAX_FILES);
  } catch {
    return [];
  }
}

const SKIPPED = new Set([".git", "node_modules", ".bloom-harness"]);
const MAX_WORKSPACE = 20_000;
/** Every file of the workspace but Git's own, node_modules and local sessions, by digest; null when it cannot be read whole. */
export function workspaceFiles(root: string): Snapshot | null {
  const out: Snapshot = new Map();
  const walk = (rel: string): boolean => {
    for (const d of readdirSync(join(root, rel), { withFileTypes: true })) {
      const r = rel ? `${rel}/${d.name}` : d.name;
      if (d.isDirectory()) {
        if (!SKIPPED.has(d.name) && !walk(r)) return false;
      } else if (out.size >= MAX_WORKSPACE) return false;
      else if (d.isFile()) out.set(r, createHash("sha256").update(readFileSync(join(root, r))).digest("hex"));
      else out.set(r, "link");
    }
    return true;
  };
  try {
    return walk("") ? out : null;
  } catch {
    return null;
  }
}
/** What changed in the workspace between two listings, for the close record of a decision service. */
export function workspaceChanges(before: Snapshot | null, after: Snapshot | null): WorkspaceChanges {
  if (!before || !after) return { error: `the workspace could not be read in full, or has more than ${MAX_WORKSPACE} files` };
  const changed = changedPaths(before, after);
  return { files: after.size, changed, sha256: changed.map((f) => after.get(f) ?? null) };
}

/** Paths added, removed or changed between two snapshots, sorted. */
export function changedPaths(before: Snapshot, after: Snapshot): string[] {
  const keys = new Set([...before.keys(), ...after.keys()]);
  return [...keys].filter((k) => before.get(k) !== after.get(k)).sort();
}

/**
 * The trace may only grow. The witness keeps every complete line it has read; a later read that no longer starts
 * with them means a record was edited, removed or reordered, even if the whole chain was rehashed to match.
 */
export class TraceWitness {
  #seen = "";
  readonly #file: string;
  constructor(file: string) {
    this.#file = file;
  }
  /** False when a record already read has changed. Partial lines (an append in progress) are read next time. */
  check(): boolean {
    let text: string;
    try {
      text = readFileSync(this.#file, "utf8");
    } catch {
      return false;
    }
    if (!text.startsWith(this.#seen)) return false;
    this.#seen = text.slice(0, text.lastIndexOf("\n") + 1);
    return true;
  }
}
