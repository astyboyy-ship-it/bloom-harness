import { appendFile } from "node:fs/promises";
import type { Receipt } from "./receipts.ts";

/**
 * Where receipts go. Append-only, and it must either store a receipt or throw: the harness runs a tool only after
 * its AUTHORIZATION is stored, and halts the run (EVIDENCE_LOST) the moment a receipt cannot be stored.
 */
export interface Sink {
  append(r: Receipt): Promise<void> | void;
}

export class MemorySink implements Sink {
  readonly receipts: Receipt[] = [];
  append(r: Receipt): void {
    this.receipts.push(structuredClone(r));
  }
}

/** One receipt per line, appended as JSON. The file is the run's evidence: `bloom-harness verify` reads it back. */
export class JsonlSink implements Sink {
  readonly path: string;
  constructor(path: string) {
    this.path = path;
  }
  async append(r: Receipt): Promise<void> {
    await appendFile(this.path, `${JSON.stringify(r)}\n`, "utf8");
  }
}

/** Parses JSON Lines; every bad line is reported with its number, and blank lines are skipped. */
export function parseJsonl(text: string): { values: unknown[]; problems: string[] } {
  const values: unknown[] = [];
  const problems: string[] = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    try {
      values.push(JSON.parse(line));
    } catch (e) {
      problems.push(`line ${i + 1}: not valid JSON (${(e as Error).message})`);
    }
  });
  return { values, problems };
}
