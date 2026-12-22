/** Types of evaluation.cjs, for the TypeScript tools. The .cjs file itself is byte-identical in every Bloom tool. */
import type { Criteria, Criterion, Gate, Signer, Threshold } from "./acceptance.cjs";
export type EvidenceRef = { path: string; sha256: string; signer: string };
export type Subject = { tree: string | null };
export type Facts = { observed: unknown; detail?: string; validated?: boolean; evidence: EvidenceRef[]; subject: Subject };
export type EvaluationResult = {
  schema: string; criterion_id: string; criteria_sha256: string; gate: Gate; service: number; check: string; params: Record<string, string>;
  threshold: Threshold; severity: string; observed: unknown; result: "PASS" | "FAIL" | "NOT_EVALUATED" | "NOT_VALIDATED" | "OVERRIDDEN"; detail?: string;
  evidence: EvidenceRef[]; subject: Subject; evaluator: { tool: string; version: string }; evaluated_at: string;
  signer: { public_key: string }; digest: string; signature: string;
};
export type ResultSet = { dir: string; criteria: Criteria; criteria_sha256: string; tool: string; version: string; evidence: { file: string; signer: string }[]; subject: Subject; facts(c: Criterion): { observed: unknown; detail?: string; validated?: boolean } };
export const RESULT_SCHEMA: string;
export const RESULT_DOMAIN: string;
export const RESULTS: string[];
export function resultOf(criterion: Criterion, observed: unknown, validated?: boolean): EvaluationResult["result"];
export function evaluationResult(o: Facts & { criterion: Criterion; criteria_sha256: string; evaluator: { tool: string; version: string } }, signer: Signer, now?: string): EvaluationResult;
export function resultProblems(doc: unknown, criteria: Criteria, criteriaSha: string, expected: Facts | null, trust?: string[] | null): string[];
export function resultFile(dir: string, id: string): string;
export function writeResults(o: ResultSet, signer: Signer, now?: string): EvaluationResult[];
export function checkResults(o: ResultSet, trust: string[] | null): string[];
export function resultLine(r: EvaluationResult): string;
