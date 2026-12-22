'use strict';
// bloom-evaluation-result/1: the EvaluationResult a protected tool signs for each acceptance criterion it owns, and
// the check that a result is what the evidence gives. Byte-identical in Bloom Gate, Boundary, Harness and Seal, like
// acceptance.cjs beside it.
const fs = require('node:fs');
const path = require('node:path');
const { OPS, AcceptanceError, canonical, sha256, sealDoc, docProblems, criteriaFor } = require('./acceptance.cjs');

const RESULT_SCHEMA = 'bloom-evaluation-result/1';
const RESULT_DOMAIN = 'BLOOM-EVALUATION-RESULT-v1';
const RESULTS = ['PASS', 'FAIL', 'NOT_EVALUATED', 'NOT_VALIDATED', 'OVERRIDDEN'];

// The one rule: null (nothing to observe) is NOT_EVALUATED, a Seal judgment is NOT_VALIDATED unless the caller shows
// the judge passed its validation, and otherwise the threshold decides. Only PASS is a pass.
function resultOf(criterion, observed, validated) {
  if (observed === null || observed === undefined) return 'NOT_EVALUATED';
  if (criterion.check.startsWith('seal.') && validated !== true) return 'NOT_VALIDATED';
  return OPS[criterion.threshold.op](observed, criterion.threshold.value) ? 'PASS' : 'FAIL';
}

// o: { criterion, criteria_sha256, observed, detail?, validated?, evidence: [{ path, sha256, signer }], subject, evaluator }
function evaluationResult(o, signer, now = new Date().toISOString()) {
  const c = o.criterion;
  const observed = o.observed === undefined ? null : o.observed;
  return sealDoc(RESULT_DOMAIN, {
    schema: RESULT_SCHEMA,
    criterion_id: c.id,
    criteria_sha256: o.criteria_sha256,
    gate: c.gate,
    service: c.service,
    check: c.check,
    params: c.params || {},
    threshold: c.threshold,
    severity: c.severity,
    observed,
    result: resultOf(c, observed, o.validated),
    ...(o.detail && { detail: o.detail }),
    evidence: o.evidence,
    subject: o.subject,
    evaluator: o.evaluator,
    evaluated_at: now,
  }, signer);
}

// Whether a result is what the evidence gives: `expected` is the same facts worked out again by the tool that owns
// the check. Times and the signer are not compared; everything a reader relies on is.
function resultProblems(doc, criteria, criteriaSha, expected, trust) {
  const p = docProblems(RESULT_DOMAIN, RESULT_SCHEMA, doc, trust);
  if (p.length) return p;
  const c = criteria.criteria.find((x) => x.id === doc.criterion_id);
  if (!c) return [`the criteria have no criterion ${doc.criterion_id}`];
  if (doc.criteria_sha256 !== criteriaSha) p.push('it was made under another version of the criteria');
  for (const k of ['gate', 'service', 'check', 'threshold', 'severity']) if (canonical(doc[k]) !== canonical(c[k])) p.push(`its ${k} is not the one in the criteria`);
  if (canonical(doc.params) !== canonical(c.params || {})) p.push('its params are not the ones in the criteria');
  if (!RESULTS.includes(doc.result)) p.push('its result is not a known value');
  if (expected) {
    const observed = expected.observed === undefined ? null : expected.observed;
    const want = resultOf(c, observed, expected.validated);
    if (canonical(doc.observed) !== canonical(observed)) p.push(`it states ${canonical(doc.observed)}, the evidence gives ${canonical(observed)}`);
    if (doc.result !== want) p.push(`it states ${doc.result}, the evidence gives ${want}`);
    if (canonical(doc.evidence) !== canonical(expected.evidence)) p.push('the evidence it names is not the evidence here');
    if (canonical(doc.subject) !== canonical(expected.subject)) p.push('its subject is not the one the evidence names');
  }
  return p;
}

// ---------- results on disk: <results folder>/<criterion id>.json, one signed file per criterion ----------
//
// o: { dir, criteria, criteria_sha256, tool, version, evidence: [{ file, signer }], subject, facts(criterion) }, where
// facts gives { observed, detail?, validated? } from the tool's own signed proof. Evidence is named relative to the
// folder that holds the results folder, so a pack can be moved and still says what each result was read from.

// One spelling per place: links followed, Windows short names expanded, also for a folder that is not there yet.
function real(p) {
  try {
    return fs.realpathSync.native(p);
  } catch {
    const up = path.dirname(p);
    return up === p ? p : path.join(real(up), path.basename(p));
  }
}
function evidenceRefs(o) {
  const pack = real(path.dirname(path.resolve(o.dir)));
  return o.evidence.map(({ file, signer }) => {
    const rel = path.relative(pack, real(path.resolve(file)));
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) throw new AcceptanceError('--results must be a folder beside the evidence: <pack>/results, with the evidence elsewhere under <pack>');
    return { path: rel.split(path.sep).join('/'), sha256: sha256(fs.readFileSync(file)), signer };
  });
}
const resultFile = (dir, id) => path.join(dir, `${id}.json`);

function writeResults(o, signer, now) {
  const evidence = evidenceRefs(o);
  fs.mkdirSync(o.dir, { recursive: true });
  return criteriaFor(o.criteria, o.tool).map((criterion) => {
    const doc = evaluationResult({ criterion, criteria_sha256: o.criteria_sha256, ...o.facts(criterion), evidence, subject: o.subject, evaluator: { tool: `bloom-${o.tool}`, version: o.version } }, signer, now);
    fs.writeFileSync(resultFile(o.dir, criterion.id), `${JSON.stringify(doc, null, 2)}\n`);
    return doc;
  });
}

// Reads the results back and works each one out again from the proof. Problems name the criterion.
function checkResults(o, trust) {
  const evidence = evidenceRefs(o);
  return criteriaFor(o.criteria, o.tool).flatMap((criterion) => {
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(resultFile(o.dir, criterion.id), 'utf8'));
    } catch {
      return [`${criterion.id}: its EvaluationResult is missing or is not JSON`];
    }
    return resultProblems(doc, o.criteria, o.criteria_sha256, { ...o.facts(criterion), evidence, subject: o.subject }, trust).map((x) => `${criterion.id}: ${x}`);
  });
}
const resultLine = (r) => `  ${r.gate} ${r.criterion_id}: ${r.result} (${r.check} observed ${canonical(r.observed)}, threshold ${r.threshold.op} ${canonical(r.threshold.value)}, ${r.severity})`;

module.exports = { RESULT_SCHEMA, RESULT_DOMAIN, RESULTS, resultOf, evaluationResult, resultProblems, resultFile, writeResults, checkResults, resultLine };
