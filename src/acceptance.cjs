'use strict';
// bloom-acceptance/1: the acceptance criteria an auditor defines in advance and signs, kept out of the untrusted
// generator's reach. This file and evaluation.cjs are byte-identical in Bloom Gate, Boundary, Harness and Seal (their
// tests pin the same hash), so the four read one criteria file the same way. Plain code: no dependency, no network,
// no expression language. A criterion names one check from CHECKS; nothing in the file can run code.
//
// Bound by SHA-256: criteria_sha256 is the hash of the file's bytes, the number `sha256sum acceptance-criteria.json`
// prints. Every signed proof made under the criteria carries it.
const crypto = require('node:crypto');

const CRITERIA_SCHEMA = 'bloom-acceptance/1';
const CRITERIA_DOMAIN = 'BLOOM-ACCEPTANCE-v1';
const GATES = {
  G0: 'Scope and Risk', G1: 'Contract Approval', G2: 'Generation Admission', G3: 'Build and Static Assurance',
  G4: 'Contract and System Validation', G5: 'Release Authorization', G6: 'Replacement', G7: 'Runtime Assurance', G8: 'Retirement',
};
const SERVICES = { 1: 'Independent AI Assessment', 2: 'AI Release Assurance', 3: 'AI Runtime Assurance' };
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const CAPS = ['read', 'write', 'egress', 'exec', 'secrets', 'spend', 'untrusted_input'];

// Every check: what it observes, and the parameters it takes. The part before the dot is the tool that evaluates it.
const CHECKS = {
  'boundary.gate_result': { observes: 'the strict posture gate result: PASS, BLOCKED, or NOT_STRICT when the proof was not made with --strict' },
  'boundary.findings_at_or_above': { observes: 'unapproved findings at or above params.severity', params: { severity: SEVERITIES } },
  'boundary.tools_with_capability': { observes: 'agent-callable tools, not denied, that have params.capability', params: { capability: CAPS } },
  'boundary.unapproved_drift': { observes: 'unapproved drift findings against the signed lock', needs: 'a proof made against a lock (--baseline)' },
  'boundary.unapproved_autorun': { observes: 'hooks and auto-run files whose path and sha256 the criteria do not approve' },
  'gate.verdict': { observes: 'the attestation verdict: PROVEN or UNPROVEN' },
  'gate.reason_count': { observes: 'times params.code is a reason for UNPROVEN', params: { code: null } },
  'gate.tests_against_base': { observes: 'passing tests in the clean run minus passing tests at the base', needs: 'a base run (--counts on)' },
  'gate.protected_paths_changed': { observes: 'protected files changed, added or deleted that the criteria do not approve' },
  'gate.accepted_findings': { observes: 'the finding codes accepted by name (--accept)' },
  'harness.verdict': { observes: 'the session verdict: PASS, BLOCKED, HALTED, TAMPERED or INCOMPLETE' },
  'harness.blocked_calls': { observes: 'calls blocked with params.code, or blocked at all when it is ANY', params: { code: null } },
  'harness.usage': { observes: 'use of params.budget', params: { budget: ['calls', 'cost', 'wall_ms'] } },
  'harness.decision_point': { observes: 'where decisions were made: service (outside the agent container) or local (the agent\'s own OS user)' },
  'harness.config_drift': { observes: 'Boundary checks during the session that did not pass', needs: 'a session started with a Boundary lock' },
  'harness.unexplained_changes': { observes: 'workspace files that changed with no allowed call to explain them', needs: 'a decision service session' },
  'seal.verdict': { observes: 'the receipt verdict: SEALED or REVIEW' },
  'record.scope_stated': { observes: 'whether scope and risk tier are stated in the criteria' },
  'record.approvals': { observes: 'approval records for params.gate that name these criteria and this tree', params: { gate: Object.keys(GATES) } },
  'record.evidence_outside_role': { observes: 'evidence files signed by a key without the role params.role', params: { role: ['controls', 'auditor'] } },
  'record.subject_trees': { observes: 'different target trees named by the release evidence' },
  'record.release_outside_session': { observes: 'files the release changes whose content is not what the session left in the workspace', needs: 'an attestation and a decision service session' },
};
const OPS = {
  eq: (a, b) => canonical(a) === canonical(b),
  lte: (a, b) => typeof a === 'number' && a <= b,
  gte: (a, b) => typeof a === 'number' && a >= b,
  in: (a, b) => Array.isArray(b) && b.includes(a),
  subset_of: (a, b) => Array.isArray(a) && Array.isArray(b) && a.every((x) => b.includes(x)),
};

class AcceptanceError extends Error {
  constructor(problems) {
    const list = Array.isArray(problems) ? problems : [problems];
    super(list.join('; '));
    this.problems = list;
  }
}

function canonical(v) {
  if (Array.isArray(v)) return `[${v.map((x) => canonical(x === undefined ? null : x)).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const H64 = /^[0-9a-f]{64}$/;
const KEY = /^[A-Za-z0-9_-]{43}$/;
const TREE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const isTime = (v) => ISO.test(String(v)) && !Number.isNaN(Date.parse(v));
// a is before b, as times: two UTC times written with and without milliseconds do not compare as text.
const before = (a, b) => Date.parse(a) < Date.parse(b);
const obj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v) => typeof v === 'string' && v.trim().length > 0;

// ---------- signed objects: Ed25519 over DOMAIN + "\n" + sha256(canonical JSON without digest and signature) ----------

const publicOf = (key) => crypto.createPublicKey(key).export({ format: 'jwk' }).x;
function signerFromPem(pem) {
  let key;
  try {
    key = crypto.createPrivateKey(pem);
  } catch {
    throw new AcceptanceError('the key file is not a PEM private key');
  }
  if (key.asymmetricKeyType !== 'ed25519') throw new AcceptanceError('the signing key must be Ed25519');
  return { public_key: publicOf(key), sign: (m) => crypto.sign(null, m, key).toString('base64url') };
}
function signedMessage(domain, digest) {
  return Buffer.from(`${domain}\n${digest}`, 'utf8');
}
function digestOf(doc) {
  const { digest, signature, ...body } = doc;
  return sha256(canonical(body));
}
function sealDoc(domain, body, signer) {
  const doc = JSON.parse(JSON.stringify({ ...body, signer: { public_key: signer.public_key } }));
  const digest = digestOf(doc);
  return { ...doc, digest, signature: signer.sign(signedMessage(domain, digest)) };
}
// The problems with a signed object: its schema, digest, signature, and (when keys are given) its signer.
function docProblems(domain, schema, doc, trust) {
  if (!obj(doc)) return ['not a JSON object'];
  if (doc.schema !== schema) return [`the schema is not ${schema}`];
  const signer = obj(doc.signer) ? doc.signer.public_key : null;
  if (!KEY.test(String(signer)) || !H64.test(String(doc.digest))) return ['the signer key or the digest is missing or malformed'];
  if (digestOf(doc) !== doc.digest) return ['the content does not match its digest: it was edited after it was signed'];
  let ok = false;
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: signer }, format: 'jwk' });
    const sig = Buffer.from(String(doc.signature), 'base64url');
    ok = sig.toString('base64url') === doc.signature && crypto.verify(null, signedMessage(domain, doc.digest), key, sig);
  } catch {}
  if (!ok) return ['the signature does not verify under its signer key'];
  if (trust && !trust.includes(signer)) return ['it is signed by a key that is not trusted here'];
  return [];
}

// ---------- the criteria file ----------

function thresholdProblem(t) {
  if (!obj(t) || !Object.hasOwn(OPS, String(t.op)) || t.value === undefined) return `threshold: { "op": one of ${Object.keys(OPS).join(', ')}, "value": ... }`;
  if ((t.op === 'lte' || t.op === 'gte') && typeof t.value !== 'number') return `threshold: ${t.op} takes a number`;
  if ((t.op === 'in' || t.op === 'subset_of') && !Array.isArray(t.value)) return `threshold: ${t.op} takes a list`;
  return null;
}

// Every problem with an unsigned criteria body, each with its path. An unknown field is an error: a typo must not
// silently loosen a criterion.
function criteriaProblems(c) {
  if (!obj(c)) return ['$: expected a JSON object'];
  const p = [];
  const need = (ok, what) => ok || p.push(what);
  const only = (o, path, keys) => { for (const k of Object.keys(o)) if (!keys.includes(k)) p.push(`${path}.${k}: unknown field`); };
  only(c, '$', ['schema', 'criteria_id', 'version', 'created_at', 'expires_at', 'scope', 'risk_tier', 'contracts', 'approved_configs', 'criteria', 'approvals_required', 'overrides', 'signer', 'digest', 'signature']);
  need(c.schema === CRITERIA_SCHEMA, `$.schema: expected "${CRITERIA_SCHEMA}"`);
  need(str(c.criteria_id), '$.criteria_id: a name for these criteria');
  need(Number.isInteger(c.version) && c.version > 0, '$.version: a whole number, 1 or more');
  need(isTime(c.created_at), '$.created_at: a UTC time such as 2027-01-05T09:00:00Z');
  need(isTime(c.expires_at) && before(c.created_at, c.expires_at), '$.expires_at: a UTC time after created_at');
  if (obj(c.scope)) only(c.scope, '$.scope', ['system', 'repo', 'statement', 'out_of_scope']);
  need(obj(c.scope) && str(c.scope.system) && str(c.scope.repo) && str(c.scope.statement), '$.scope: system, repo and statement');
  need(str(c.risk_tier), '$.risk_tier: your own tier, as text');
  const list = (v, path, each) => (Array.isArray(v) ? v.forEach((x, i) => (obj(x) ? each(x, `${path}[${i}]`) : p.push(`${path}[${i}]: expected an object`))) : p.push(`${path}: expected a list`));
  list(c.contracts, '$.contracts', (x, at) => {
    only(x, at, ['id', 'title', 'path', 'sha256']);
    need(str(x.id) && str(x.title) && str(x.path) && H64.test(String(x.sha256)), `${at}: id, title, path and sha256`);
  });
  list(c.approved_configs, '$.approved_configs', (x, at) => {
    only(x, at, ['path', 'sha256', 'reason']);
    need(str(x.path) && !/^[/\\]|\\|(^|\/)\.\.(\/|$)|^[A-Za-z]:/.test(x.path) && H64.test(String(x.sha256)) && str(x.reason), `${at}: path (inside the repository, with /), sha256 and reason`);
  });
  const ids = new Set();
  list(c.criteria, '$.criteria', (x, at) => {
    only(x, at, ['id', 'gate', 'service', 'statement', 'check', 'params', 'threshold', 'severity']);
    need(/^[A-Za-z0-9._-]{1,64}$/.test(String(x.id)) && !String(x.id).startsWith('.'), `${at}.id: letters, digits, dot, dash and underscore`);
    if (ids.has(String(x.id).toLowerCase())) p.push(`${at}.id: used twice`);
    ids.add(String(x.id).toLowerCase());
    need(Object.hasOwn(GATES, String(x.gate)), `${at}.gate: G0 to G8`);
    need(Object.hasOwn(SERVICES, String(x.service)), `${at}.service: 1, 2 or 3`);
    need(str(x.statement), `${at}.statement: the criterion in words`);
    need(['blocking', 'advisory'].includes(x.severity), `${at}.severity: blocking or advisory`);
    const spec = Object.hasOwn(CHECKS, String(x.check)) ? CHECKS[x.check] : null;
    if (!spec) p.push(`${at}.check: "${String(x.check)}" is not one of ${Object.keys(CHECKS).join(', ')}`);
    else {
      const given = x.params === undefined ? {} : x.params;
      const want = spec.params || {};
      if (!obj(given)) p.push(`${at}.params: expected an object`);
      else {
        only(given, `${at}.params`, Object.keys(want));
        for (const [k, allowed] of Object.entries(want)) need(str(given[k]) && (!allowed || allowed.includes(given[k])), `${at}.params.${k}: ${allowed ? `one of ${allowed.join(', ')}` : 'a finding or block code'}`);
      }
    }
    const t = thresholdProblem(x.threshold);
    if (t) p.push(`${at}.${t}`);
  });
  if (Array.isArray(c.criteria) && !c.criteria.length) p.push('$.criteria: at least one criterion');
  list(c.approvals_required, '$.approvals_required', (x, at) => {
    only(x, at, ['gate', 'role']);
    need(Object.hasOwn(GATES, String(x.gate)) && ['auditor', 'override-approver'].includes(x.role), `${at}: gate (G0 to G8) and role (auditor or override-approver)`);
  });
  if (obj(c.overrides)) only(c.overrides, '$.overrides', ['allowed', 'max_hours']);
  need(obj(c.overrides) && typeof c.overrides.allowed === 'boolean' && Number.isInteger(c.overrides.max_hours) && c.overrides.max_hours >= 0, '$.overrides: allowed (true or false) and max_hours (a whole number)');
  return p;
}

function sealCriteria(body, signer) {
  const { signer: _s, digest: _d, signature: _g, ...clean } = body;
  const p = criteriaProblems(clean);
  if (p.length) throw new AcceptanceError(p);
  return `${JSON.stringify(sealDoc(CRITERIA_DOMAIN, clean, signer), null, 2)}\n`;
}

// The criteria, checked before anything uses them: shape, digest, signature, pinned auditor key, and dates at `now`
// (null skips the dates: an offline check of past evidence compares with the evidence's own times instead).
function readCriteria(bytes, trust, now = new Date().toISOString()) {
  let doc;
  try {
    doc = JSON.parse(Buffer.from(bytes).toString('utf8').replace(/^\uFEFF/, ''));
  } catch {
    throw new AcceptanceError('the criteria file is not JSON');
  }
  const p = docProblems(CRITERIA_DOMAIN, CRITERIA_SCHEMA, doc, trust);
  if (!trust || !trust.length) p.push('no auditor key was given to check it against (--criteria-trust)');
  if (!p.length) p.push(...criteriaProblems(doc));
  if (!p.length && now !== null && !before(now, doc.expires_at)) p.push(`the criteria expired at ${doc.expires_at}`);
  if (!p.length && now !== null && before(now, doc.created_at)) p.push(`the criteria are not valid before ${doc.created_at}: they must exist before the work they judge`);
  if (p.length) throw new AcceptanceError(p.map((x) => `the criteria were refused: ${x}`));
  return { criteria: doc, sha256: sha256(Buffer.from(bytes)) };
}

const approvedConfig = (criteria, path, hash) => criteria.approved_configs.find((a) => a.path === path && a.sha256 === hash) || null;
const criteriaFor = (criteria, tool) => criteria.criteria.filter((c) => c.check.startsWith(`${tool}.`));

module.exports = {
  CRITERIA_SCHEMA, CRITERIA_DOMAIN, GATES, SERVICES, SEVERITIES, CHECKS, OPS, H64, KEY, TREE, isTime, before,
  AcceptanceError, canonical, sha256, signerFromPem, signedMessage, digestOf, sealDoc, docProblems,
  criteriaProblems, sealCriteria, readCriteria, approvedConfig, criteriaFor,
};
