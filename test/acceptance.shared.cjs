'use strict';
// The same file and the same vectors (acceptance.vectors.json) run in Bloom Gate, Boundary, Harness and Seal: the four
// read one auditor-signed criteria file the same way, or this fails in the one that drifted.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const AC = require('../src/acceptance.cjs');
const EV = require('../src/evaluation.cjs');

const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'acceptance.vectors.json'), 'utf8'));
const pem = (text) => crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.createHash('sha256').update(text).digest()]), format: 'der', type: 'pkcs8' }).export({ format: 'pem', type: 'pkcs8' });
const signer = AC.signerFromPem(pem(V.sample_auditor_key_text));
const other = AC.signerFromPem(pem(V.sample_other_key_text));
const trust = [signer.public_key];
const AT = '2027-01-10T00:00:00Z';
const file = AC.sealCriteria(V.criteria, signer);
const clone = (x) => JSON.parse(JSON.stringify(x));

test('acceptance: this copy of the shared reader is the one the vectors were made with', () => {
  for (const [name, want] of Object.entries(V.source_sha256)) {
    const text = fs.readFileSync(path.join(__dirname, '..', 'src', name), 'utf8').replace(/\r\n/g, '\n');
    assert.equal(AC.sha256(Buffer.from(text, 'utf8')), want, `src/${name} differs from the other Bloom tools' copy`);
  }
});

test('acceptance: signing gives the recorded digest, signature and file hash, and the file reads back', () => {
  const doc = JSON.parse(file);
  assert.deepEqual([doc.digest, doc.signature, AC.sha256(Buffer.from(file))], [V.digest, V.signature, V.criteria_sha256]);
  const r = AC.readCriteria(Buffer.from(file), trust, AT);
  assert.equal(r.sha256, V.criteria_sha256);
  assert.equal(r.criteria.criteria.length, V.criteria.criteria.length);
});

test('acceptance: an edited, re-signed, expired or unsigned criteria file is refused', () => {
  const read = (text, keys = trust, now = AT) => AC.readCriteria(Buffer.from(text), keys, now);
  const edited = file.replace('"value": "PROVEN"', '"value": "UNPROVEN"');
  assert.notEqual(edited, file);
  assert.throws(() => read(edited), /does not match its digest: it was edited after it was signed/);
  assert.throws(() => read(AC.sealCriteria(V.criteria, other)), /signed by a key that is not trusted here/);
  assert.throws(() => read(file, []), /not trusted here|no auditor key/);
  assert.throws(() => read(file, trust, V.criteria.expires_at), /expired at/);
  assert.doesNotThrow(() => read(file, trust, null), 'past evidence is checked against its own times');
  assert.throws(() => read(JSON.stringify(V.criteria)), /signer key or the digest is missing/);
  assert.throws(() => read('{'), /not JSON/);
  const doc = JSON.parse(file);
  assert.throws(() => read(JSON.stringify({ ...doc, signature: `${doc.signature.slice(0, -2)}AA` })), /signature does not verify/);
});

test('acceptance: a criterion that could be misread is refused when it is signed, and names its field', () => {
  assert.deepEqual(AC.criteriaProblems(V.criteria), []);
  for (const { why, set, want } of V.refused) {
    const c = clone(V.criteria);
    let at = c;
    for (const k of set.path.slice(0, -1)) at = at[k];
    if (set.value === undefined) delete at[set.path.at(-1)];
    else at[set.path.at(-1)] = set.value;
    const p = AC.criteriaProblems(c);
    assert.ok(p.some((x) => x.includes(want)), `${why}: wanted "${want}", got ${JSON.stringify(p)}`);
    assert.throws(() => AC.sealCriteria(c, signer), AC.AcceptanceError, why);
  }
});

test('acceptance: times are compared as times, with or without milliseconds', () => {
  assert.ok(AC.before('2027-01-05T09:00:00Z', '2027-01-05T09:00:00.500Z'));
  assert.ok(!AC.before('2027-01-05T09:00:00.500Z', '2027-01-05T09:00:00Z'));
  assert.equal(AC.isTime('2027-13-05T09:00:00Z'), false);
});

test('acceptance: criteria dated later than now are refused; an offline check of past evidence skips both dates', () => {
  const bytes = Buffer.from(file);
  assert.throws(() => AC.readCriteria(bytes, trust, '2020-01-01T00:00:00Z'), /not valid before/);
  assert.throws(() => AC.readCriteria(bytes, trust, '2099-01-01T00:00:00Z'), /expired/);
  assert.ok(AC.readCriteria(bytes, trust, null).criteria);
});

test('evaluation: only a met threshold is PASS; nothing observed is NOT_EVALUATED; an unvalidated judge is NOT_VALIDATED', () => {
  for (const { check, threshold, observed, validated, want } of V.results)
    assert.equal(EV.resultOf({ check, threshold }, observed, validated), want, JSON.stringify({ check, threshold, observed, validated }));
});

test('evaluation: a result edited, re-signed by another key, or not what the evidence gives is refused', () => {
  const pack = fs.mkdtempSync(path.join(os.tmpdir(), 'bloom-acceptance-'));
  const proof = path.join(pack, 'evidence', 'gate', 'attestation.json');
  fs.mkdirSync(path.dirname(proof), { recursive: true });
  fs.writeFileSync(proof, '{}\n');
  const { criteria, sha256 } = AC.readCriteria(Buffer.from(file), trust, AT);
  const set = (verdict) => ({
    dir: path.join(pack, 'results'), criteria, criteria_sha256: sha256, tool: 'gate', version: '0', evidence: [{ file: proof, signer: other.public_key }],
    subject: { tree: 'a'.repeat(40) }, facts: (c) => ({ observed: c.check === 'gate.verdict' ? verdict : null }),
  });
  const made = EV.writeResults(set('UNPROVEN'), other, AT);
  assert.deepEqual(made.map((r) => [r.criterion_id, r.result]), V.criteria.criteria.filter((c) => c.check.startsWith('gate.')).map((c) => [c.id, c.check === 'gate.verdict' ? 'FAIL' : 'NOT_EVALUATED']));
  assert.equal(made[0].evidence[0].path, 'evidence/gate/attestation.json');
  const check = (v = 'UNPROVEN', keys = [other.public_key]) => EV.checkResults(set(v), keys);
  assert.deepEqual(check(), []);
  assert.match(check('PROVEN').join(), /states "UNPROVEN", the evidence gives "PROVEN".*states FAIL, the evidence gives PASS/);
  assert.match(check('UNPROVEN', [signer.public_key]).join(), /not trusted here/);
  const at = EV.resultFile(path.join(pack, 'results'), made[0].criterion_id);
  const text = fs.readFileSync(at, 'utf8');
  fs.writeFileSync(at, text.replace('"result": "FAIL"', '"result": "PASS"'));
  assert.match(check().join(), /edited after it was signed/);
  const { digest: _d, signature: _s, signer: _k, ...body } = JSON.parse(text);
  fs.writeFileSync(at, JSON.stringify(AC.sealDoc(EV.RESULT_DOMAIN, { ...body, result: 'PASS' }, other)));
  assert.match(check().join(), /states PASS, the evidence gives FAIL/, 'even the right key cannot sign a wrong result');
  fs.writeFileSync(at, text);
  fs.writeFileSync(proof, '{ }\n');
  assert.match(check().join(), /the evidence it names is not the evidence here/, 'one changed byte of evidence');
  fs.rmSync(at);
  assert.match(check().join(), /missing or is not JSON/);
  assert.throws(() => EV.writeResults({ ...set('PROVEN'), dir: path.join(pack, 'evidence', 'gate', 'results', 'deep') }, other), /--results must be a folder beside the evidence/);
  fs.rmSync(pack, { recursive: true, force: true });
});
