#!/usr/bin/env node
'use strict';
/**
 * Deterministic generator of test/vectors/countersignatures-v2.1.json (Ed25519 is deterministic: same bytes every run).
 * The seeds below are TEST-ONLY keys published on purpose; never trust them outside these vectors.
 *   node scripts/build-countersignature-vectors.js           write the file
 *   node scripts/build-countersignature-vectors.js --check   exit 1 if the committed file differs
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { canonicalJson } = require('../lib/verify');
const cs = require('../lib/countersign');

const OUT = path.join(__dirname, '..', 'test', 'vectors', 'countersignatures-v2.1.json');
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SEEDS = {
  'vec-issuer-1': '01'.repeat(32), 'vec-auditor-1': '02'.repeat(32), 'vec-notary-1': '03'.repeat(32),
  'vec-revoked-1': '04'.repeat(32), 'vec-stranger-1': '05'.repeat(32), 'vec-issuer-only-1': '06'.repeat(32),
};
const K = {};
for (const [kid, seedHex] of Object.entries(SEEDS)) {
  const privateKey = crypto.createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(seedHex, 'hex')]), format: 'der', type: 'pkcs8' });
  K[kid] = { kid, privateKey, x: crypto.createPublicKey(privateKey).export({ format: 'jwk' }).x };
}

const NOW = '2026-12-04T00:00:00.000Z';
const payload = { protocol: 'proof-vc-v2', domain: 'example.com', tier: 'snapshot', score: 92, certified: true, auditedAt: '2026-12-03T00:00:00.000Z', expiresAt: '2027-01-03T00:00:00.000Z' };

function primary(p = payload, kid = 'vec-issuer-1') {
  const digest = crypto.createHash('sha256').update(canonicalJson(p)).digest('hex');
  const value = crypto.sign(null, Buffer.from(`proof-vc-v2\n${digest}`), K[kid].privateKey).toString('base64url');
  return { protocol: 'proof-vc-v2', payload: p, digest, signature: { alg: 'Ed25519', kid, value } };
}
const counter = (env, kid) => cs.addCountersignature(env, { kid, privateKey: K[kid].privateKey });
const rawCounter = (kid, message) => ({ alg: 'Ed25519', kid, value: crypto.sign(null, Buffer.from(message), K[kid].privateKey).toString('base64url') });
const withCs = (env, list) => ({ ...env, countersignatures: list });
const entry = (kid, roles, over = {}) => ({ kid, x: K[kid].x, roles, status: 'active', ...over });
const policy = (min, extra = {}, keys) => ({
  protocol: cs.TRUST_POLICY_PROTOCOL, name: 'vector-policy',
  keys: keys || [entry('vec-issuer-1', ['issuer']), entry('vec-auditor-1', ['countersigner']), entry('vec-notary-1', ['countersigner'])],
  requirements: { minCountersignatures: min, ...extra },
});

const base = primary();
const flip = (v) => (v[0] === 'A' ? 'B' : 'A') + v.slice(1);
const D = base.digest;
const cases = [];
const add = (name, description, envelope, pol, expected, now = NOW) => cases.push({ name, description, now, envelope, policy: pol, expected });
const exp = (verification, signature, issuer, pol, reason, c = {}) => ({ verification, signature, issuer, policy: pol, reason, countersignatures: { valid: [], invalid: [], untrusted: [], distinctValid: 0, ...c } });

add('valid_two_countersignatures', 'Issuer + auditor + notary; policy requires 2 distinct countersigners.', counter(counter(base, 'vec-auditor-1'), 'vec-notary-1'), policy(2),
  exp('PASS', 'VALID', 'VERIFIED', 'COMPLIANT', 'ok', { valid: ['vec-auditor-1', 'vec-notary-1'], distinctValid: 2 }));
add('valid_one_of_one', 'One trusted countersignature, policy requires 1.', counter(base, 'vec-auditor-1'), policy(1),
  exp('PASS', 'VALID', 'VERIFIED', 'COMPLIANT', 'ok', { valid: ['vec-auditor-1'], distinctValid: 1 }));
add('legacy_v2_envelope_min_zero', 'A plain v2 envelope (no countersignatures) is compliant under a policy requiring none.', base, policy(0),
  exp('PASS', 'VALID', 'VERIFIED', 'COMPLIANT', 'ok'));
add('no_countersignature_policy_requires_one', 'Valid primary signature, but the policy requires a countersignature.', base, policy(1),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures'));
add('tampered_payload', 'Payload modified after signing: digest no longer matches.', { ...counter(base, 'vec-auditor-1'), payload: { ...payload, score: 100 } }, policy(1),
  exp('FAIL', 'INVALID', 'UNKNOWN', 'NON_COMPLIANT', 'digest_mismatch'));
add('countersignature_with_primary_context', 'Auditor signed the PRIMARY context (proof-vc-v2) instead of the countersignature context: rejected (no cross-context replay).',
  withCs(base, [rawCounter('vec-auditor-1', `proof-vc-v2\n${D}`)]), policy(1),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { invalid: [{ kid: 'vec-auditor-1', reason: 'invalid_signature' }] }));
add('countersignature_bound_to_other_issuer', 'Auditor countersigned the same digest but for another primary kid: cannot be moved onto this envelope.',
  withCs(base, [rawCounter('vec-auditor-1', `${cs.COUNTERSIGNATURE_CONTEXT}\n${D}\nvec-other-issuer`)]), policy(1),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { invalid: [{ kid: 'vec-auditor-1', reason: 'invalid_signature' }] }));
add('untrusted_countersigner', 'Valid countersignature by a key absent from the Trust Policy: not counted.', counter(base, 'vec-stranger-1'), policy(1),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { untrusted: ['vec-stranger-1'] }));
add('revoked_countersigner', 'Countersigner marked revoked in the policy: not counted.', counter(base, 'vec-revoked-1'),
  policy(1, {}, [entry('vec-issuer-1', ['issuer']), entry('vec-revoked-1', ['countersigner'], { status: 'revoked' })]),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { untrusted: ['vec-revoked-1'] }));
add('duplicate_kid_counts_once', 'The same countersigner twice counts once.', counter(counter(base, 'vec-auditor-1'), 'vec-auditor-1'), policy(2),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { valid: ['vec-auditor-1'], invalid: [{ kid: 'vec-auditor-1', reason: 'duplicate_kid' }], distinctValid: 1 }));
add('self_countersignature', 'The issuer countersigning itself never counts.', counter(base, 'vec-issuer-1'),
  policy(1, {}, [entry('vec-issuer-1', ['issuer', 'countersigner'])]),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { invalid: [{ kid: 'vec-issuer-1', reason: 'self_countersignature' }] }));
add('required_countersigner_missing', 'Policy names the notary as mandatory; only the auditor countersigned.', counter(base, 'vec-auditor-1'), policy(1, { requiredCountersignerKids: ['vec-notary-1'] }),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'required_countersigner_missing', { valid: ['vec-auditor-1'], distinctValid: 1 }));
add('junk_countersignature_does_not_break', 'A garbage entry appended by anyone is reported but never invalidates a compliant envelope (countersignatures are unsigned by the issuer).',
  withCs(counter(base, 'vec-auditor-1'), [counter(base, 'vec-auditor-1').countersignatures[0], { alg: 'Ed25519', kid: 'vec-notary-1', value: 'A'.repeat(86) }]), policy(1),
  exp('PASS', 'VALID', 'VERIFIED', 'COMPLIANT', 'ok', { valid: ['vec-auditor-1'], invalid: [{ kid: 'vec-notary-1', reason: 'invalid_signature' }], distinctValid: 1 }));
add('untrusted_issuer', 'Primary signer is not in the Trust Policy.', counter(primary(payload, 'vec-stranger-1'), 'vec-auditor-1'), policy(1),
  exp('FAIL', 'INVALID', 'UNKNOWN', 'NON_COMPLIANT', 'unknown_or_untrusted_issuer'));
add('invalid_primary_signature', 'Trusted issuer but the primary signature bytes are wrong.', { ...counter(base, 'vec-auditor-1'), signature: { ...base.signature, value: flip(base.signature.value) } }, policy(1),
  exp('FAIL', 'INVALID', 'VERIFIED', 'NON_COMPLIANT', 'invalid_signature'));
add('countersigner_key_expired', 'Countersigner key outside its notAfter window at evaluation time.', counter(base, 'vec-auditor-1'),
  policy(1, {}, [entry('vec-issuer-1', ['issuer']), entry('vec-auditor-1', ['countersigner'], { notAfter: '2026-12-01T00:00:00.000Z' })]),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { untrusted: ['vec-auditor-1'] }));
add('countersigner_wrong_role', 'A key trusted only as issuer cannot countersign.', counter(base, 'vec-issuer-only-1'),
  policy(1, {}, [entry('vec-issuer-1', ['issuer']), entry('vec-issuer-only-1', ['issuer'])]),
  exp('FAIL', 'VALID', 'VERIFIED', 'NON_COMPLIANT', 'not_enough_countersignatures', { untrusted: ['vec-issuer-only-1'] }));
add('invalid_policy_negative_minimum', 'A malformed Trust Policy fails closed.', counter(base, 'vec-auditor-1'), { ...policy(1), requirements: { minCountersignatures: -1 } },
  exp('FAIL', 'INVALID', 'UNKNOWN', 'NON_COMPLIANT', 'invalid_policy_requirements'));

// Self-check: the reference implementation must agree with every expected verdict before the file is written.
for (const c of cases) {
  const got = cs.evaluateTrustPolicy(c.envelope, c.policy, { now: new Date(c.now) });
  if (canonicalJson(got) !== canonicalJson(c.expected)) { console.error(`vector ${c.name} disagrees:\n got ${canonicalJson(got)}\n exp ${canonicalJson(c.expected)}`); process.exit(2); }
}

const doc = {
  format: 'proof-vc-countersignature-vectors/1',
  spec: 'serialization-v2.1.md',
  notice: 'TEST-ONLY keys: the seeds are public on purpose so that any implementer can regenerate these vectors. Never trust them elsewhere.',
  keys: Object.fromEntries(Object.entries(K).map(([kid, k]) => [kid, { x: k.x, testOnlySeedHex: SEEDS[kid] }])),
  cases,
};
const text = `${JSON.stringify(doc, null, 2)}\n`;
if (process.argv.includes('--check')) {
  const same = fs.existsSync(OUT) && fs.readFileSync(OUT, 'utf8') === text;
  console.log(same ? 'countersignature vectors up to date' : 'countersignature vectors are STALE: run node scripts/build-countersignature-vectors.js');
  process.exit(same ? 0 : 1);
}
fs.writeFileSync(OUT, text);
console.log(`wrote ${path.relative(process.cwd(), OUT)} (${cases.length} cases, sha256 ${crypto.createHash('sha256').update(text).digest('hex')})`);
