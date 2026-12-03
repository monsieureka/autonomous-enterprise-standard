'use strict';
// Offline: runs the shared vectors (test/vectors/countersignatures-v2.1.json) through the Node reference implementation.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const cs = require('../lib/countersign');

const VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', 'countersignatures-v2.1.json'), 'utf8'));

test('vector file is the deterministic output of the generator', () => {
  const r = spawnSync('node', [path.join(__dirname, '..', 'scripts', 'build-countersignature-vectors.js'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

for (const c of VECTORS.cases) {
  test(`vector: ${c.name}`, () => {
    assert.deepEqual(cs.evaluateTrustPolicy(c.envelope, c.policy, { now: new Date(c.now) }), c.expected);
  });
}

test('every case has a unique name and the suite covers PASS and FAIL', () => {
  const names = VECTORS.cases.map((c) => c.name);
  assert.equal(new Set(names).size, names.length);
  assert.ok(VECTORS.cases.some((c) => c.expected.verification === 'PASS'));
  assert.ok(VECTORS.cases.some((c) => c.expected.verification === 'FAIL'));
});

test('more than MAX_COUNTERSIGNATURES entries: the surplus is ignored and reported', () => {
  const ok = VECTORS.cases.find((c) => c.name === 'valid_one_of_one');
  const filler = Array.from({ length: cs.MAX_COUNTERSIGNATURES }, (_, i) => ({ alg: 'Ed25519', kid: `x${i}`, value: 'A'.repeat(86) }));
  const env = { ...ok.envelope, countersignatures: [...ok.envelope.countersignatures, ...filler] };
  const r = cs.evaluateTrustPolicy(env, ok.policy, { now: new Date(ok.now) });
  assert.equal(r.verification, 'PASS');
  assert.ok(r.countersignatures.invalid.some((i) => i.reason === 'over_limit_ignored'));
});

test('a v2 verifier ignores countersignatures: the signed digest is unchanged by adding them', () => {
  const lib = require('../lib/verify');
  const ok = VECTORS.cases.find((c) => c.name === 'valid_two_countersignatures');
  const { countersignatures, ...bare } = ok.envelope;
  assert.equal(countersignatures.length, 2);
  assert.equal(crypto.createHash('sha256').update(lib.canonicalJson(ok.envelope.payload)).digest('hex'), ok.envelope.digest);
  return lib.verifyEnvelope(ok.envelope, { pinnedKeys: [{ kid: 'vec-issuer-1', x: VECTORS.keys['vec-issuer-1'].x }] })
    .then(async (withCs) => {
      const without = await lib.verifyEnvelope(bare, { pinnedKeys: [{ kid: 'vec-issuer-1', x: VECTORS.keys['vec-issuer-1'].x }] });
      assert.equal(withCs.valid, true);
      assert.equal(without.valid, true);
    });
});

test('evaluateTrustPolicy never throws on garbage', () => {
  for (const env of [null, undefined, 1, 'x', [], {}, { signature: 5 }]) {
    for (const pol of [null, {}, VECTORS.cases[0].policy]) {
      const r = cs.evaluateTrustPolicy(env, pol, { now: new Date(VECTORS.cases[0].now) });
      assert.equal(r.verification, 'FAIL');
      assert.equal(r.policy, 'NON_COMPLIANT');
    }
  }
});

test('policy windows must be ISO-8601 UTC', () => {
  const pol = JSON.parse(JSON.stringify(VECTORS.cases[0].policy));
  pol.keys[0].notAfter = 'tomorrow';
  assert.deepEqual(cs.parseTrustPolicy(pol), { valid: false, reason: 'invalid_policy_window' });
});
