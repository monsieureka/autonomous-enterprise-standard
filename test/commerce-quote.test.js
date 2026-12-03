'use strict';
// Offline: replays the shared vectors (test/vectors/commerce-quote-v1.json) through the Node reference, plus MCP and CLI smoke tests.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const cq = require('../lib/commerce-quote');
const lib = require('../lib/verify');

const ROOT = path.join(__dirname, '..');
const VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', 'commerce-quote-v1.json'), 'utf8'));
const trusted = (c) => c.trustedKids.map((kid) => ({ kid, x: VECTORS.keys[kid].x }));
const run = (c, extra = {}) => cq.verifyCommerceQuote(c.envelope, { ...c.options, keys: trusted(c), now: new Date(c.now), ...extra });

test('vector file is the deterministic output of the generator', () => {
  const r = spawnSync('node', [path.join(ROOT, 'scripts', 'build-commerce-quote-vectors.js'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

for (const c of VECTORS.cases) {
  test(`vector: ${c.name}`, () => assert.deepEqual(run(c), c.expected));
}

test('suite covers ALLOW and DENY with unique names, and the four mandatory attack classes', () => {
  const names = VECTORS.cases.map((c) => c.name);
  assert.equal(new Set(names).size, names.length);
  const reasons = new Set(VECTORS.cases.map((c) => c.expected.reason));
  for (const r of ['ok', 'invalid_label', 'amount_exceeds_budget', 'currency_not_allowed', 'validity_too_long', 'expired', 'invalid_signature']) assert.ok(reasons.has(r), r);
});

test('enums in the vector file are exactly the ones of the implementation', () => {
  assert.deepEqual(VECTORS.enums.currencies, cq.CURRENCIES);
  assert.deepEqual(VECTORS.enums.countries, cq.COUNTRIES);
  assert.deepEqual(VECTORS.enums.billings, cq.BILLINGS);
  assert.equal(VECTORS.signatureContext, cq.SIGNATURE_CONTEXT);
  assert.equal(cq.COUNTRIES.length, 249);
});

test('payment binding matches the documented shape and carries only the digest and the expiry', () => {
  const ok = VECTORS.cases.find((c) => c.name === 'valid_quote');
  const b = cq.buildPaymentBinding(ok.envelope);
  assert.equal(b.x402Header, `X-Proof-Quote-Digest: ${ok.envelope.digest}`);
  assert.deepEqual(b.stripeAcpMetadata, { proof_quote_digest: ok.envelope.digest, proof_quote_valid_until: ok.envelope.payload.validUntil });
  assert.deepEqual(b.googleAp2Evidence, { type: 'proof-commerce-v1', digest: ok.envelope.digest });
});

test('no payment binding is ever returned for a DENY', () => {
  for (const c of VECTORS.cases) {
    const r = run(c);
    assert.equal(r.paymentBindings === null, r.verdict === 'DENY', c.name);
  }
});

test('never throws on arbitrary inputs and always fails closed', () => {
  for (const env of [undefined, null, 0, 'x', [], {}, { format: cq.FORMAT }, { format: cq.FORMAT, payload: 5 }, { format: cq.FORMAT, payload: {}, digest: 1, signature: null }]) {
    for (const opts of [undefined, {}, { keys: 'nope' }, { maxAmountMinorUnits: 'a' }, { now: 'x' }]) {
      const r = cq.verifyCommerceQuote(env, opts);
      assert.equal(r.verdict, 'DENY');
    }
  }
});

test('a signature is bound to its context: re-signing under any other context never verifies', () => {
  const ok = VECTORS.cases.find((c) => c.name === 'valid_quote');
  const seed = Buffer.from(VECTORS.keys['vec-merchant-1'].testOnlySeedHex, 'hex');
  const key = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  for (const ctx of ['proof-vc-v2', 'proof-clearing-v1', 'proof-vc-v2.1/countersignature', 'proof-commerce-v2', 'proof-commerce-v1 ']) {
    const value = crypto.sign(null, Buffer.from(`${ctx}\n${ok.envelope.digest}`), key).toString('base64url');
    const r = run({ ...ok, envelope: { ...ok.envelope, signature: { ...ok.envelope.signature, value } } });
    assert.equal(r.reason, 'invalid_signature', ctx);
  }
});

test('default keys are the pinned PROOF keys: a test-only vector key is not trusted', () => {
  const ok = VECTORS.cases.find((c) => c.name === 'valid_quote');
  const r = cq.verifyCommerceQuote(ok.envelope, { now: new Date(ok.now) });
  assert.equal(r.reason, 'unknown_issuer_key');
  assert.ok(lib.PINNED_KEYS.length > 0);
});

test('keysFromTrustPolicy keeps only active issuer keys inside their window', () => {
  const x = (kid) => VECTORS.keys[kid].x;
  const policy = {
    protocol: 'proof-trust-policy/1',
    keys: [
      { kid: 'vec-merchant-1', x: x('vec-merchant-1'), roles: ['issuer'], status: 'active' },
      { kid: 'vec-stranger-1', x: x('vec-stranger-1'), roles: ['countersigner'], status: 'active' },
    ],
    requirements: { minCountersignatures: 0 },
  };
  assert.deepEqual(cq.keysFromTrustPolicy(policy, new Date(VECTORS.cases[0].now)), { valid: true, keys: [{ kid: 'vec-merchant-1', x: x('vec-merchant-1') }] });
  policy.keys[0].notAfter = '2026-12-01T00:00:00Z';
  assert.deepEqual(cq.keysFromTrustPolicy(policy, new Date(VECTORS.cases[0].now)), { valid: true, keys: [] });
  assert.equal(cq.keysFromTrustPolicy({ protocol: 'nope' }).valid, false);
});

test('the module performs no network access and reads no environment', () => {
  const src = fs.readFileSync(path.join(ROOT, 'lib', 'commerce-quote.js'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  assert.ok(!/require\('node:(https?|net|dns|child_process)'\)|fetch\(|process\.env/.test(src));
});

// ---- MCP smoke test: verify_pre_transaction over stdio JSON-RPC ----
function mcpSession(requests) {
  return new Promise((resolve, reject) => {
    const child = spawn('node', [path.join(ROOT, 'mcp', 'server.js')], { stdio: ['pipe', 'pipe', 'inherit'] });
    const out = [];
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) { out.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); }
      if (out.length === requests.length) { child.kill(); resolve(out); }
    });
    child.on('error', reject);
    setTimeout(() => { child.kill(); reject(new Error('mcp timeout')); }, 15000).unref();
    for (const r of requests) child.stdin.write(`${JSON.stringify(r)}\n`);
  });
}
const call = (id, args) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'verify_pre_transaction', arguments: args } });
const parse = (res) => JSON.parse(res.result.content[0].text);

test('MCP: verify_pre_transaction is listed and answers ALLOW / DENY offline', async () => {
  const ok = VECTORS.cases.find((c) => c.name === 'valid_quote');
  const policy = {
    protocol: 'proof-trust-policy/1',
    keys: [{ kid: 'vec-merchant-1', x: VECTORS.keys['vec-merchant-1'].x, roles: ['issuer'], status: 'active' }],
    requirements: { minCountersignatures: 0 },
  };
  // Policy keys are evaluated at the real clock: the vector quote is long expired, so a live ALLOW needs a fresh quote.
  const seed = Buffer.from(VECTORS.keys['vec-merchant-1'].testOnlySeedHex, 'hex');
  const privateKey = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const t0 = Date.now();
  const iso = (ms) => new Date(ms).toISOString().slice(0, 19) + 'Z';
  const fresh = cq.signQuote({ ...ok.envelope.payload, issuedAt: iso(t0 - 60000), validUntil: iso(t0 + 3600000) }, { kid: 'vec-merchant-1', privateKey });
  const res = await mcpSession([
    { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    call(2, { quote: fresh, maxAmountMinorUnits: 5000, allowedCurrencies: ['EUR'], expectedSku: 'rapport-xray-01', trustPolicy: policy }),
    call(3, { quote: fresh, maxAmountMinorUnits: 100, trustPolicy: policy }),
    call(4, { quote: fresh, maxAmountMinorUnits: 5000 }),
    call(5, { quote: JSON.stringify(fresh), maxAmountMinorUnits: 5000, trustPolicy: policy }),
    call(6, { quote: { ...fresh, payload: { ...fresh.payload, label: '<b>x</b>' } }, maxAmountMinorUnits: 5000, trustPolicy: policy }),
    call(7, { maxAmountMinorUnits: 5000 }),
  ]);
  const tool = res[0].result.tools.find((t) => t.name === 'verify_pre_transaction');
  assert.ok(tool);
  assert.deepEqual(tool.inputSchema.required, ['quote', 'maxAmountMinorUnits']);
  const allow = parse(res[1]);
  assert.equal(allow.allowTransaction, true);
  assert.equal(allow.verdict, 'ALLOW');
  assert.equal(allow.quoteDigest, fresh.digest);
  assert.equal(allow.paymentBindings.x402Header, `X-Proof-Quote-Digest: ${fresh.digest}`);
  assert.equal(allow.keySource, 'trust-policy');
  assert.equal(parse(res[2]).reason, 'amount_exceeds_budget');
  assert.equal(parse(res[2]).allowTransaction, false);
  assert.equal(parse(res[2]).paymentBindings, null);
  assert.equal(parse(res[3]).reason, 'unknown_issuer_key'); // no policy: only the pinned PROOF key is trusted
  assert.equal(parse(res[3]).keySource, 'pinned');
  assert.equal(parse(res[4]).allowTransaction, true); // quote passed as a JSON string
  assert.equal(parse(res[5]).reason, 'invalid_label');
  assert.equal(parse(res[6]).reason, 'invalid_envelope');
});

// ---- CLI --trust-policy: argument validation happens before any network access ----
test('CLI: --trust-policy with a missing, unreadable or invalid file exits 2 before any network call', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-'));
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify({ protocol: 'nope' }));
  const cli = path.join(ROOT, 'bin', 'cli.js');
  assert.equal(spawnSync('node', [cli, 'example.com', '--trust-policy'], { encoding: 'utf8' }).status, 2);
  assert.equal(spawnSync('node', [cli, 'example.com', '--trust-policy', path.join(dir, 'absent.json')], { encoding: 'utf8' }).status, 2);
  const r = spawnSync('node', [cli, 'example.com', `--trust-policy=${bad}`], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /invalid Trust Policy \(unsupported_policy_protocol\)/);
  assert.match(spawnSync('node', [cli, '--help'], { encoding: 'utf8' }).stdout, /--trust-policy/);
});
