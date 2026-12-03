'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { initMerchantBundle, verifyLlmsSignatureOffline } = require('../lib/init');
const { verifyCommerceQuote, keysFromTrustPolicy } = require('../lib/commerce-quote');
const { runCli } = require('../bin/proof-init');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'proof-init-test-'));
}

test('initMerchantBundle generates valid offline-verifiable JWKS, llms-signature/1, commerce-quote/1, and gitignored 0600 private key', () => {
  const root = makeTempDir();
  try {
    const outDir = path.join(root, 'public');
    const keysDir = path.join(root, '.proof-keys');
    const fixedNow = new Date('2026-12-04T09:00:00Z');

    const res = initMerchantBundle({
      domain: 'https://www.Merchant-Example.com/',
      outDir,
      keysDir,
      sku: 'starter-pack',
      label: 'Starter Pack Annual',
      priceMinorUnits: 4900,
      currency: 'EUR',
      country: 'FR',
      billing: 'yearly',
      now: fixedNow,
    });

    assert.equal(res.ok, true);
    assert.equal(res.domain, 'merchant-example.com');
    assert.equal(res.selfCheck.llmsSignature, 'PASS');
    assert.equal(res.selfCheck.commerceQuote, 'ALLOW');

    // Private key is outside outDir, mode 0600 on POSIX, with .gitignore
    assert.equal(fs.existsSync(res.files.privateKey), true);
    assert.equal(fs.existsSync(path.join(outDir, path.basename(res.files.privateKey))), false);
    if (process.platform !== 'win32') {
      const mode = fs.statSync(res.files.privateKey).mode & 0o777;
      assert.equal(mode, 0o600);
    }
    const gitignore = fs.readFileSync(res.files.gitignore, 'utf8');
    assert.match(gitignore, /^\*/m);

    // JWKS has public key only (never "d")
    const jwks = JSON.parse(fs.readFileSync(res.files.jwks, 'utf8'));
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].kty, 'OKP');
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal('d' in jwks.keys[0], false);

    // llms-signature/1 verifies offline and fails closed if /llms.txt is tampered
    const llmsBytes = fs.readFileSync(res.files.llmsTxt);
    const llmsSig = JSON.parse(fs.readFileSync(res.files.llmsSignature, 'utf8'));
    assert.equal('expiresAt' in llmsSig.payload, false);
    const okSig = verifyLlmsSignatureOffline(llmsSig, {
      keys: jwks.keys,
      filesMap: { '/llms.txt': llmsBytes },
      nowMs: fixedNow.getTime(),
    });
    assert.deepEqual(okSig, { valid: true });

    const tamperedSig = verifyLlmsSignatureOffline(llmsSig, {
      keys: jwks.keys,
      filesMap: { '/llms.txt': Buffer.concat([llmsBytes, Buffer.from('\ntampered')]) },
      nowMs: fixedNow.getTime(),
    });
    assert.equal(tamperedSig.valid, false);
    assert.equal(tamperedSig.reason, 'hash_mismatch:/llms.txt');

    // commerce-quote/1 verifies offline via Trust Policy
    const policy = JSON.parse(fs.readFileSync(res.files.trustPolicy, 'utf8'));
    const quote = JSON.parse(fs.readFileSync(res.files.proofCommerce, 'utf8'));
    const trusted = keysFromTrustPolicy(policy, fixedNow);
    assert.equal(trusted.valid, true);

    const allow = verifyCommerceQuote(quote, {
      keys: trusted.keys,
      now: fixedNow,
      expectedIssuer: 'merchant-example.com',
      expectedSku: 'starter-pack',
      maxAmountMinorUnits: 5000,
      allowedCurrencies: ['EUR'],
    });
    assert.equal(allow.verdict, 'ALLOW');

    const denyBudget = verifyCommerceQuote(quote, {
      keys: trusted.keys,
      now: fixedNow,
      maxAmountMinorUnits: 4000,
    });
    assert.equal(denyBudget.verdict, 'DENY');
    assert.equal(denyBudget.reason, 'amount_exceeds_budget');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('initMerchantBundle fails closed when keysDir overlaps outDir or when private key exists without --force', () => {
  const root = makeTempDir();
  try {
    const outDir = path.join(root, 'public');
    const inside = initMerchantBundle({
      domain: 'example.com',
      outDir,
      keysDir: path.join(outDir, 'keys'),
    });
    assert.equal(inside.ok, false);
    assert.equal(inside.reason, 'unsafe_keys_dir_overlaps_out_dir');

    const equal = initMerchantBundle({
      domain: 'example.com',
      outDir,
      keysDir: outDir,
    });
    assert.equal(equal.ok, false);
    assert.equal(equal.reason, 'unsafe_keys_dir_overlaps_out_dir');

    const first = initMerchantBundle({
      domain: 'example.com',
      outDir,
      keysDir: path.join(root, '.proof-keys'),
      kid: 'example-fixed-kid',
    });
    assert.equal(first.ok, true);

    const secondNoForce = initMerchantBundle({
      domain: 'example.com',
      outDir,
      keysDir: path.join(root, '.proof-keys'),
      kid: 'example-fixed-kid',
    });
    assert.equal(secondNoForce.ok, false);
    assert.equal(secondNoForce.reason, 'private_key_already_exists');

    const reused = initMerchantBundle({
      domain: 'example.com',
      outDir,
      keysDir: path.join(root, '.proof-keys'),
      kid: 'example-fixed-kid',
      reuseKey: true,
    });
    assert.equal(reused.ok, true);
    assert.equal(reused.keyReused, true);
    assert.equal(reused.publicKeyX, first.publicKeyX);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('initMerchantBundle preserves existing /llms.txt byte-for-byte and supports --no-commerce + CLI delegation', () => {
  const root = makeTempDir();
  try {
    const outDir = path.join(root, 'public');
    fs.mkdirSync(outDir, { recursive: true });
    const customLlms = '# Custom Boutique\n\n> Handcrafted goods.\n\n- [Catalog](https://boutique.example/catalog)\n';
    fs.writeFileSync(path.join(outDir, 'llms.txt'), customLlms, 'utf8');

    const logs = [];
    const code = runCli(
      ['--domain', 'boutique.example', '--out', outDir, '--no-commerce', '--json'],
      { log: (m) => logs.push(m), error: (m) => logs.push(m) },
    );
    assert.equal(code, 0);
    const parsed = JSON.parse(logs.join('\n'));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.llmsPreserved, true);
    assert.equal(parsed.files.proofCommerce, null);
    assert.equal(fs.readFileSync(path.join(outDir, 'llms.txt'), 'utf8'), customLlms);

    // Subcommand `node bin/cli.js init --help` exits 0
    const sub = spawnSync(process.execPath, [path.join(__dirname, '..', 'bin', 'cli.js'), 'init', '--help'], {
      encoding: 'utf8',
    });
    assert.equal(sub.status, 0);
    assert.match(sub.stdout, /proof-init/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('WordPress starter plugin enforces ABSPATH, CSRF nonce, capability checks, and private-key rejection', () => {
  const pluginPath = path.join(
    __dirname,
    '..',
    'integrations',
    'wordpress',
    'proof-xray-agent-ready',
    'proof-xray-agent-ready.php',
  );
  const php = fs.readFileSync(pluginPath, 'utf8');
  assert.match(php, /if\s*\(\s*!defined\(\s*'ABSPATH'\s*\)\s*\)/);
  assert.match(php, /current_user_can\(\s*'manage_options'\s*\)/);
  assert.match(php, /check_admin_referer\(\s*'proof_xray_agent_ready_save'\s*\)/);
  assert.match(php, /PRIVATE KEY/);
  assert.match(php, /\/\.well-known\/jwks\.json/);
  assert.match(php, /\/\.well-known\/llms-signature\.json/);
  assert.match(php, /\/\.well-known\/proof-commerce\.json/);
  assert.match(php, /PROOF X-Ray Verified/);
});
