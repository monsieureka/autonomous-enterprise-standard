'use strict';
/**
 * proof-init ("Certbot for the Agentic Web"): zero-dependency local initializer for any website or merchant.
 * Generates in one offline command:
 *   - an Ed25519 keypair stored OUTSIDE the public web root (mode 0600 + .gitignore),
 *   - <out>/.well-known/jwks.json (RFC 7517 OKP/Ed25519 public key),
 *   - <out>/llms.txt (created if absent, preserved byte-for-byte if already present) +
 *     <out>/.well-known/llms-signature.json (llms-signature/1, signed Ed25519),
 *   - <out>/.well-known/proof-commerce.json (commerce-quote/1 "Zero Prose" signed offer, optional via --no-commerce),
 *   - <keysDir>/trust-policy.json (proof-trust-policy/1 trusting the merchant key + PROOF X-Ray root key).
 *
 * Pure offline execution: no network call, zero external npm dependency, fails closed on unsafe paths.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, PINNED_KEYS } = require('./verify');
const {
  FORMAT: COMMERCE_FORMAT,
  LABEL_RE,
  BILLINGS,
  CURRENCIES,
  COUNTRIES,
  signQuote,
  verifyCommerceQuote,
  keysFromTrustPolicy,
} = require('./commerce-quote');

const LLMS_SIGNATURE_FORMAT = 'llms-signature/1';
const LLMS_SIGNATURE_TYPE = 'llms-signature';
const LLMS_SIGNATURE_CONTEXT = 'llms-signature-v1';
const LLMS_FORBIDDEN_FIELDS = ['expiresAt', 'domain', 'score', 'certified', 'auditedAt', 'scanId', 'claimRoot', 'tier'];
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const KID_RE = /^[A-Za-z0-9._-]{3,128}$/;

const sha256Hex = (bufOrStr) => crypto.createHash('sha256').update(bufOrStr).digest('hex');
const toIsoSecondsUtc = (ms) => new Date(ms).toISOString().slice(0, 19) + 'Z';

function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .replace(/:\d+$/, '')
    .replace(/^www\./, '')
    .replace(/\.$/, '');
  if (!cleaned || cleaned.length > 253 || !DOMAIN_RE.test(cleaned)) return null;
  if (/^\d+(?:\.\d+){3}$/.test(cleaned)) return null;
  return cleaned;
}

function isSubpathOrEqual(parentPath, candidatePath) {
  const rel = path.relative(parentPath, candidatePath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function sanitizeLabel(text, fallback = 'Standard Offer') {
  const cleaned = String(text || '')
    .replace(/[^A-Za-z0-9À-ÿ .,+%()/-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64)
    .trim();
  return LABEL_RE.test(cleaned) ? cleaned : fallback;
}

function buildDefaultLlmsTxt(domain, { title, summary, includeCommerce = true } = {}) {
  const heading = (title && String(title).trim()) || domain;
  const desc =
    (summary && String(summary).trim()) ||
    `Official machine-readable routing index and cryptographic verification endpoints for ${domain}.`;
  const lines = [
    `# ${heading}`,
    '',
    `> ${desc}`,
    '',
    '## Cryptographic Verification (PROOF X-Ray Compatible)',
    `- [Public Ed25519 JWKS](https://${domain}/.well-known/jwks.json): RFC 7517 public key set used to verify signed documents offline.`,
    `- [Signed llms.txt Manifest](https://${domain}/.well-known/llms-signature.json): Ed25519 detached digest manifest (${LLMS_SIGNATURE_FORMAT}).`,
  ];
  if (includeCommerce) {
    lines.push(
      `- [Zero-Prose Pre-Transactional Quote](https://${domain}/.well-known/proof-commerce.json): Signed ${COMMERCE_FORMAT} offer for AI agents.`,
    );
  }
  lines.push(
    `- [PROOF X-Ray Public Passport](https://www.proofxray.com/certifie/${domain}): Independent domain verification & DNS-01 ownership anchor.`,
    '',
  );
  return lines.join('\n');
}

function buildSignedLlmsDocument({ domain, kid, privateKey, files, nowMs, ttlHours = 24 }) {
  const jwksUrl = `https://${domain}/.well-known/jwks.json`;
  const signedAt = new Date(nowMs).toISOString();
  const validUntil = new Date(nowMs + ttlHours * 3600 * 1000).toISOString();
  const payload = {
    type: LLMS_SIGNATURE_TYPE,
    format: LLMS_SIGNATURE_FORMAT,
    issuer: `https://${domain}`,
    signedAt,
    validUntil,
    hashAlgorithm: 'SHA-256',
    keyId: kid,
    jwksUrl,
    files: files.map((f) => ({
      path: f.path,
      sha256: sha256Hex(f.bytes),
      bytes: f.bytes.length,
    })),
  };
  const digest = sha256Hex(canonicalJson(payload));
  const msg = Buffer.from(`${LLMS_SIGNATURE_CONTEXT}\n${digest}`, 'utf8');
  const value = crypto.sign(null, msg, privateKey).toString('base64url');
  return {
    format: LLMS_SIGNATURE_FORMAT,
    status: 'signed',
    payload,
    digest,
    signature: {
      alg: 'Ed25519',
      kid,
      jwksUrl,
      context: LLMS_SIGNATURE_CONTEXT,
      value,
    },
    scope:
      'Proves cryptographic integrity and provenance of the listed files at signedAt. Does not claim search ranking, AI citation guarantees, or legal certification.',
  };
}

/** Pure offline reference check matching PROOF X-Ray verifyLlmsSignature rules. */
function verifyLlmsSignatureOffline(doc, { keys, filesMap, nowMs = Date.now() }) {
  const fail = (reason) => ({ valid: false, reason });
  if (!doc || typeof doc !== 'object') return fail('missing_field:document');
  if (doc.format !== LLMS_SIGNATURE_FORMAT) return fail('unsupported_format');
  if (doc.status !== 'signed') return fail('unsigned');
  const payload = doc.payload;
  const sig = doc.signature;
  if (!payload || typeof payload !== 'object') return fail('missing_field:payload');
  if (!sig || typeof sig !== 'object') return fail('missing_field:signature');
  if (payload.format !== LLMS_SIGNATURE_FORMAT || payload.type !== LLMS_SIGNATURE_TYPE) return fail('unsupported_type');
  for (const k of LLMS_FORBIDDEN_FIELDS) {
    if (k in payload) return fail(`forbidden_field:payload.${k}`);
  }
  if (sig.alg !== 'Ed25519' || payload.hashAlgorithm !== 'SHA-256') return fail('unsupported_algorithm');
  if (!sig.kid || payload.keyId !== sig.kid) return fail('key_mismatch');
  if (!Array.isArray(payload.files) || payload.files.length === 0) return fail('missing_field:payload.files');
  const expectedDigest = sha256Hex(canonicalJson(payload));
  if (expectedDigest !== doc.digest) return fail('digest_mismatch');
  const key = Array.isArray(keys) ? keys.find((k) => k && k.kid === sig.kid) : null;
  if (!key) return fail('unknown_key');
  try {
    const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' });
    const msg = Buffer.from(`${sig.context}\n${expectedDigest}`, 'utf8');
    if (!crypto.verify(null, msg, pub, Buffer.from(sig.value, 'base64url'))) return fail('invalid_signature');
  } catch {
    return fail('invalid_signature');
  }
  const exp = Date.parse(payload.validUntil);
  if (!Number.isFinite(exp) || nowMs > exp) return fail('expired');
  for (const f of payload.files) {
    const raw = filesMap[f.path];
    if (raw === undefined) return fail(`file_missing:${f.path}`);
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'utf8');
    if (sha256Hex(buf) !== f.sha256) return fail(`hash_mismatch:${f.path}`);
  }
  return { valid: true };
}

function buildDnsOptInInstructions(domain) {
  return {
    host: `_proof-verify.${domain}`,
    type: 'TXT',
    passportUrl: `https://www.proofxray.com/certifie/${domain}`,
    optInEndpoint: 'https://www.proofxray.com/api/public/v1/domain-opt-in',
    retrieveAndVerifyCommand:
      `curl -sS -X POST https://www.proofxray.com/api/public/v1/domain-opt-in ` +
      `-H "Content-Type: application/json" -d '{"domain":"${domain}"}'`,
  };
}

/**
 * Execute offline merchant initialization.
 * Never writes private key inside outDir; verifies every generated signature offline before returning.
 */
function initMerchantBundle(opts = {}) {
  const domain = normalizeDomain(opts.domain);
  if (!domain) return { ok: false, reason: 'invalid_domain' };

  if (typeof opts.outDir !== 'string' || !opts.outDir.trim()) {
    return { ok: false, reason: 'missing_out_dir' };
  }
  const outDir = path.resolve(opts.outDir);
  const defaultKeysDir = path.join(path.dirname(outDir), '.proof-keys');
  const keysDir = path.resolve(opts.keysDir ? String(opts.keysDir) : defaultKeysDir);

  if (isSubpathOrEqual(outDir, keysDir) || isSubpathOrEqual(keysDir, outDir)) {
    return {
      ok: false,
      reason: 'unsafe_keys_dir_overlaps_out_dir',
      detail: 'Private keys directory must never be equal to, inside, or a parent of the public web output directory.',
    };
  }

  const now = opts.now instanceof Date ? opts.now : new Date();
  const nowMs = now.getTime();
  const dateTag = now.toISOString().slice(0, 10);
  const kid = opts.kid ? String(opts.kid).trim() : `${domain.replace(/\./g, '-')}-${dateTag}`;
  if (!KID_RE.test(kid)) return { ok: false, reason: 'invalid_kid' };

  const includeCommerce = opts.includeCommerce !== false;
  const currency = opts.currency ? String(opts.currency).toUpperCase() : 'EUR';
  const country = opts.country ? String(opts.country).toUpperCase() : 'FR';
  const billing = opts.billing ? String(opts.billing) : 'one_time';
  const priceMinorUnits = opts.priceMinorUnits !== undefined ? Number(opts.priceMinorUnits) : 2900;
  const sku = opts.sku ? String(opts.sku).trim() : 'standard-offer';
  const label = opts.label ? String(opts.label).trim() : sanitizeLabel(`${domain} Standard Offer`);

  if (includeCommerce) {
    if (!CURRENCIES.includes(currency)) return { ok: false, reason: 'invalid_currency' };
    if (!COUNTRIES.includes(country)) return { ok: false, reason: 'invalid_country' };
    if (!BILLINGS.includes(billing)) return { ok: false, reason: 'invalid_billing' };
    if (!Number.isSafeInteger(priceMinorUnits) || priceMinorUnits <= 0) return { ok: false, reason: 'invalid_amount' };
    if (!LABEL_RE.test(sku) || !LABEL_RE.test(label)) return { ok: false, reason: 'invalid_label' };
  }

  const force = Boolean(opts.force);
  const privKeyPath = path.join(keysDir, `${kid}.private.pem`);
  const policyPath = path.join(keysDir, 'trust-policy.json');
  const wellKnownDir = path.join(outDir, '.well-known');
  const jwksPath = path.join(wellKnownDir, 'jwks.json');
  const llmsPath = path.join(outDir, 'llms.txt');
  const llmsFullPath = path.join(outDir, 'llms-full.txt');
  const llmsSigPath = path.join(wellKnownDir, 'llms-signature.json');
  const commercePath = path.join(wellKnownDir, 'proof-commerce.json');

  if (!force && fs.existsSync(privKeyPath) && !opts.reuseKey) {
    return {
      ok: false,
      reason: 'private_key_already_exists',
      detail: `Refusing to overwrite ${privKeyPath} without --force or --reuse-key.`,
    };
  }

  fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });
  const gitignorePath = path.join(keysDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) {
    fs.writeFileSync(gitignorePath, '*\n!.gitignore\n', { mode: 0o600 });
  }

  let privateKey;
  let publicKey;
  let keyReused = false;
  if (opts.reuseKey && fs.existsSync(privKeyPath)) {
    const pem = fs.readFileSync(privKeyPath, 'utf8');
    privateKey = crypto.createPrivateKey(pem);
    publicKey = crypto.createPublicKey(privateKey);
    keyReused = true;
  } else {
    const pair = crypto.generateKeyPairSync('ed25519');
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    fs.writeFileSync(privKeyPath, pem, { mode: 0o600 });
    try { fs.chmodSync(privKeyPath, 0o600); } catch { /* Windows no-op */ }
  }

  const pubJwk = publicKey.export({ format: 'jwk' });
  const jwksDoc = {
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        x: pubJwk.x,
        kid,
        use: 'sig',
        alg: 'EdDSA',
      },
    ],
  };

  const trustPolicyDoc = {
    protocol: 'proof-trust-policy/1',
    name: `Local Trust Policy for ${domain} (PROOF X-Ray compatible)`,
    keys: [
      { kid, x: pubJwk.x, roles: ['issuer', 'countersigner'], status: 'active' },
      ...PINNED_KEYS.filter((pk) => pk.kid !== kid).map((pk) => ({
        kid: pk.kid,
        x: pk.x,
        roles: ['issuer', 'countersigner'],
        status: 'active',
      })),
    ],
    requirements: { minCountersignatures: 0 },
  };

  fs.mkdirSync(wellKnownDir, { recursive: true });

  let llmsExisted = fs.existsSync(llmsPath);
  if (!llmsExisted || opts.overwriteLlms) {
    const content = buildDefaultLlmsTxt(domain, {
      title: opts.title,
      summary: opts.summary,
      includeCommerce,
    });
    fs.writeFileSync(llmsPath, content, 'utf8');
    llmsExisted = false;
  }

  const llmsBytes = fs.readFileSync(llmsPath);
  const signedFiles = [{ path: '/llms.txt', bytes: llmsBytes }];
  const filesMap = { '/llms.txt': llmsBytes };
  if (fs.existsSync(llmsFullPath)) {
    const fullBytes = fs.readFileSync(llmsFullPath);
    signedFiles.push({ path: '/llms-full.txt', bytes: fullBytes });
    filesMap['/llms-full.txt'] = fullBytes;
  }

  const llmsTtlHours = opts.llmsTtlHours !== undefined ? Number(opts.llmsTtlHours) : 24;
  if (!Number.isFinite(llmsTtlHours) || llmsTtlHours <= 0 || llmsTtlHours > 24 * 365) {
    return { ok: false, reason: 'invalid_llms_ttl' };
  }

  const llmsSigDoc = buildSignedLlmsDocument({
    domain,
    kid,
    privateKey,
    files: signedFiles,
    nowMs,
    ttlHours: llmsTtlHours,
  });

  const selfLlmsCheck = verifyLlmsSignatureOffline(llmsSigDoc, {
    keys: [{ kid, x: pubJwk.x }],
    filesMap,
    nowMs,
  });
  if (!selfLlmsCheck.valid) {
    return { ok: false, reason: `self_check_llms_failed:${selfLlmsCheck.reason}` };
  }

  let commerceEnvelope = null;
  let selfCommerceCheck = null;
  if (includeCommerce) {
    const issuedAt = toIsoSecondsUtc(nowMs);
    const validUntil = toIsoSecondsUtc(nowMs + 24 * 3600 * 1000);
    const quotePayload = {
      format: COMMERCE_FORMAT,
      issuer: domain,
      sku,
      label,
      priceMinorUnits,
      currency,
      country,
      billing,
      issuedAt,
      validUntil,
    };
    commerceEnvelope = signQuote(quotePayload, { kid, privateKey });
    const policyKeys = keysFromTrustPolicy(trustPolicyDoc, now);
    if (!policyKeys.valid) return { ok: false, reason: `self_check_policy_failed:${policyKeys.reason}` };
    selfCommerceCheck = verifyCommerceQuote(commerceEnvelope, {
      keys: policyKeys.keys,
      now,
      expectedIssuer: domain,
      expectedSku: sku,
      maxAmountMinorUnits: priceMinorUnits,
      allowedCurrencies: [currency],
    });
    if (selfCommerceCheck.verdict !== 'ALLOW') {
      return { ok: false, reason: `self_check_commerce_failed:${selfCommerceCheck.reason}` };
    }
    fs.writeFileSync(commercePath, JSON.stringify(commerceEnvelope, null, 2) + '\n', 'utf8');
  }

  fs.writeFileSync(jwksPath, JSON.stringify(jwksDoc, null, 2) + '\n', 'utf8');
  fs.writeFileSync(llmsSigPath, JSON.stringify(llmsSigDoc, null, 2) + '\n', 'utf8');
  fs.writeFileSync(policyPath, JSON.stringify(trustPolicyDoc, null, 2) + '\n', 'utf8');

  return {
    ok: true,
    domain,
    kid,
    publicKeyX: pubJwk.x,
    keyReused,
    llmsPreserved: llmsExisted,
    files: {
      privateKey: privKeyPath,
      trustPolicy: policyPath,
      gitignore: gitignorePath,
      jwks: jwksPath,
      llmsTxt: llmsPath,
      llmsSignature: llmsSigPath,
      proofCommerce: includeCommerce ? commercePath : null,
    },
    selfCheck: {
      llmsSignature: 'PASS',
      commerceQuote: includeCommerce ? selfCommerceCheck.verdict : 'SKIPPED',
      quoteDigest: commerceEnvelope ? commerceEnvelope.digest : null,
    },
    dnsOptIn: buildDnsOptInInstructions(domain),
    badgeMarkdown:
      `[![PROOF X-Ray Verified](https://www.proofxray.com/api/public/v1/badge/verified.svg?domain=${domain})]` +
      `(https://www.proofxray.com/certifie/${domain}?ref=badge)`,
  };
}

module.exports = {
  LLMS_SIGNATURE_FORMAT,
  LLMS_SIGNATURE_TYPE,
  LLMS_SIGNATURE_CONTEXT,
  normalizeDomain,
  buildDefaultLlmsTxt,
  buildSignedLlmsDocument,
  verifyLlmsSignatureOffline,
  buildDnsOptInInstructions,
  initMerchantBundle,
};
