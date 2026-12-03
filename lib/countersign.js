'use strict';
/**
 * PROOF-VC v2.1 additive layer: multi-issuer countersignatures[] + local Trust Policy Store.
 * Normative text: serialization-v2.1.md. Python twin: bin/proof-verify.py (evaluate_trust_policy).
 *
 * Fully offline and fail-closed:
 *  - keys come ONLY from the Trust Policy (never from the envelope, never from the network);
 *  - a countersignature signs the SAME digest as the primary signature, under a different domain-separation
 *    context, bound to the primary kid, so it can neither be replayed as a primary signature nor moved to
 *    another issuer's envelope;
 *  - countersignatures live OUTSIDE the signed payload: existing v2 digests and verifiers are unchanged.
 */
const crypto = require('node:crypto');
const { canonicalJson } = require('./verify');

const COUNTERSIGNATURE_CONTEXT = 'proof-vc-v2.1/countersignature';
const TRUST_POLICY_PROTOCOL = 'proof-trust-policy/1';
const MAX_COUNTERSIGNATURES = 16;
const KEY_STATUSES = ['active', 'retired', 'revoked'];
const KEY_ROLES = ['issuer', 'countersigner'];

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const b64urlBytes = (s) => (typeof s === 'string' && /^[A-Za-z0-9_-]+={0,2}$/.test(s) ? Buffer.from(s, 'base64url') : null);
const sha256Hex = (s) => crypto.createHash('sha256').update(s).digest('hex');

/** Exact bytes a countersigner signs. */
function countersignatureMessage(digest, primaryKid) {
  return Buffer.from(`${COUNTERSIGNATURE_CONTEXT}\n${digest}\n${primaryKid}`, 'utf8');
}

/** Issuer-side helper (also used to generate the public vectors): countersign an existing envelope. */
function addCountersignature(envelope, { kid, privateKey }) {
  const sig = crypto.sign(null, countersignatureMessage(envelope.digest, envelope.signature.kid), privateKey).toString('base64url');
  const entry = { alg: 'Ed25519', kid, value: sig };
  return { ...envelope, countersignatures: [...(envelope.countersignatures || []), entry] };
}

/**
 * Validate a Trust Policy document. Returns { valid: true, policy } or { valid: false, reason }.
 * Shape: { protocol, name?, keys: [{ kid, x, roles[], status, notBefore?, notAfter? }],
 *          requirements: { minCountersignatures: int >= 0, requiredCountersignerKids?: string[], allowedIssuerKids?: string[] } }
 */
function parseTrustPolicy(doc) {
  const bad = (reason) => ({ valid: false, reason });
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return bad('invalid_policy');
  if (doc.protocol !== TRUST_POLICY_PROTOCOL) return bad('unsupported_policy_protocol');
  if (!Array.isArray(doc.keys) || doc.keys.length === 0) return bad('policy_without_keys');
  const seen = new Set();
  for (const k of doc.keys) {
    if (!k || typeof k !== 'object' || typeof k.kid !== 'string' || !k.kid) return bad('invalid_policy_key');
    if (seen.has(k.kid)) return bad('duplicate_policy_kid');
    seen.add(k.kid);
    const x = b64urlBytes(k.x);
    if (!x || x.length !== 32) return bad('invalid_policy_key');
    if (!Array.isArray(k.roles) || k.roles.length === 0 || !k.roles.every((r) => KEY_ROLES.includes(r))) return bad('invalid_policy_roles');
    if (!KEY_STATUSES.includes(k.status)) return bad('invalid_policy_status');
    for (const f of ['notBefore', 'notAfter']) if (k[f] !== undefined && (typeof k[f] !== 'string' || !ISO_UTC.test(k[f]) || Number.isNaN(Date.parse(k[f])))) return bad('invalid_policy_window');
  }
  const req = doc.requirements;
  if (!req || typeof req !== 'object' || !Number.isInteger(req.minCountersignatures) || req.minCountersignatures < 0) return bad('invalid_policy_requirements');
  for (const f of ['requiredCountersignerKids', 'allowedIssuerKids']) {
    if (req[f] !== undefined && (!Array.isArray(req[f]) || !req[f].every((v) => typeof v === 'string' && v))) return bad('invalid_policy_requirements');
  }
  return { valid: true, policy: doc };
}

function keyActive(k, nowMs) {
  if (k.status !== 'active') return false;
  if (k.notBefore !== undefined && nowMs < Date.parse(k.notBefore)) return false;
  if (k.notAfter !== undefined && nowMs > Date.parse(k.notAfter)) return false;
  return true;
}

function verifyEd25519(x, message, sigB64) {
  const sig = b64urlBytes(sigB64);
  if (!sig || sig.length !== 64) return false;
  try {
    const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
    return crypto.verify(null, message, pub, sig);
  } catch {
    return false;
  }
}

/**
 * Evaluate an envelope against a Trust Policy. Pure, synchronous, offline. Never throws.
 * Returns the deterministic verdict of serialization-v2.md §4 completed with countersignature counters:
 * { verification, signature, issuer, policy, reason, countersignatures: { valid, invalid, untrusted, distinctValid } }
 */
function evaluateTrustPolicy(envelope, policyDoc, opts = {}) {
  const nowMs = (opts.now instanceof Date ? opts.now : new Date()).getTime();
  const cs = { valid: [], invalid: [], untrusted: [], distinctValid: 0 };
  const verdict = (o) => ({ verification: 'FAIL', signature: 'INVALID', issuer: 'UNKNOWN', policy: 'NON_COMPLIANT', reason: 'error', countersignatures: cs, ...o });
  try {
    const parsed = parseTrustPolicy(policyDoc);
    if (!parsed.valid) return verdict({ reason: parsed.reason });
    const policy = parsed.policy;
    const keys = new Map(policy.keys.map((k) => [k.kid, k]));

    const sig = envelope && envelope.signature;
    if (!envelope || typeof envelope !== 'object' || !sig || sig.alg !== 'Ed25519' || typeof sig.kid !== 'string' || !sig.kid || typeof sig.value !== 'string') {
      return verdict({ reason: 'no_ed25519_attestation' });
    }
    if (!envelope.payload || typeof envelope.payload !== 'object') return verdict({ reason: 'missing_payload' });
    const digest = sha256Hex(canonicalJson(envelope.payload));
    if (digest !== envelope.digest) return verdict({ reason: 'digest_mismatch' });

    const primary = keys.get(sig.kid);
    const issuerOk = !!primary && primary.roles.includes('issuer') && keyActive(primary, nowMs)
      && (!policy.requirements.allowedIssuerKids || policy.requirements.allowedIssuerKids.includes(sig.kid));
    if (!issuerOk) return verdict({ reason: 'unknown_or_untrusted_issuer' });
    if (!verifyEd25519(primary.x, Buffer.from(`proof-vc-v2\n${digest}`, 'utf8'), sig.value)) return verdict({ reason: 'invalid_signature', issuer: 'VERIFIED' });

    // Primary signature is valid and the issuer is trusted: now count countersignatures.
    const list = Array.isArray(envelope.countersignatures) ? envelope.countersignatures : [];
    const counted = new Set();
    list.forEach((c, i) => {
      const kid = c && typeof c.kid === 'string' ? c.kid : `#${i}`;
      if (i >= MAX_COUNTERSIGNATURES) return void cs.invalid.push({ kid, reason: 'over_limit_ignored' });
      if (!c || typeof c !== 'object' || c.alg !== 'Ed25519' || typeof c.kid !== 'string' || !c.kid || typeof c.value !== 'string') return void cs.invalid.push({ kid, reason: 'malformed' });
      if (c.kid === sig.kid) return void cs.invalid.push({ kid, reason: 'self_countersignature' });
      if (counted.has(c.kid)) return void cs.invalid.push({ kid, reason: 'duplicate_kid' });
      const k = keys.get(c.kid);
      if (!k || !k.roles.includes('countersigner') || !keyActive(k, nowMs)) return void cs.untrusted.push(kid);
      if (!verifyEd25519(k.x, countersignatureMessage(digest, sig.kid), c.value)) return void cs.invalid.push({ kid, reason: 'invalid_signature' });
      counted.add(c.kid);
      cs.valid.push(c.kid);
    });
    cs.distinctValid = counted.size;

    const req = policy.requirements;
    const missing = (req.requiredCountersignerKids || []).filter((k) => !counted.has(k));
    let reason = 'ok';
    if (counted.size < req.minCountersignatures) reason = 'not_enough_countersignatures';
    else if (missing.length) reason = 'required_countersigner_missing';
    const compliant = reason === 'ok';
    return {
      verification: compliant ? 'PASS' : 'FAIL',
      signature: 'VALID',
      issuer: 'VERIFIED',
      policy: compliant ? 'COMPLIANT' : 'NON_COMPLIANT',
      reason,
      countersignatures: cs,
    };
  } catch (e) {
    return verdict({ reason: `error: ${e.message}` });
  }
}

/** `--trust-policy <file>` / `--trust-policy=<file>` from argv. null = absent, '' = flag without value. */
function resolveTrustPolicyPath(argv = []) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--trust-policy') return argv[i + 1] || '';
    if (argv[i].startsWith('--trust-policy=')) return argv[i].slice('--trust-policy='.length);
  }
  return null;
}

/** Read and validate a local Trust Policy file (offline). Returns { valid: true, policy } or { valid: false, reason }. */
function loadTrustPolicyFile(file) {
  let doc;
  try {
    doc = JSON.parse(require('node:fs').readFileSync(file, 'utf8'));
  } catch {
    return { valid: false, reason: 'unreadable_policy_file' };
  }
  return parseTrustPolicy(doc);
}

module.exports = {
  resolveTrustPolicyPath,
  loadTrustPolicyFile,
  COUNTERSIGNATURE_CONTEXT,
  TRUST_POLICY_PROTOCOL,
  MAX_COUNTERSIGNATURES,
  countersignatureMessage,
  addCountersignature,
  parseTrustPolicy,
  evaluateTrustPolicy,
};
