'use strict';
/**
 * commerce-quote/1: "Zero Prose" pre-transactional quote, verified OFFLINE before an agent pays.
 * Normative text: https://www.proofxray.com/proof-vc/specification/commerce-quote-v1.md
 * Python twin: bin/proof-verify.py (verify_commerce_quote). Shared vectors: test/vectors/commerce-quote-v1.json.
 *
 * Zero free prose: every field is a closed enum, an integer, an ISO code, an ISO-8601 instant, or a short strict
 * technical label (LABEL_RE). Anything else is rejected, so a quote can never carry an instruction aimed at an agent.
 * Fail closed and pure: no network, no clock other than opts.now, no key read from the envelope.
 *
 * Signature: Ed25519 over UTF-8("proof-commerce-v1\n" + digest), digest = hex SHA-256 of the RFC 8785 (JCS) payload.
 * The context differs from "proof-vc-v2\n" and "proof-clearing-v1\n": a signature made for one purpose never verifies for another.
 *
 * This is NOT a Stripe ACP, Google AP2 or x402 implementation and claims no certification by them: buildPaymentBinding only
 * produces the identifiers an integrator can attach to those flows to couple a payment to the quote digest.
 */
const crypto = require('node:crypto');
const { canonicalJson, PINNED_KEYS } = require('./verify');

const FORMAT = 'commerce-quote/1';
const SIGNATURE_CONTEXT = 'proof-commerce-v1';
const MAX_VALIDITY_MS = 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;
const MAX_AMOUNT_MINOR_UNITS = 1e12;
const BILLINGS = ['one_time', 'monthly', 'yearly'];
const LABEL_RE = new RegExp('^[A-Za-z0-9À-ÿ .,+%()/-]{1,64}$');
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ISO_SECONDS_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ENVELOPE_KEYS = ['format', 'payload', 'digest', 'signature'];
const PAYLOAD_KEYS = ['format', 'issuer', 'sku', 'label', 'priceMinorUnits', 'currency', 'country', 'billing', 'issuedAt', 'validUntil'];
const SIGNATURE_KEYS = ['alg', 'kid', 'value'];
const CURRENCIES = [
  'AED', 'AFN', 'ALL', 'AMD', 'ANG', 'AOA', 'ARS', 'AUD', 'AWG', 'AZN', 'BAM', 'BBD', 'BDT', 'BGN', 'BHD', 'BIF',
  'BMD', 'BND', 'BOB', 'BRL', 'BSD', 'BTN', 'BWP', 'BYN', 'BZD', 'CAD', 'CDF', 'CHF', 'CLP', 'CNY', 'COP', 'CRC',
  'CUP', 'CVE', 'CZK', 'DJF', 'DKK', 'DOP', 'DZD', 'EGP', 'ERN', 'ETB', 'EUR', 'FJD', 'FKP', 'GBP', 'GEL', 'GHS',
  'GIP', 'GMD', 'GNF', 'GTQ', 'GYD', 'HKD', 'HNL', 'HTG', 'HUF', 'IDR', 'ILS', 'INR', 'IQD', 'IRR', 'ISK', 'JMD',
  'JOD', 'JPY', 'KES', 'KGS', 'KHR', 'KMF', 'KPW', 'KRW', 'KWD', 'KYD', 'KZT', 'LAK', 'LBP', 'LKR', 'LRD', 'LSL',
  'LYD', 'MAD', 'MDL', 'MGA', 'MKD', 'MMK', 'MNT', 'MOP', 'MRU', 'MUR', 'MVR', 'MWK', 'MXN', 'MYR', 'MZN', 'NAD',
  'NGN', 'NIO', 'NOK', 'NPR', 'NZD', 'OMR', 'PAB', 'PEN', 'PGK', 'PHP', 'PKR', 'PLN', 'PYG', 'QAR', 'RON', 'RSD',
  'RUB', 'RWF', 'SAR', 'SBD', 'SCR', 'SDG', 'SEK', 'SGD', 'SHP', 'SLE', 'SOS', 'SRD', 'SSP', 'STN', 'SVC', 'SYP',
  'SZL', 'THB', 'TJS', 'TMT', 'TND', 'TOP', 'TRY', 'TTD', 'TWD', 'TZS', 'UAH', 'UGX', 'USD', 'UYU', 'UZS', 'VES',
  'VND', 'VUV', 'WST', 'XAF', 'XCD', 'XOF', 'XPF', 'YER', 'ZAR', 'ZMW', 'ZWL',
];
const COUNTRIES = [
  'AD', 'AE', 'AF', 'AG', 'AI', 'AL', 'AM', 'AO', 'AQ', 'AR', 'AS', 'AT', 'AU', 'AW', 'AX', 'AZ',
  'BA', 'BB', 'BD', 'BE', 'BF', 'BG', 'BH', 'BI', 'BJ', 'BL', 'BM', 'BN', 'BO', 'BQ', 'BR', 'BS',
  'BT', 'BV', 'BW', 'BY', 'BZ', 'CA', 'CC', 'CD', 'CF', 'CG', 'CH', 'CI', 'CK', 'CL', 'CM', 'CN',
  'CO', 'CR', 'CU', 'CV', 'CW', 'CX', 'CY', 'CZ', 'DE', 'DJ', 'DK', 'DM', 'DO', 'DZ', 'EC', 'EE',
  'EG', 'EH', 'ER', 'ES', 'ET', 'FI', 'FJ', 'FK', 'FM', 'FO', 'FR', 'GA', 'GB', 'GD', 'GE', 'GF',
  'GG', 'GH', 'GI', 'GL', 'GM', 'GN', 'GP', 'GQ', 'GR', 'GS', 'GT', 'GU', 'GW', 'GY', 'HK', 'HM',
  'HN', 'HR', 'HT', 'HU', 'ID', 'IE', 'IL', 'IM', 'IN', 'IO', 'IQ', 'IR', 'IS', 'IT', 'JE', 'JM',
  'JO', 'JP', 'KE', 'KG', 'KH', 'KI', 'KM', 'KN', 'KP', 'KR', 'KW', 'KY', 'KZ', 'LA', 'LB', 'LC',
  'LI', 'LK', 'LR', 'LS', 'LT', 'LU', 'LV', 'LY', 'MA', 'MC', 'MD', 'ME', 'MF', 'MG', 'MH', 'MK',
  'ML', 'MM', 'MN', 'MO', 'MP', 'MQ', 'MR', 'MS', 'MT', 'MU', 'MV', 'MW', 'MX', 'MY', 'MZ', 'NA',
  'NC', 'NE', 'NF', 'NG', 'NI', 'NL', 'NO', 'NP', 'NR', 'NU', 'NZ', 'OM', 'PA', 'PE', 'PF', 'PG',
  'PH', 'PK', 'PL', 'PM', 'PN', 'PR', 'PS', 'PT', 'PW', 'PY', 'QA', 'RE', 'RO', 'RS', 'RU', 'RW',
  'SA', 'SB', 'SC', 'SD', 'SE', 'SG', 'SH', 'SI', 'SJ', 'SK', 'SL', 'SM', 'SN', 'SO', 'SR', 'SS',
  'ST', 'SV', 'SX', 'SY', 'SZ', 'TC', 'TD', 'TF', 'TG', 'TH', 'TJ', 'TK', 'TL', 'TM', 'TN', 'TO',
  'TR', 'TT', 'TV', 'TW', 'TZ', 'UA', 'UG', 'UM', 'US', 'UY', 'UZ', 'VA', 'VC', 'VE', 'VG', 'VI',
  'VN', 'VU', 'WF', 'WS', 'YE', 'YT', 'ZA', 'ZM', 'ZW',
];
const CURRENCY_SET = new Set(CURRENCIES);
const COUNTRY_SET = new Set(COUNTRIES);

const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const sha256Hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const b64urlBytes = (s) => (typeof s === 'string' && /^[A-Za-z0-9_-]+={0,2}$/.test(s) ? Buffer.from(s, 'base64url') : null);

/** Strict "YYYY-MM-DDTHH:MM:SSZ" to epoch ms, or null (calendar-invalid dates such as 02-30 are rejected by the round trip). */
function isoToMs(s) {
  if (typeof s !== 'string' || !ISO_SECONDS_UTC.test(s)) return null;
  const ms = Date.parse(s);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 19) + 'Z' === s ? ms : null;
}

function verifyEd25519(x, message, sigB64) {
  const sig = b64urlBytes(sigB64);
  const raw = b64urlBytes(x);
  if (!sig || sig.length !== 64 || !raw || raw.length !== 32) return false;
  try {
    return crypto.verify(null, message, crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' }), sig);
  } catch {
    return false;
  }
}

const quoteMessage = (digest) => Buffer.from(`${SIGNATURE_CONTEXT}\n${digest}`, 'utf8');

/** Identifiers an integrator attaches to a payment flow so that the payment is coupled to this exact quote digest. */
function buildPaymentBinding(envelope) {
  const digest = envelope.digest;
  return {
    x402Header: `X-Proof-Quote-Digest: ${digest}`,
    stripeAcpMetadata: { proof_quote_digest: digest, proof_quote_valid_until: envelope.payload.validUntil },
    googleAp2Evidence: { type: SIGNATURE_CONTEXT, digest },
  };
}

/** Issuer side (also used to generate the vectors): sign a payload. The caller is responsible for building a conforming payload. */
function signQuote(payload, { kid, privateKey }) {
  const digest = sha256Hex(canonicalJson(payload));
  const value = crypto.sign(null, quoteMessage(digest), privateKey).toString('base64url');
  return { format: FORMAT, payload, digest, signature: { alg: 'Ed25519', kid, value } };
}

/** Keys an offline Trust Policy (proof-trust-policy/1) trusts as issuers right now. Returns { valid, keys } or { valid:false, reason }. */
function keysFromTrustPolicy(policyDoc, now = new Date()) {
  const { parseTrustPolicy } = require('./countersign');
  const parsed = parseTrustPolicy(policyDoc);
  if (!parsed.valid) return { valid: false, reason: parsed.reason };
  const nowMs = now.getTime();
  const allowed = parsed.policy.requirements.allowedIssuerKids;
  const keys = parsed.policy.keys
    .filter((k) => k.status === 'active' && k.roles.includes('issuer') && (!allowed || allowed.includes(k.kid))
      && (k.notBefore === undefined || nowMs >= Date.parse(k.notBefore)) && (k.notAfter === undefined || nowMs <= Date.parse(k.notAfter)))
    .map((k) => ({ kid: k.kid, x: k.x }));
  return { valid: true, keys };
}

/** Structural (zero-prose) validation of the payload. Returns a reason code or null. Order is normative. */
function payloadProblem(p) {
  if (!isPlain(p)) return 'invalid_payload';
  if (p.format !== FORMAT) return 'unsupported_format';
  if (Object.keys(p).some((k) => !PAYLOAD_KEYS.includes(k))) return 'unknown_field';
  if (PAYLOAD_KEYS.some((k) => !(k in p))) return 'invalid_payload';
  if (typeof p.issuer !== 'string' || !DOMAIN_RE.test(p.issuer) || p.issuer.length > 253) return 'invalid_issuer';
  if (typeof p.sku !== 'string' || !LABEL_RE.test(p.sku) || typeof p.label !== 'string' || !LABEL_RE.test(p.label)) return 'invalid_label';
  if (!Number.isSafeInteger(p.priceMinorUnits) || p.priceMinorUnits <= 0 || p.priceMinorUnits > MAX_AMOUNT_MINOR_UNITS) return 'invalid_amount';
  if (typeof p.currency !== 'string' || !CURRENCY_SET.has(p.currency)) return 'invalid_currency';
  if (typeof p.country !== 'string' || !COUNTRY_SET.has(p.country)) return 'invalid_country';
  if (typeof p.billing !== 'string' || !BILLINGS.includes(p.billing)) return 'invalid_billing';
  const from = isoToMs(p.issuedAt);
  const to = isoToMs(p.validUntil);
  if (from === null || to === null || to <= from) return 'invalid_timestamp';
  if (to - from > MAX_VALIDITY_MS) return 'validity_too_long';
  return null;
}

/**
 * Verify a commerce-quote/1 envelope before paying. Pure, offline, never throws.
 * opts: { keys: [{kid, x}] (default: PINNED_KEYS), now: Date, maxAmountMinorUnits, allowedCurrencies, expectedSku, expectedIssuer }
 * Returns { verdict: 'ALLOW'|'DENY', reason, quoteDigest, verifiedTotalMinorUnits, currency, paymentBindings }.
 * quoteDigest / total / currency are filled once the signature has verified; paymentBindings only on ALLOW.
 */
function verifyCommerceQuote(envelope, opts = {}) {
  const base = { quoteDigest: null, verifiedTotalMinorUnits: null, currency: null, paymentBindings: null };
  const deny = (reason, extra = {}) => ({ verdict: 'DENY', reason, ...base, ...extra });
  try {
    const nowMs = (opts.now instanceof Date ? opts.now : new Date()).getTime();
    const keys = Array.isArray(opts.keys) ? opts.keys : PINNED_KEYS;
    const { maxAmountMinorUnits, allowedCurrencies, expectedSku, expectedIssuer } = opts;
    if (maxAmountMinorUnits !== undefined && (!Number.isSafeInteger(maxAmountMinorUnits) || maxAmountMinorUnits <= 0)) return deny('invalid_policy_input');
    if (allowedCurrencies !== undefined && (!Array.isArray(allowedCurrencies) || allowedCurrencies.length === 0 || !allowedCurrencies.every((c) => CURRENCY_SET.has(c)))) return deny('invalid_policy_input');
    if (expectedSku !== undefined && (typeof expectedSku !== 'string' || !LABEL_RE.test(expectedSku))) return deny('invalid_policy_input');
    if (expectedIssuer !== undefined && (typeof expectedIssuer !== 'string' || !DOMAIN_RE.test(expectedIssuer))) return deny('invalid_policy_input');

    if (!isPlain(envelope)) return deny('invalid_envelope');
    if (envelope.format !== FORMAT) return deny('unsupported_format');
    if (Object.keys(envelope).some((k) => !ENVELOPE_KEYS.includes(k))) return deny('unknown_field');
    const problem = payloadProblem(envelope.payload);
    if (problem) return deny(problem);
    const p = envelope.payload;
    if (typeof envelope.digest !== 'string' || envelope.digest !== sha256Hex(canonicalJson(p))) return deny('digest_mismatch');

    const sig = envelope.signature;
    if (!isPlain(sig) || sig.alg !== 'Ed25519' || typeof sig.kid !== 'string' || !sig.kid || typeof sig.value !== 'string') return deny('invalid_signature');
    if (Object.keys(sig).some((k) => !SIGNATURE_KEYS.includes(k))) return deny('unknown_field');
    const key = keys.find((k) => k && k.kid === sig.kid);
    if (!key) return deny('unknown_issuer_key');
    if (!verifyEd25519(key.x, quoteMessage(envelope.digest), sig.value)) return deny('invalid_signature');

    const known = { quoteDigest: envelope.digest, verifiedTotalMinorUnits: p.priceMinorUnits, currency: p.currency };
    if (nowMs > isoToMs(p.validUntil)) return deny('expired', known);
    if (nowMs < isoToMs(p.issuedAt) - CLOCK_SKEW_MS) return deny('not_yet_valid', known);
    if (expectedIssuer !== undefined && p.issuer !== expectedIssuer) return deny('issuer_mismatch', known);
    if (expectedSku !== undefined && p.sku !== expectedSku) return deny('sku_mismatch', known);
    if (allowedCurrencies !== undefined && !allowedCurrencies.includes(p.currency)) return deny('currency_not_allowed', known);
    if (maxAmountMinorUnits !== undefined && p.priceMinorUnits > maxAmountMinorUnits) return deny('amount_exceeds_budget', known);
    return { verdict: 'ALLOW', reason: 'ok', ...known, paymentBindings: buildPaymentBinding(envelope) };
  } catch (e) {
    return deny('error');
  }
}

module.exports = {
  FORMAT, SIGNATURE_CONTEXT, MAX_VALIDITY_MS, CLOCK_SKEW_MS, MAX_AMOUNT_MINOR_UNITS, BILLINGS, CURRENCIES, COUNTRIES, LABEL_RE,
  PAYLOAD_KEYS, quoteMessage, signQuote, buildPaymentBinding, keysFromTrustPolicy, verifyCommerceQuote,
};
