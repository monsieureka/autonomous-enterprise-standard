#!/usr/bin/env node
'use strict';

/**
 * proof-init: Zero-dependency "Certbot for the Agentic Web" initializer.
 * Generates local Ed25519 keys (outside web root), /.well-known/jwks.json,
 * /llms.txt + /.well-known/llms-signature.json, /.well-known/proof-commerce.json,
 * and DNS-01 ownership anchor instructions for PROOF X-Ray.
 * Copyright (c) 2026 Arthur Mellin / PROOF X-Ray (https://www.proofxray.com)
 */

const { initMerchantBundle } = require('../lib/init');

const HELP = `
\x1b[1m\x1b[36mPROOF X-Ray — Agentic Web Merchant Initializer (proof-init)\x1b[0m
Author: Arthur Mellin / PROOF X-Ray (https://www.proofxray.com)

\x1b[1mUsage:\x1b[0m
  npx -p proof-verify proof-init --domain <example.com> --out <./public> [options]
  npx proof-verify init --domain <example.com> --out <./public> [options]

\x1b[1mRequired:\x1b[0m
  --domain <domain>       Bare merchant domain (e.g. example.com)
  --out <dir>             Public web root directory (e.g. ./public or ./dist)

\x1b[1mOptions:\x1b[0m
  --keys-dir <dir>        Private key output directory OUTSIDE --out (default: <parent>/.proof-keys)
  --kid <id>              Explicit Ed25519 key identifier (default: <domain>-YYYY-MM-DD)
  --title <text>          Heading for generated /llms.txt if absent
  --summary <text>        Summary line for generated /llms.txt if absent
  --overwrite-llms        Overwrite existing /llms.txt instead of signing the existing file
  --llms-ttl-hours <n>    Validity window in hours for llms-signature.json (default: 24)
  --sku <label>           Zero-prose SKU identifier (default: standard-offer)
  --label <label>         Zero-prose offer label, max 64 chars (default: "<domain> Standard Offer")
  --price-minor <int>     Integer price in minor currency units, e.g. 2900 for 29.00 EUR (default: 2900)
  --currency <ISO4217>    3-letter currency code (default: EUR)
  --country <ISO3166>     2-letter country code (default: FR)
  --billing <mode>        one_time | monthly | yearly (default: one_time)
  --no-commerce           Skip generating /.well-known/proof-commerce.json
  --reuse-key             Sign using an existing private key in --keys-dir
  --force                 Allow overwriting an existing private key in --keys-dir
  --json                  Output machine-readable JSON summary to stdout
  -h, --help              Show this help message
`;

function parseArgs(argv) {
  const opts = { includeCommerce: true };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing_value:${a}`);
      i += 1;
      return argv[i];
    };
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--no-commerce') opts.includeCommerce = false;
    else if (a === '--overwrite-llms') opts.overwriteLlms = true;
    else if (a === '--reuse-key') opts.reuseKey = true;
    else if (a === '--force') opts.force = true;
    else if (a === '--domain') opts.domain = next();
    else if (a.startsWith('--domain=')) opts.domain = a.slice('--domain='.length);
    else if (a === '--out') opts.outDir = next();
    else if (a.startsWith('--out=')) opts.outDir = a.slice('--out='.length);
    else if (a === '--keys-dir') opts.keysDir = next();
    else if (a.startsWith('--keys-dir=')) opts.keysDir = a.slice('--keys-dir='.length);
    else if (a === '--kid') opts.kid = next();
    else if (a.startsWith('--kid=')) opts.kid = a.slice('--kid='.length);
    else if (a === '--title') opts.title = next();
    else if (a.startsWith('--title=')) opts.title = a.slice('--title='.length);
    else if (a === '--summary') opts.summary = next();
    else if (a.startsWith('--summary=')) opts.summary = a.slice('--summary='.length);
    else if (a === '--llms-ttl-hours') opts.llmsTtlHours = Number(next());
    else if (a.startsWith('--llms-ttl-hours=')) opts.llmsTtlHours = Number(a.slice('--llms-ttl-hours='.length));
    else if (a === '--sku') opts.sku = next();
    else if (a.startsWith('--sku=')) opts.sku = a.slice('--sku='.length);
    else if (a === '--label') opts.label = next();
    else if (a.startsWith('--label=')) opts.label = a.slice('--label='.length);
    else if (a === '--price-minor') opts.priceMinorUnits = Number(next());
    else if (a.startsWith('--price-minor=')) opts.priceMinorUnits = Number(a.slice('--price-minor='.length));
    else if (a === '--currency') opts.currency = next();
    else if (a.startsWith('--currency=')) opts.currency = a.slice('--currency='.length);
    else if (a === '--country') opts.country = next();
    else if (a.startsWith('--country=')) opts.country = a.slice('--country='.length);
    else if (a === '--billing') opts.billing = next();
    else if (a.startsWith('--billing=')) opts.billing = a.slice('--billing='.length);
    else throw new Error(`unknown_option:${a}`);
  }
  return opts;
}

function runCli(argv = process.argv.slice(2), io = { log: console.log, error: console.error }) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    io.error(`\x1b[31mError: ${e.message}\x1b[0m`);
    io.error(HELP);
    return 2;
  }

  if (opts.help || argv.length === 0) {
    io.log(HELP);
    return 0;
  }

  if (!opts.domain || !opts.outDir) {
    io.error('\x1b[31mError: both --domain and --out are required.\x1b[0m');
    io.error(HELP);
    return 2;
  }

  const res = initMerchantBundle(opts);
  if (!res.ok) {
    if (opts.json) {
      io.log(JSON.stringify(res, null, 2));
    } else {
      io.error(`\x1b[31mFAIL (${res.reason})${res.detail ? `: ${res.detail}` : ''}\x1b[0m`);
    }
    return 1;
  }

  if (opts.json) {
    io.log(JSON.stringify(res, null, 2));
    return 0;
  }

  io.log(`\n\x1b[1m\x1b[32m✔ PROOF X-Ray Agentic Bundle initialized for ${res.domain}\x1b[0m`);
  io.log('─────────────────────────────────────────────────────────────────────────────');
  io.log(`\x1b[1m\x1b[33mSECURITY WARNING:\x1b[0m Keep your private key secret and NEVER deploy or commit it:`);
  io.log(`  • Private key (0600) : ${res.files.privateKey}`);
  io.log(`  • Local Trust Policy : ${res.files.trustPolicy}`);
  io.log('\n\x1b[1mPublic files ready to deploy at your web root:\x1b[0m');
  io.log(`  • Public JWKS        : ${res.files.jwks}`);
  io.log(`  • Routing index      : ${res.files.llmsTxt}${res.llmsPreserved ? ' (existing file preserved)' : ''}`);
  io.log(`  • Signed manifest    : ${res.files.llmsSignature} (self-check: ${res.selfCheck.llmsSignature})`);
  if (res.files.proofCommerce) {
    io.log(`  • Zero-Prose Quote   : ${res.files.proofCommerce} (self-check: ${res.selfCheck.commerceQuote})`);
  }
  io.log('\n\x1b[1mOptional DNS-01 Ownership Anchor (PROOF X-Ray Trust Radar opt-in):\x1b[0m');
  io.log(`  • DNS Host           : ${res.dnsOptIn.host} (${res.dnsOptIn.type})`);
  io.log(`  • Retrieve challenge : ${res.dnsOptIn.retrieveAndVerifyCommand}`);
  io.log(`  • Public Passport    : ${res.dnsOptIn.passportUrl}`);
  io.log('\n\x1b[1mREADME / Website Badge (Markdown):\x1b[0m');
  io.log(`  ${res.badgeMarkdown}\n`);
  return 0;
}

if (require.main === module) {
  process.exit(runCli());
}

module.exports = { parseArgs, runCli };
