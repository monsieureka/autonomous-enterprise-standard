# PROOF X-Ray Agent Ready — WordPress & WooCommerce Starter Plugin

Zero-dependency PHP plugin that makes any WordPress or WooCommerce site cryptographically verifiable by AI agents in **3 minutes** using the open [PROOF X-Ray Autonomous Enterprise Standard](https://github.com/monsieureka/autonomous-enterprise-standard) (DOI: [10.5281/zenodo.24738830](https://doi.org/10.5281/zenodo.24738830)).

## Endpoints Served

- `/.well-known/jwks.json` — RFC 7517 Ed25519 public key set (`OKP` / `Ed25519`)
- `/llms.txt` — Machine-readable routing index
- `/.well-known/llms-signature.json` — Signed `llms-signature/1` detached SHA-256 manifest
- `/.well-known/proof-commerce.json` — Signed `commerce-quote/1` Zero-Prose pre-transactional offer
- `[proof_xray_badge]` shortcode (and optional footer toggle) — Dynamic `PROOF X-Ray Verified` SVG badge linking to `https://www.proofxray.com/certifie/<domain>?ref=badge`

---

## 3-Minute Quickstart

### 1. Generate your offline signed bundle locally

Run `proof-init` on your developer machine (Node.js >= 18, zero npm dependencies):

```bash
npx proof-verify init \
  --domain your-store.com \
  --out ./proof-public \
  --sku flagship-plan \
  --label "Flagship Plan" \
  --price-minor 4900 \
  --currency EUR \
  --country FR
```

> **Security rule:** Keep `.proof-keys/` on your local machine or CI secret store. **Never** upload your private key PEM to WordPress; the plugin's fail-closed validator rejects any input containing private key material (`PRIVATE KEY` or JWK `"d"`).

### 2. Install & configure the WordPress plugin

1. Copy `proof-xray-agent-ready/` into `wp-content/plugins/proof-xray-agent-ready/` (or zip the folder and upload via **Plugins → Add New → Upload Plugin**), then activate **PROOF X-Ray Agent Ready**.
2. Open **Settings → PROOF X-Ray Agent Ready** and paste the contents of:
   - `./proof-public/.well-known/jwks.json`
   - `./proof-public/llms.txt`
   - `./proof-public/.well-known/llms-signature.json`
   - `./proof-public/.well-known/proof-commerce.json`
3. Click **Save & Validate**.

### 3. Optional: Anchor DNS-01 Ownership on PROOF X-Ray Trust Radar

Retrieve your domain's public `_proof-verify.<domain>` TXT challenge and verify ownership:

```bash
curl -sS -X POST https://www.proofxray.com/api/public/v1/domain-opt-in \
  -H "Content-Type: application/json" \
  -d '{"domain":"your-store.com"}'
```

Once the TXT record propagates, re-run the same `POST` command to activate your public passport at `https://www.proofxray.com/certifie/your-store.com`.
