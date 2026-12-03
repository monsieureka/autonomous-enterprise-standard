"""Offline: replays the shared vectors (test/vectors/commerce-quote-v1.json) through the Python twin, with and without `cryptography`."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_spec = importlib.util.spec_from_file_location("proof_verify", os.path.join(ROOT, "bin", "proof-verify.py"))
pv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pv)

with open(os.path.join(ROOT, "test", "vectors", "commerce-quote-v1.json"), encoding="utf-8") as fh:
    VECTORS = json.load(fh)


def when(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def run(c, force_pure=False):
    o = c["options"]
    keys = [{"kid": k, "x": VECTORS["keys"][k]["x"]} for k in c["trustedKids"]]
    return pv.verify_commerce_quote(
        c["envelope"], keys=keys, now=when(c["now"]), max_amount_minor_units=o.get("maxAmountMinorUnits"),
        allowed_currencies=o.get("allowedCurrencies"), expected_sku=o.get("expectedSku"),
        expected_issuer=o.get("expectedIssuer"), force_pure=force_pure)


class CommerceQuoteVectors(unittest.TestCase):
    def test_every_vector(self):
        for c in VECTORS["cases"]:
            for force_pure in (True, False):
                with self.subTest(case=c["name"], force_pure=force_pure):
                    self.assertEqual(run(c, force_pure), c["expected"])

    def test_enums_are_exactly_the_vector_enums(self):
        self.assertEqual(list(pv.COMMERCE_CURRENCIES), VECTORS["enums"]["currencies"])
        self.assertEqual(list(pv.COMMERCE_COUNTRIES), VECTORS["enums"]["countries"])
        self.assertEqual(list(pv.COMMERCE_BILLINGS), VECTORS["enums"]["billings"])
        self.assertEqual(pv.COMMERCE_SIGNATURE_CONTEXT, VECTORS["signatureContext"])
        self.assertEqual(len(pv.COMMERCE_COUNTRIES), 249)

    def test_no_payment_binding_for_a_deny(self):
        for c in VECTORS["cases"]:
            r = run(c)
            self.assertEqual(r["paymentBindings"] is None, r["verdict"] == "DENY", c["name"])

    def test_payment_binding_shape(self):
        ok = next(c for c in VECTORS["cases"] if c["name"] == "valid_quote")
        b = pv.build_payment_binding(ok["envelope"])
        d = ok["envelope"]["digest"]
        self.assertEqual(b["x402Header"], f"X-Proof-Quote-Digest: {d}")
        self.assertEqual(b["stripeAcpMetadata"], {"proof_quote_digest": d, "proof_quote_valid_until": ok["envelope"]["payload"]["validUntil"]})
        self.assertEqual(b["googleAp2Evidence"], {"type": "proof-commerce-v1", "digest": d})

    def test_never_raises_and_fails_closed(self):
        for env in (None, 0, "x", [], {}, {"format": pv.COMMERCE_QUOTE_FORMAT}, {"format": pv.COMMERCE_QUOTE_FORMAT, "payload": 5},
                    {"format": pv.COMMERCE_QUOTE_FORMAT, "payload": {}, "digest": 1, "signature": None}):
            self.assertEqual(pv.verify_commerce_quote(env)["verdict"], "DENY")

    def test_bool_is_not_an_amount(self):
        ok = next(c for c in VECTORS["cases"] if c["name"] == "valid_quote")
        self.assertEqual(pv.verify_commerce_quote(ok["envelope"], keys=[], max_amount_minor_units=True)["reason"], "invalid_policy_input")

    def test_default_keys_are_the_pinned_proof_keys(self):
        ok = next(c for c in VECTORS["cases"] if c["name"] == "valid_quote")
        self.assertEqual(pv.verify_commerce_quote(ok["envelope"], now=when(ok["now"]))["reason"], "unknown_issuer_key")

    def test_keys_from_trust_policy(self):
        x = lambda kid: VECTORS["keys"][kid]["x"]
        policy = {"protocol": "proof-trust-policy/1", "requirements": {"minCountersignatures": 0}, "keys": [
            {"kid": "vec-merchant-1", "x": x("vec-merchant-1"), "roles": ["issuer"], "status": "active"},
            {"kid": "vec-stranger-1", "x": x("vec-stranger-1"), "roles": ["countersigner"], "status": "active"}]}
        now = when(VECTORS["cases"][0]["now"])
        self.assertEqual(pv.keys_from_trust_policy(policy, now), (True, [{"kid": "vec-merchant-1", "x": x("vec-merchant-1")}]))
        policy["keys"][0]["notAfter"] = "2026-12-01T00:00:00Z"
        self.assertEqual(pv.keys_from_trust_policy(policy, now), (True, []))
        self.assertFalse(pv.keys_from_trust_policy({"protocol": "nope"})[0])


class TrustPolicyCli(unittest.TestCase):
    def test_parse_args_trust_policy(self):
        self.assertEqual(pv.parse_args(["a.com", "--trust-policy", "p.json"])[3], "p.json")
        self.assertEqual(pv.parse_args(["a.com", "--trust-policy=p.json"])[3], "p.json")
        self.assertIsNotNone(pv.parse_args(["a.com", "--trust-policy"])[2])
        self.assertIsNone(pv.parse_args(["a.com"])[3])

    def test_load_trust_policy_file(self):
        with tempfile.TemporaryDirectory() as d:
            good, bad = os.path.join(d, "g.json"), os.path.join(d, "b.json")
            json.dump({"protocol": "proof-trust-policy/1", "requirements": {"minCountersignatures": 0},
                       "keys": [{"kid": "k", "x": VECTORS["keys"]["vec-merchant-1"]["x"], "roles": ["issuer"], "status": "active"}]}, open(good, "w"))
            json.dump({"protocol": "nope"}, open(bad, "w"))
            self.assertTrue(pv.load_trust_policy_file(good)[0])
            self.assertEqual(pv.load_trust_policy_file(bad), (False, "unsupported_policy_protocol"))
            self.assertEqual(pv.load_trust_policy_file(os.path.join(d, "absent.json")), (False, "unreadable_policy_file"))

    def test_cli_rejects_a_bad_policy_before_any_network_call(self):
        script = os.path.join(ROOT, "bin", "proof-verify.py")
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "b.json")
            json.dump({"protocol": "nope"}, open(bad, "w"))
            r = subprocess.run([sys.executable, "-B", script, "example.com", "--trust-policy", bad], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("invalid Trust Policy (unsupported_policy_protocol)", r.stderr)
            self.assertEqual(subprocess.run([sys.executable, "-B", script, "example.com", "--trust-policy"], capture_output=True, text=True).returncode, 2)
        self.assertIn("--trust-policy", subprocess.run([sys.executable, "-B", script, "--help"], capture_output=True, text=True).stdout)


if __name__ == "__main__":
    unittest.main()
