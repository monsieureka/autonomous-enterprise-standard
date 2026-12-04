"""Cross-language test: generates a merchant bundle with Node `bin/proof-init.js` and verifies it in Python (`bin/proof-verify.py`), both with and without `cryptography`."""
import importlib.util
import json
import os
import shutil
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


def find_node():
    return shutil.which("node") or "/usr/local/bin/node"


class ProofInitCrossLanguageTest(unittest.TestCase):
    def test_node_proof_init_verifies_in_python(self):
        node_bin = find_node()
        self.assertTrue(os.path.exists(node_bin), "Node.js binary required for cross-language proof-init test")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "public")
            keys_dir = os.path.join(tmp, ".proof-keys")
            proc = subprocess.run(
                [
                    node_bin,
                    os.path.join(ROOT, "bin", "proof-init.js"),
                    "--domain",
                    "shop.example.org",
                    "--out",
                    out_dir,
                    "--keys-dir",
                    keys_dir,
                    "--sku",
                    "pro-annual",
                    "--label",
                    "Pro Annual Subscription",
                    "--price-minor",
                    "14900",
                    "--currency",
                    "EUR",
                    "--country",
                    "FR",
                    "--billing",
                    "yearly",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["ok"])

            with open(summary["files"]["trustPolicy"], encoding="utf-8") as fh:
                policy = json.load(fh)
            with open(summary["files"]["proofCommerce"], encoding="utf-8") as fh:
                quote = json.load(fh)

            now = datetime.now(timezone.utc)
            valid_policy, trusted_keys = pv.keys_from_trust_policy(policy, now)
            self.assertTrue(valid_policy)

            for force_pure in (True, False):
                with self.subTest(force_pure=force_pure):
                    res = pv.verify_commerce_quote(
                        quote,
                        keys=trusted_keys,
                        now=now,
                        max_amount_minor_units=15000,
                        allowed_currencies=["EUR"],
                        expected_sku="pro-annual",
                        expected_issuer="shop.example.org",
                        force_pure=force_pure,
                    )
                    self.assertEqual(res["verdict"], "ALLOW")
                    self.assertEqual(res["reason"], "ok")
                    self.assertEqual(res["verifiedTotalMinorUnits"], 14900)


if __name__ == "__main__":
    unittest.main()
