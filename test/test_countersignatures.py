"""Offline: runs the shared vectors (test/vectors/countersignatures-v2.1.json) through the Python twin, with and without `cryptography`."""
import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timezone

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_spec = importlib.util.spec_from_file_location("proof_verify", os.path.join(ROOT, "bin", "proof-verify.py"))
pv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pv)

with open(os.path.join(ROOT, "test", "vectors", "countersignatures-v2.1.json"), encoding="utf-8") as fh:
    VECTORS = json.load(fh)


def when(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


class CountersignatureVectors(unittest.TestCase):
    def test_every_vector(self):
        for c in VECTORS["cases"]:
            for force_pure in (True, False):
                with self.subTest(case=c["name"], force_pure=force_pure):
                    got = pv.evaluate_trust_policy(c["envelope"], c["policy"], now=when(c["now"]), force_pure=force_pure)
                    self.assertEqual(got, c["expected"])

    def test_surplus_countersignatures_are_ignored_and_reported(self):
        ok = next(c for c in VECTORS["cases"] if c["name"] == "valid_one_of_one")
        filler = [{"alg": "Ed25519", "kid": f"x{i}", "value": "A" * 86} for i in range(pv.MAX_COUNTERSIGNATURES)]
        env = dict(ok["envelope"], countersignatures=ok["envelope"]["countersignatures"] + filler)
        r = pv.evaluate_trust_policy(env, ok["policy"], now=when(ok["now"]))
        self.assertEqual(r["verification"], "PASS")
        self.assertTrue(any(i["reason"] == "over_limit_ignored" for i in r["countersignatures"]["invalid"]))

    def test_v2_verifier_ignores_countersignatures(self):
        ok = next(c for c in VECTORS["cases"] if c["name"] == "valid_two_countersignatures")
        pinned = [{"kid": "vec-issuer-1", "x": VECTORS["keys"]["vec-issuer-1"]["x"]}]
        bare = {k: v for k, v in ok["envelope"].items() if k != "countersignatures"}
        for env in (ok["envelope"], bare):
            self.assertTrue(pv.verify_envelope(env, pinned_keys=pinned, force_pure=True)[0])

    def test_never_raises_on_garbage(self):
        pol = VECTORS["cases"][0]["policy"]
        for env in (None, 1, "x", [], {}, {"signature": 5}):
            for p in (None, {}, pol):
                r = pv.evaluate_trust_policy(env, p, now=when(VECTORS["cases"][0]["now"]))
                self.assertEqual((r["verification"], r["policy"]), ("FAIL", "NON_COMPLIANT"))

    def test_policy_windows_must_be_iso_utc(self):
        pol = json.loads(json.dumps(VECTORS["cases"][0]["policy"]))
        pol["keys"][0]["notAfter"] = "tomorrow"
        self.assertEqual(pv.parse_trust_policy(pol), (False, "invalid_policy_window"))


if __name__ == "__main__":
    unittest.main()
