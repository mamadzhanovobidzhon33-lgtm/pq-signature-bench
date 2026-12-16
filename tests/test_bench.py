import unittest
import bench


class CompactSizeTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        cases = {0: 1, 252: 1, 253: 3, 65535: 3, 65536: 5, 4294967295: 5, 4294967296: 9}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(bench.compact_size_len(value), expected)

    def test_negative_compact_size_rejected(self):
        with self.assertRaises(ValueError):
            bench.compact_size_len(-1)


class WitnessSerializationModelTests(unittest.TestCase):
    def test_mldsa44_witness_size(self):
        self.assertEqual(bench.witness_serialized_size((2420, 1312, 1, 1)), 3743)

    def test_hybrid_elements_are_separate(self):
        scheme = bench.SCHEMES["Hybrid Schnorr + ML-DSA-44 P2MR"]
        self.assertEqual(scheme.witness_items, (64, 2420, 1312, 35, 1))

    def test_invalid_witness_length_rejected(self):
        with self.assertRaises(ValueError):
            bench.witness_serialized_size((64, -1))


class TransactionModelTests(unittest.TestCase):
    def test_taproot_key_path_reference(self):
        row = next(r for r in bench.results(1, 2) if r["name"] == "Schnorr Taproot key path")
        self.assertEqual(row["vsize"], 154)
        self.assertEqual(row["per_block"], 6493)

    def test_p2mr_schnorr_witness_overhead(self):
        key = bench.SCHEMES["Schnorr Taproot key path"]
        p2mr = bench.SCHEMES["Schnorr P2MR depth-zero"]
        a = bench.transaction_weight(key.witness_items, key.script_pubkey_len)
        b = bench.transaction_weight(p2mr.witness_items, p2mr.script_pubkey_len)
        self.assertEqual(b - a, 37)

    def test_more_inputs_or_outputs_increase_weight(self):
        scheme = bench.SCHEMES["Schnorr Taproot key path"]
        baseline = bench.transaction_weight(scheme.witness_items, scheme.script_pubkey_len, 1, 2)
        self.assertGreater(bench.transaction_weight(scheme.witness_items, scheme.script_pubkey_len, 2, 2), baseline)
        self.assertGreater(bench.transaction_weight(scheme.witness_items, scheme.script_pubkey_len, 1, 3), baseline)

    def test_all_schemes_have_positive_metrics(self):
        rows = list(bench.results(1, 2))
        self.assertEqual(len(rows), len(bench.SCHEMES))
        for row in rows:
            with self.subTest(scheme=row["name"]):
                self.assertGreater(row["weight"], 0)
                self.assertGreater(row["vsize"], 0)
                self.assertGreater(row["per_block"], 0)


if __name__ == "__main__":
    unittest.main()
