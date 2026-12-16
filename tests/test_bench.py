import unittest

import bench


class CompactSizeTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        cases = {
            0: 1,
            252: 1,
            253: 3,
            65535: 3,
            65536: 5,
            4294967295: 5,
            4294967296: 9,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(bench.varint(value), expected)

    def test_negative_value_is_rejected(self):
        with self.assertRaises(ValueError):
            bench.varint(-1)


class TransactionModelTests(unittest.TestCase):
    def test_default_taproot_baseline(self):
        row = next(r for r in bench.results(1, 2) if r["name"] == "Schnorr Taproot")
        self.assertEqual(row["vsize"], 154)
        self.assertEqual(row["per_block"], 6493)

    def test_bip360_depth_zero_p2mr_reference_case(self):\n        row = next(r for r in bench.results(1, 2) if r["name"] == "Schnorr P2MR (BIP-360)")\n        self.assertEqual(row["vsize"], 164)\n        self.assertEqual(row["per_block"], 6125)\n\n    def test_more_inputs_or_outputs_increase_weight(self):
        witness, spk_len = bench.SCHEMES["Schnorr Taproot"][:2]
        baseline = bench.tx_weight(witness, spk_len, 1, 2)
        self.assertGreater(bench.tx_weight(witness, spk_len, 2, 2), baseline)
        self.assertGreater(bench.tx_weight(witness, spk_len, 1, 3), baseline)

    def test_all_schemes_have_positive_metrics(self):
        rows = list(bench.results(1, 2))
        self.assertEqual(len(rows), len(bench.SCHEMES))
        for row in rows:
            with self.subTest(scheme=row["name"]):
                self.assertGreater(row["vsize"], 0)
                self.assertGreater(row["per_block"], 0)
                self.assertGreater(row["tps"], 0)


if __name__ == "__main__":
    unittest.main()
