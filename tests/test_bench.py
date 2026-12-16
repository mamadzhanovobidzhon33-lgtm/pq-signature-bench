import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import mainnet_transaction_crosscheck
import bench
from tx_serialize import compact_size, serialize_transaction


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


class RawTransactionSerializationTests(unittest.TestCase):
    def test_compact_size_encodes_real_bytes(self):
        self.assertEqual(compact_size(252), b"\\xfc")
        self.assertEqual(compact_size(253), b"\\xfd\\xfd\\x00")
        self.assertEqual(compact_size(65536), b"\\xfe\\x00\\x00\\x01\\x00")

    def test_segwit_marker_flag_and_witness_are_in_total_serialization(self):
        tx = serialize_transaction((64,), 34, inputs=1, outputs=2)
        self.assertEqual(tx.total[4:6], b"\\x00\\x01")
        self.assertNotEqual(tx.stripped[4:6], b"\\x00\\x01")
        self.assertGreater(len(tx.total), len(tx.stripped))
        self.assertEqual(tx.weight, 3 * len(tx.stripped) + len(tx.total))
        self.assertEqual(tx.vsize, (tx.weight + 3) // 4)

    def test_serialized_lengths_match_reported_model_metrics(self):
        for row in bench.results(1, 2):
            scheme = bench.SCHEMES[row["name"]]
            tx = serialize_transaction(
                scheme.witness_items, scheme.script_pubkey_len,
                witness_version=scheme.witness_version,
            )
            with self.subTest(scheme=row["name"]):
                self.assertEqual(row["base_bytes"], len(tx.stripped))
                self.assertEqual(row["total_bytes"], len(tx.total))
                self.assertEqual(row["weight"], tx.weight)
                self.assertEqual(row["vsize"], tx.vsize)

    def test_multiple_inputs_repeat_witness_serialization(self):
        one = serialize_transaction((64,), 34, inputs=1, outputs=2)
        two = serialize_transaction((64,), 34, inputs=2, outputs=2)
        self.assertGreater(len(two.total), len(one.total))
        self.assertGreater(two.weight, one.weight)

    def test_output_witness_versions_are_distinct(self):
        taproot = serialize_transaction((64,), 34, witness_version=1)
        p2mr = serialize_transaction((64, 34, 1), 34, witness_version=2)
        p2wpkh = serialize_transaction((72, 33), 22, witness_version=0)
        self.assertEqual(taproot.stripped[56:58], b"\\x51\\x20")
        self.assertEqual(p2mr.stripped[56:58], b"\\x52\\x20")
        self.assertEqual(p2wpkh.stripped[56:58], b"\\x00\\x14")

    def test_invalid_transaction_dimensions_rejected(self):
        with self.assertRaises(ValueError):
            serialize_transaction((64,), 34, inputs=0, outputs=2)
        with self.assertRaises(ValueError):
            serialize_transaction((64,), 34, inputs=1, outputs=0)


class MainnetWitnessClassificationTests(unittest.TestCase):
    def test_classifies_native_p2wpkh_spend(self):
        decoded = {"vin": [{
            "scriptSig": {"hex": ""},
            "txinwitness": ["11" * 71, "02" + "22" * 32],
        }]}
        mainnet_transaction_crosscheck.classify_witness(decoded, "P2WPKH")

    def test_classifies_taproot_key_path_spend(self):
        decoded = {"vin": [{
            "scriptSig": {"hex": ""},
            "txinwitness": ["33" * 64],
        }]}
        mainnet_transaction_crosscheck.classify_witness(decoded, "Taproot key-path")

    def test_rejects_mismatched_witness_type(self):
        decoded = {"vin": [{
            "scriptSig": {"hex": ""},
            "txinwitness": ["33" * 64],
        }]}
        with self.assertRaises(AssertionError):
            mainnet_transaction_crosscheck.classify_witness(decoded, "P2WPKH")


class TransactionModelTests(unittest.TestCase):
    def test_taproot_key_path_reference(self):
        row = next(r for r in bench.results(1, 2) if r["name"] == "Schnorr Taproot key path")
        self.assertEqual(row["vsize"], 154)
        self.assertEqual(row["per_block"], 6493)

    def test_p2mr_schnorr_witness_overhead(self):
        key = bench.SCHEMES["Schnorr Taproot key path"]
        p2mr = bench.SCHEMES["Schnorr P2MR depth-zero"]
        a = bench.transaction_weight(key.witness_items, key.script_pubkey_len)
        b = bench.transaction_weight(
            p2mr.witness_items, p2mr.script_pubkey_len,
            witness_version=p2mr.witness_version,
        )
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
