import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import mainnet_transaction_crosscheck
import bench
from tx_serialize import compact_size, serialize_transaction, serialize_witness


class CompactSizeTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        cases = {0: 1, 252: 1, 253: 3, 65535: 3, 65536: 5, 4294967295: 5, 4294967296: 9}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(bench.compact_size_len(value), expected)

    def test_compact_size_rejects_negative_and_overflow(self):
        for value in (-1, 1 << 64, True, 1.5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    compact_size(value)


class SignatureSizeReferenceTests(unittest.TestCase):
    def test_fips_204_sizes(self):
        self.assertEqual(bench.SIGNATURE_SIZES["ML-DSA-44"], (1312, 2420))
        self.assertEqual(bench.SIGNATURE_SIZES["ML-DSA-65"], (1952, 3309))
        self.assertEqual(bench.SIGNATURE_SIZES["ML-DSA-87"], (2592, 4627))

    def test_fips_205_sizes(self):
        self.assertEqual(bench.SIGNATURE_SIZES["SLH-DSA-SHA2-128s"], (32, 7856))
        self.assertEqual(bench.SIGNATURE_SIZES["SLH-DSA-SHA2-128f"], (32, 17088))

    def test_shrincs_draft_layout(self):
        first = bench.SCHEMES["SHRINCS stateful (first signature) P2MR"]
        stateless = bench.SCHEMES["SHRINCS stateless P2MR"]
        self.assertEqual(first.witness_items, (549, 51, 1))
        self.assertEqual(stateless.witness_items, (5778, 51, 1))
        # 548 = indicator 1 + randomizer 16 + index 1 + counter 2 + WOTS 512 + 1 node 16
        self.assertEqual(bench.SHRINCS_STATEFUL_MIN_SIG, 1 + 16 + 1 + 2 + 512 + 16)
        rows = {r["name"]: r for r in bench.results()}
        self.assertEqual(rows[first.name]["weight"], 1157)
        self.assertEqual(rows[stateless.name]["weight"], 6386)

    def test_falcon_padded_reference_is_not_claimed_as_fips(self):
        self.assertEqual(
            bench.SIGNATURE_SIZES["FN-DSA-512-Falcon-padded-reference"],
            (897, 666),
        )
        row = next(r for r in bench.results() if "Falcon" in r["name"])
        self.assertEqual(row["status"], "pre-standard reference")


class WitnessLayoutTests(unittest.TestCase):
    def test_mldsa44_witness_size(self):
        self.assertEqual(bench.witness_serialized_size((2420, 1316, 1)), 3745)

    def test_hybrid_elements_are_separate(self):
        scheme = bench.SCHEMES["Hybrid Schnorr + ML-DSA-44 P2MR"]
        self.assertEqual(scheme.witness_items, (2420, 64, 1350, 1))
        self.assertEqual(scheme.initial_stack_count, 2)

    def test_pq_public_key_is_committed_by_the_leaf_script(self):
        for name, scheme in bench.SCHEMES.items():
            if "pq" not in scheme.spend_path and "hybrid" not in scheme.spend_path:
                continue
            with self.subTest(scheme=name):
                key = scheme.pushed_key_len
                leaf = scheme.witness_items[-2]
                self.assertGreater(leaf, key)
                initial = scheme.witness_items[:scheme.initial_stack_count]
                self.assertNotIn(key, initial)

    def test_p2mr_control_block_depths(self):
        self.assertEqual(bench.p2mr_control_block_len(0), 1)
        self.assertEqual(bench.p2mr_control_block_len(1), 33)
        self.assertEqual(bench.p2mr_control_block_len(7), 225)
        self.assertEqual(bench.p2mr_control_block_len(8), 257)
        self.assertEqual(bench.p2mr_control_block_len(128), 4097)

    def test_p2tr_control_block_has_internal_key(self):
        self.assertEqual(bench.taproot_control_block_len(0), 33)
        self.assertEqual(bench.taproot_control_block_len(1), 65)

    def test_invalid_depth_rejected(self):
        for depth in (-1, 129, True):
            with self.subTest(depth=depth):
                with self.assertRaises(ValueError):
                    bench.p2mr_control_block_len(depth)

    def test_invalid_witness_length_rejected(self):
        with self.assertRaises(ValueError):
            bench.witness_serialized_size((64, -1))


class RawTransactionSerializationTests(unittest.TestCase):
    def test_compact_size_encodes_real_bytes(self):
        self.assertEqual(compact_size(252), b"\xfc")
        self.assertEqual(compact_size(253), b"\xfd\xfd\x00")
        self.assertEqual(compact_size(65536), b"\xfe\x00\x00\x01\x00")

    def test_segwit_marker_flag_and_witness_are_in_total_serialization(self):
        tx = serialize_transaction((64,), 34, inputs=1, outputs=2)
        self.assertEqual(tx.total[4:6], b"\x00\x01")
        self.assertNotEqual(tx.stripped[4:6], b"\x00\x01")
        self.assertGreater(len(tx.total), len(tx.stripped))
        self.assertEqual(tx.weight, 3 * len(tx.stripped) + len(tx.total))
        self.assertEqual(tx.vsize, (tx.weight + 3) // 4)

    def test_p2mr_control_byte_has_required_low_bit(self):
        witness = serialize_witness((64, 34, 1), p2mr_control_block_index=2)
        self.assertEqual(witness[-1], 0xC1)
        self.assertEqual(witness[-1] & 1, 1)

    def test_p2mr_control_block_rejects_bad_shape_and_depth(self):
        for length in (0, 2, 32, 4098, 4129):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    serialize_witness((64, 34, length), p2mr_control_block_index=2)

    def test_p2mr_control_block_compact_size_boundary_at_depth_eight(self):
        depth_seven = serialize_witness(
            (64, 34, bench.p2mr_control_block_len(7)),
            p2mr_control_block_index=2,
        )
        depth_eight = serialize_witness(
            (64, 34, bench.p2mr_control_block_len(8)),
            p2mr_control_block_index=2,
        )
        # 32 additional path bytes plus a 2-byte CompactSize prefix increase.
        self.assertEqual(len(depth_eight) - len(depth_seven), 34)

    def test_p2mr_vs_p2tr_control_block_saving_at_depth_seven(self):
        p2mr = serialize_witness(
            (64, 34, bench.p2mr_control_block_len(7)),
            p2mr_control_block_index=2,
        )
        taproot = serialize_witness(
            (64, 34, bench.taproot_control_block_len(7)),
        )
        # At depth 7 P2TR's 257-byte control block uses a 3-byte prefix;
        # P2MR's 225-byte control block still uses a 1-byte prefix.
        self.assertEqual(len(taproot) - len(p2mr), 34)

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
                self.assertEqual(row["vsize"], (tx.weight + 3) // 4)

    def test_multiple_inputs_repeat_witness_serialization(self):
        one = serialize_transaction((64,), 34, inputs=1, outputs=2)
        two = serialize_transaction((64,), 34, inputs=2, outputs=2)
        self.assertGreater(len(two.total), len(one.total))
        self.assertGreater(two.weight, one.weight)

    def test_output_witness_versions_are_distinct(self):
        taproot = serialize_transaction((64,), 34, witness_version=1)
        p2mr = serialize_transaction((64, 34, 1), 34, witness_version=2)
        p2wpkh = serialize_transaction((72, 33), 22, witness_version=0)
        self.assertEqual(taproot.stripped[56:58], b"\x51\x20")
        self.assertEqual(p2mr.stripped[56:58], b"\x52\x20")
        self.assertEqual(p2wpkh.stripped[56:58], b"\x00\x14")

    def test_invalid_transaction_dimensions_rejected(self):
        for args in (
            ((64,), 34, 0, 2, 1),
            ((64,), 34, 1, 0, 1),
            ((64,), 34, True, 2, 1),
            ((64,), 34, 1, 2, 17),
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    serialize_transaction(*args)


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

    def test_accepts_valid_taproot_explicit_sighash_byte(self):
        decoded = {"vin": [{
            "scriptSig": {"hex": ""},
            "txinwitness": ["33" * 64 + "01"],
        }]}
        mainnet_transaction_crosscheck.classify_witness(decoded, "Taproot key-path")

    def test_rejects_invalid_taproot_explicit_sighash_byte(self):
        decoded = {"vin": [{
            "scriptSig": {"hex": ""},
            "txinwitness": ["33" * 64 + "04"],
        }]}
        with self.assertRaises(AssertionError):
            mainnet_transaction_crosscheck.classify_witness(decoded, "Taproot key-path")

    def test_classifies_p2wpkh_prevout_script(self):
        details = {"vin": [{"prevout": {"scriptpubkey": "0014" + "11" * 20}}]}
        mainnet_transaction_crosscheck.classify_prevouts(details, "P2WPKH")

    def test_classifies_taproot_prevout_script(self):
        details = {"vin": [{"prevout": {"scriptpubkey": "5120" + "22" * 32}}]}
        mainnet_transaction_crosscheck.classify_prevouts(details, "Taproot key-path")

    def test_rejects_mismatched_prevout_script(self):
        details = {"vin": [{"prevout": {"scriptpubkey": "0014" + "11" * 20}}]}
        with self.assertRaises(AssertionError):
            mainnet_transaction_crosscheck.classify_prevouts(details, "Taproot key-path")


class TransactionModelTests(unittest.TestCase):
    def test_depth_moves_only_pq_rows(self):
        a = {r["name"]: r for r in bench.results(1, 2, depth=1)}
        b = {r["name"]: r for r in bench.results(1, 2, depth=2)}
        self.assertEqual(b["ML-DSA-44 P2MR"]["weight"] - a["ML-DSA-44 P2MR"]["weight"], 32)
        self.assertEqual(a["ML-DSA-44 P2MR"]["merkle_depth"], 1)
        name = "Schnorr P2MR script path depth-zero"
        self.assertEqual(a[name]["weight"], b[name]["weight"])
        with self.assertRaises(ValueError):
            list(bench.results(depth=129))

    def test_relay_limit_and_block_bytes(self):
        name = "SLH-DSA-SHA2-128f P2MR"
        for inputs, expected in ((23, True), (24, False)):
            row = next(r for r in bench.results(inputs, 2) if r["name"] == name)
            self.assertEqual(row["standard_weight"], expected)
        for row in bench.results():
            self.assertLessEqual(row["block_mb"], 4.0)

    def test_taproot_key_path_reference(self):
        row = next(r for r in bench.results(1, 2) if r["name"] == "Schnorr Taproot key path")
        self.assertEqual(row["vsize"], 154)
        self.assertEqual(row["per_block"], 6493)

    def test_p2mr_is_37_witness_bytes_larger_than_taproot_key_path(self):
        key = bench.SCHEMES["Schnorr Taproot key path"]
        p2mr = bench.SCHEMES["Schnorr P2MR script path depth-zero"]
        a = bench.transaction_weight(
            key.witness_items, key.script_pubkey_len,
            witness_version=key.witness_version,
        )
        b = bench.transaction_weight(
            p2mr.witness_items, p2mr.script_pubkey_len,
            witness_version=p2mr.witness_version,
        )
        self.assertEqual(b - a, 37)

    def test_p2mr_script_path_is_32_bytes_smaller_than_p2tr_script_path(self):
        p2tr = bench.SCHEMES["Schnorr Taproot script path depth-zero"]
        p2mr = bench.SCHEMES["Schnorr P2MR script path depth-zero"]
        p2tr_w = bench.transaction_weight(
            p2tr.witness_items, p2tr.script_pubkey_len,
            witness_version=p2tr.witness_version,
        )
        p2mr_w = bench.transaction_weight(
            p2mr.witness_items, p2mr.script_pubkey_len,
            witness_version=p2mr.witness_version,
        )
        self.assertEqual(p2tr_w - p2mr_w, 32)

    def test_pq_stack_items_exceed_current_520_byte_limit(self):
        for name in (
            "ML-DSA-44 P2MR",
            "ML-DSA-65 P2MR",
            "ML-DSA-87 P2MR",
            "SLH-DSA-SHA2-128s P2MR",
            "SLH-DSA-SHA2-128f P2MR",
            "Hybrid Schnorr + ML-DSA-44 P2MR",
        ):
            row = next(r for r in bench.results() if r["name"] == name)
            with self.subTest(scheme=name):
                self.assertFalse(row["within_520_byte_element_limit"])

    def test_more_inputs_or_outputs_increase_weight(self):
        scheme = bench.SCHEMES["Schnorr Taproot key path"]
        baseline = bench.transaction_weight(
            scheme.witness_items, scheme.script_pubkey_len, 1, 2,
            scheme.witness_version,
        )
        self.assertGreater(bench.transaction_weight(
            scheme.witness_items, scheme.script_pubkey_len, 2, 2,
            scheme.witness_version,
        ), baseline)
        self.assertGreater(bench.transaction_weight(
            scheme.witness_items, scheme.script_pubkey_len, 1, 3,
            scheme.witness_version,
        ), baseline)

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
