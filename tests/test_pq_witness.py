import unittest

import pq_witness


class CompactSizeEncodingTests(unittest.TestCase):
    def test_boundaries(self):
        cases = {
            0: b"\x00",
            252: b"\xfc",
            253: b"\xfd\xfd\x00",
            65535: b"\xfd\xff\xff",
            65536: b"\xfe\x00\x00\x01\x00",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(pq_witness.compact_size(value), expected)

    def test_negative_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.compact_size(-1)


class Bip360VectorTests(unittest.TestCase):
    """From bip-0360/ref-impl/common/tests/data/p2mr_construction.json."""

    def check(self, script_hex, control_hex, root_hex):
        root = pq_witness.p2mr_merkle_root(
            bytes.fromhex(script_hex), bytes.fromhex(control_hex))
        self.assertEqual(root.hex(), root_hex)

    def test_single_leaf(self):
        self.check(
            "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",
            "c1",
            "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        )

    def test_two_leaves_with_different_versions(self):
        root = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef"
        self.check(
            "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac",
            "c1f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a",
            root,
        )
        self.check(
            "06424950333431",
            "fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7",
            root,
        )


class ProposedWitnessTests(unittest.TestCase):
    def setUp(self):
        self.signature = bytes(pq_witness.ML_DSA_44_SIGNATURE_SIZE)
        self.public_key = bytes(pq_witness.ML_DSA_44_PUBLIC_KEY_SIZE)
        self.control = bytes([pq_witness.PLACEHOLDER_LEAF_VERSION | 1])

    def build(self, control=None):
        return pq_witness.build_mldsa44_p2mr_witness(
            self.signature, self.public_key, control or self.control)

    def test_depth_zero_witness_serialized_size(self):
        self.assertEqual(len(self.build()), 3745)

    def test_depth_one_adds_32_bytes(self):
        self.assertEqual(len(self.build(self.control + bytes(32))), 3777)

    def test_output_commits_to_the_public_key(self):
        def script_pubkey(key):
            script = pq_witness.mldsa44_leaf_script(key)
            root = pq_witness.p2mr_merkle_root(script, self.control)
            return pq_witness.p2mr_script_pubkey(root)

        attacker_key = b"\x01" + self.public_key[1:]
        self.assertNotEqual(script_pubkey(self.public_key), script_pubkey(attacker_key))

    def test_leaf_script_contains_the_key(self):
        script = pq_witness.mldsa44_leaf_script(self.public_key)
        self.assertEqual(len(script), 1316)
        self.assertEqual(script[:3], b"\x4d\x20\x05")
        self.assertEqual(script[3:-1], self.public_key)

    def test_wrong_signature_length_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(b"short", self.public_key, self.control)

    def test_wrong_public_key_length_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(self.signature, b"short", self.control)

    def test_malformed_control_block_rejected(self):
        for control in (b"\xc3\x00", b"\xc2", b"\xc1"):
            with self.subTest(control=control), self.assertRaises(ValueError):
                self.build(control)


if __name__ == "__main__":
    unittest.main()
