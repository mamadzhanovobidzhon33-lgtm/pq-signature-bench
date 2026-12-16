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


class ProposedWitnessTests(unittest.TestCase):
    def setUp(self):
        self.signature = bytes(pq_witness.ML_DSA_44_SIGNATURE_SIZE)
        self.public_key = bytes(pq_witness.ML_DSA_44_PUBLIC_KEY_SIZE)
        self.leaf_script = b"\x01"  # Placeholder byte; not an assigned opcode.
        self.control_block = b"\x01"  # Depth zero under BIP-360 draft v0.13.0.

    def test_depth_zero_witness_serialized_size(self):
        witness = pq_witness.build_mldsa44_p2mr_witness(
            self.signature, self.public_key, self.leaf_script, self.control_block
        )
        self.assertEqual(len(witness), 4743)

    def test_depth_one_adds_32_bytes(self):
        depth_one_control = self.control_block + bytes(32)
        witness = pq_witness.build_mldsa44_p2mr_witness(
            self.signature, self.public_key, self.leaf_script, depth_one_control
        )
        self.assertEqual(len(witness), 4775)

    def test_wrong_signature_length_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(
                b"short", self.public_key, self.leaf_script, self.control_block
            )

    def test_wrong_public_key_length_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(
                self.signature, b"short", self.leaf_script, self.control_block
            )

    def test_malformed_control_block_rejected(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(
                self.signature, self.public_key, self.leaf_script, b"\x00\x00"
            )

    def test_control_byte_low_bit_must_be_one(self):
        with self.assertRaises(ValueError):
            pq_witness.build_mldsa44_p2mr_witness(
                self.signature, self.public_key, self.leaf_script, b"\x00"
            )


if __name__ == "__main__":
    unittest.main()
