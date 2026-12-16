import unittest

import bench


def compact(n):
    """Reference CompactSize encoder, independent of bench.varint."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def serialize(witnesses, spks, with_witness):
    """Build real SegWit transaction bytes filled with zeros."""
    out = bytes(4) + (b"\x00\x01" if with_witness else b"")
    out += compact(len(witnesses))
    out += (bytes(36) + compact(0) + bytes(4)) * len(witnesses)
    out += compact(len(spks))
    for n in spks:
        out += bytes(8) + compact(n) + bytes(n)
    if with_witness:
        for items in witnesses:
            out += compact(len(items))
            for n in items:
                out += compact(n) + bytes(n)
    return out + bytes(4)


def row(name, inputs=1, outputs=2, depth=0):
    return next(r for r in bench.results(inputs, outputs, depth)
                if r["name"] == name)


class EncodingTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        cases = {0: 1, 252: 1, 253: 3, 65535: 3, 65536: 5,
                 4294967295: 5, 4294967296: 9, 2**64 - 1: 9}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(bench.varint(value), expected)

    def test_compact_size_range(self):
        for value in (-1, 2**64):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bench.varint(value)

    def test_push_size_boundaries(self):
        for n, size in {32: 33, 75: 76, 76: 78, 255: 257, 256: 259,
                        65535: 65538, 65536: 65541}.items():
            with self.subTest(n=n):
                self.assertEqual(bench.push_size(n), size)

    def test_control_block(self):
        self.assertEqual(bench.control_block_size(0), 1)
        self.assertEqual(bench.control_block_size(128), 4097)
        for depth in (-1, 129):
            with self.subTest(depth=depth), self.assertRaises(ValueError):
                bench.control_block_size(depth)


class WeightTests(unittest.TestCase):
    def test_weight_matches_real_serialization(self):
        for name, scheme in bench.SCHEMES.items():
            for inputs, outputs, depth in ((1, 2, 0), (3, 1, 2), (253, 253, 8)):
                with self.subTest(name=name, inputs=inputs, depth=depth):
                    witnesses = [bench.witness_items(scheme, depth)] * inputs
                    spks = [bench.spk_size(scheme)] * outputs
                    expected = (3 * len(serialize(witnesses, spks, False))
                                + len(serialize(witnesses, spks, True)))
                    self.assertEqual(bench.tx_weight(witnesses, spks), expected)

    def test_mixed_inputs(self):
        witnesses = [
            bench.witness_items(bench.SCHEMES["Schnorr P2TR key path"]),
            bench.witness_items(bench.SCHEMES["ML-DSA-44"]),
        ]
        spks = [34, 22]
        expected = (3 * len(serialize(witnesses, spks, False))
                    + len(serialize(witnesses, spks, True)))
        self.assertEqual(bench.tx_weight(witnesses, spks), expected)

    def test_empty_transaction_is_rejected(self):
        with self.assertRaises(ValueError):
            bench.tx_weight([], [34])
        with self.assertRaises(ValueError):
            bench.tx_weight([[64]], [])

    def test_known_vsizes(self):
        for name, depth, vsize in (
            ("ECDSA P2WPKH", 0, 141),
            ("Schnorr P2TR key path", 0, 154),
            ("Schnorr P2MR leaf", 0, 164),
            ("Schnorr P2MR leaf", 1, 172),
        ):
            with self.subTest(name=name, depth=depth):
                self.assertEqual(row(name, depth=depth)["vsize"], vsize)

    def test_each_tree_level_costs_32_bytes(self):
        a = row("ML-DSA-44", depth=1)["weight"]
        b = row("ML-DSA-44", depth=2)["weight"]
        self.assertEqual(b - a, 32)


class LimitTests(unittest.TestCase):
    def test_element_limit(self):
        self.assertTrue(row("Schnorr P2MR leaf")["fits_520"])
        for name in ("FN-DSA-512", "ML-DSA-44", "SLH-DSA-128s",
                     "Hybrid Schnorr+ML-DSA-44"):
            with self.subTest(name=name):
                self.assertFalse(row(name)["fits_520"])

    def test_standard_weight_limit(self):
        self.assertTrue(row("SLH-DSA-128f", inputs=20)["standard_weight"])
        self.assertFalse(row("SLH-DSA-128f", inputs=25)["standard_weight"])

    def test_block_never_exceeds_weight_limit_in_bytes(self):
        for r in bench.results(1, 2):
            with self.subTest(name=r["name"]):
                self.assertLessEqual(r["block_mb"], 4.0)
                self.assertLessEqual(r["per_block"] * r["weight"],
                                     bench.BLOCK_WEIGHT)


if __name__ == "__main__":
    unittest.main()
