#!/usr/bin/env python3
"""Size model: how post-quantum signatures change a Bitcoin-like transaction.

This is a HYPOTHETICAL model for comparison, not BIP-360 and not valid on any
network today. Standard library only.

Usage: python3 bench.py [--inputs 1] [--outputs 2]
"""
import argparse
import math

BLOCK_WEIGHT = 4_000_000
BLOCK_SECONDS = 600

# name: (witness items in bytes, scriptPubKey length, status)
# Each witness is modeled as [signature, public key], except Taproot key path,
# where the public key already sits in the output.
SCHEMES = {
    "ECDSA P2WPKH": ([72, 33], 22, "used today"),
    "Schnorr Taproot": ([64], 34, "used today"),
    "Schnorr P2MR (BIP-360)": ([64, 34, 33], 34, "BIP-360 draft v0.13.0; depth 1"),
    "FN-DSA-512 (Falcon)": ([666, 897], 34, "FIPS 206 not final"),
    "ML-DSA-44": ([2420, 1312], 34, "FIPS 204"),
    "ML-DSA-65": ([3309, 1952], 34, "FIPS 204"),
    "ML-DSA-87": ([4627, 2592], 34, "FIPS 204"),
    "SLH-DSA-128s": ([7856, 32], 34, "FIPS 205"),
    "SLH-DSA-128f": ([17088, 32], 34, "FIPS 205"),
    "Hybrid Schnorr+ML-DSA-44": ([64, 32, 2420, 1312], 34, "model"),
}


def varint(n: int) -> int:
    """Length in bytes of a Bitcoin CompactSize integer."""
    if n < 0:
        raise ValueError("CompactSize cannot encode a negative integer")
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def tx_weight(witness, spk_len: int, inputs: int, outputs: int) -> int:
    # version + input count + inputs + output count + outputs + locktime
    base = (
        4
        + varint(inputs) + inputs * (36 + 1 + 4)
        + varint(outputs) + outputs * (8 + varint(spk_len) + spk_len)
        + 4
    )
    per_input = varint(len(witness)) + sum(varint(n) + n for n in witness)
    wit = 2 + inputs * per_input  # 2 = segwit marker and flag
    return base * 4 + wit


def results(inputs: int, outputs: int):
    baseline = tx_weight(*SCHEMES["Schnorr Taproot"][:2], inputs, outputs)
    for name, (witness, spk_len, status) in SCHEMES.items():
        weight = tx_weight(witness, spk_len, inputs, outputs)
        per_block = BLOCK_WEIGHT // weight
        yield {
            "name": name,
            "vsize": math.ceil(weight / 4),
            "ratio": weight / baseline,
            "per_block": per_block,
            "tps": per_block / BLOCK_SECONDS,
            "status": status,
        }


def positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", type=positive, default=1)
    parser.add_argument("--outputs", type=positive, default=2)
    args = parser.parse_args()

    print(f"Inputs: {args.inputs}, outputs: {args.outputs}\n")
    print("| Scheme | vB | vs Taproot | tx/block | tx/s | Status |")
    print("|---|---:|---:|---:|---:|---|")
    for r in results(args.inputs, args.outputs):
        print(
            f"| {r['name']} | {r['vsize']} | {r['ratio']:.1f}x | "
            f"{r['per_block']} | {r['tps']:.2f} | {r['status']} |"
        )


if __name__ == "__main__":
    main()
