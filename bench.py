#!/usr/bin/env python3
"""Compare Bitcoin-like transaction sizes under explicit witness assumptions.

This is an analytical size model, not Bitcoin consensus code and not a
prediction of network throughput. PQ and hybrid P2MR entries require future
consensus rules; their witness layouts are hypothetical.
"""
import argparse
import math
from dataclasses import dataclass

from tx_serialize import serialize_transaction

BLOCK_WEIGHT = 4_000_000
BLOCK_SECONDS = 600


def compact_size_len(n: int) -> int:
    """Return the serialized length of a Bitcoin CompactSize integer."""
    if n < 0:
        raise ValueError("CompactSize cannot encode a negative integer")
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


@dataclass(frozen=True)
class Scheme:
    name: str
    witness_items: tuple[int, ...]
    script_pubkey_len: int
    status: str
    note: str
    witness_version: int = 1


SCHEMES = {
    "ECDSA P2WPKH": Scheme("ECDSA P2WPKH", (72, 33), 22, "deployed",
        "72-byte ECDSA signature assumption; public key in witness"),
    "Schnorr Taproot key path": Scheme("Schnorr Taproot key path", (64,), 34, "deployed",
        "64-byte default Schnorr signature; public key committed in output"),
    "Schnorr P2MR depth-zero": Scheme("Schnorr P2MR depth-zero", (64, 34, 1), 34, "draft reference",
        "BIP-360 v0.13.0-style script path; 34-byte leaf and 1-byte control block", witness_version=2),
    "ML-DSA-44 P2MR depth-zero": Scheme("ML-DSA-44 P2MR depth-zero", (2420, 1312, 1, 1), 34, "hypothetical",
        "FIPS 204 sizes; one-byte placeholder leaf and depth-zero control block", witness_version=2),
    "ML-DSA-65 P2MR depth-zero": Scheme("ML-DSA-65 P2MR depth-zero", (3309, 1952, 1, 1), 34, "hypothetical",
        "FIPS 204 sizes; one-byte placeholder leaf and depth-zero control block", witness_version=2),
    "ML-DSA-87 P2MR depth-zero": Scheme("ML-DSA-87 P2MR depth-zero", (4627, 2592, 1, 1), 34, "hypothetical",
        "FIPS 204 sizes; one-byte placeholder leaf and depth-zero control block", witness_version=2),
    "SLH-DSA-128s P2MR depth-zero": Scheme("SLH-DSA-128s P2MR depth-zero", (7856, 32, 1, 1), 34, "hypothetical",
        "FIPS 205 sizes; public key and signature in separate witness elements", witness_version=2),
    "SLH-DSA-128f P2MR depth-zero": Scheme("SLH-DSA-128f P2MR depth-zero", (17088, 32, 1, 1), 34, "hypothetical",
        "FIPS 205 sizes; public key and signature in separate witness elements", witness_version=2),
    "Hybrid Schnorr + ML-DSA-44 P2MR": Scheme(
        "Hybrid Schnorr + ML-DSA-44 P2MR", (64, 2420, 1312, 35, 1), 34, "hypothetical",
        "Separate signatures and ML-DSA key; 35-byte placeholder leaf", witness_version=2),
}


def witness_serialized_size(items: tuple[int, ...] | list[int]) -> int:
    """Serialize a witness stack's size, including item count and length prefixes."""
    if any(n < 0 for n in items):
        raise ValueError("Witness item lengths cannot be negative")
    return compact_size_len(len(items)) + sum(compact_size_len(n) + n for n in items)


def transaction_sizes(witness_items, script_pubkey_len: int, inputs: int = 1, outputs: int = 2, witness_version: int = 1):
    """Return a byte-serialized synthetic transaction and its exact size metrics."""
    return serialize_transaction(witness_items, script_pubkey_len, inputs, outputs, witness_version)


def transaction_weight(witness_items, script_pubkey_len: int, inputs: int = 1, outputs: int = 2, witness_version: int = 1) -> int:
    """Return BIP141 weight derived from serialized transaction byte lengths."""
    return transaction_sizes(witness_items, script_pubkey_len, inputs, outputs, witness_version).weight


def results(inputs: int = 1, outputs: int = 2):
    baseline_scheme = SCHEMES["Schnorr Taproot key path"]
    baseline = transaction_weight(baseline_scheme.witness_items, baseline_scheme.script_pubkey_len, inputs, outputs)
    for scheme in SCHEMES.values():
        serialized = transaction_sizes(scheme.witness_items, scheme.script_pubkey_len, inputs, outputs, scheme.witness_version)
        weight = serialized.weight
        capacity = BLOCK_WEIGHT // weight
        yield {
            "name": scheme.name, "base_bytes": len(serialized.stripped),
            "total_bytes": len(serialized.total), "weight": weight, "vsize": serialized.vsize,
            "ratio": weight / baseline, "per_block": capacity,
            "tps": capacity / BLOCK_SECONDS, "status": scheme.status, "note": scheme.note,
        }


def positive(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", type=positive, default=1)
    parser.add_argument("--outputs", type=positive, default=2)
    args = parser.parse_args()
    print(f"Inputs: {args.inputs}, outputs: {args.outputs}")
    print("Theoretical capacity only; excludes verification CPU/DoS limits.\n")
    print("| Scheme | WU | vB | vs Taproot | tx/block* | tx/s* | Status |")
    print("|---|---:|---:|---:|---:|---:|---|")
    for row in results(args.inputs, args.outputs):
        print(f"| {row['name']} | {row['weight']} | {row['vsize']} | {row['ratio']:.2f}x | {row['per_block']} | {row['tps']:.3f} | {row['status']} |")
    print("\n*Upper-bound arithmetic: one transaction type fills a 4,000,000-WU block; 600-second block interval. Not real-world throughput.")


if __name__ == "__main__":
    main()
