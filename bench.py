#!/usr/bin/env python3
"""Compare Bitcoin-like transaction sizes under explicit spend-path assumptions.

This is an analytical serializer/model, not Bitcoin consensus code and not a
prediction of network throughput. PQ and hybrid P2MR entries are hypothetical.
"""
import argparse
from dataclasses import dataclass

from tx_serialize import MAX_COMPACT_SIZE, serialize_transaction

BLOCK_WEIGHT = 4_000_000
BLOCK_SECONDS = 600
MAX_STANDARD_TX_WEIGHT = 400_000  # Bitcoin Core relay policy, not consensus

# Published fixed-size encodings. FN-DSA figures are Falcon-derived padded
# reference sizes, not a claim of FIPS 206 conformance.
SIGNATURE_SIZES = {
    "ECDSA-DER-plus-sighash-assumption": (33, 72),
    "BIP340-Schnorr": (32, 64),
    "ML-DSA-44": (1312, 2420),
    "ML-DSA-65": (1952, 3309),
    "ML-DSA-87": (2592, 4627),
    "SLH-DSA-SHA2-128s": (32, 7856),
    "SLH-DSA-SHA2-128f": (32, 17088),
    "FN-DSA-512-Falcon-padded-reference": (897, 666),
}


def compact_size_len(n: int) -> int:
    """Return the serialized length of a Bitcoin CompactSize integer."""
    if type(n) is not int or not 0 <= n <= MAX_COMPACT_SIZE:
        raise ValueError("CompactSize value must be an unsigned 64-bit integer")
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def p2mr_control_block_len(merkle_depth: int) -> int:
    if type(merkle_depth) is not int or not 0 <= merkle_depth <= 128:
        raise ValueError("P2MR Merkle depth must be an integer in [0, 128]")
    return 1 + 32 * merkle_depth


def taproot_control_block_len(merkle_depth: int) -> int:
    if type(merkle_depth) is not int or not 0 <= merkle_depth <= 128:
        raise ValueError("Taproot Merkle depth must be an integer in [0, 128]")
    return 33 + 32 * merkle_depth


def p2mr_script_path_witness(
    initial_stack_items: tuple[int, ...],
    leaf_script_len: int,
    merkle_depth: int = 0,
) -> tuple[int, ...]:
    """P2MR witness: initial stack, leaf script, then 1+32*depth control block."""
    if type(leaf_script_len) is not int or leaf_script_len < 0:
        raise ValueError("leaf_script_len must be a non-negative integer")
    return tuple(initial_stack_items) + (
        leaf_script_len,
        p2mr_control_block_len(merkle_depth),
    )


def taproot_script_path_witness(
    initial_stack_items: tuple[int, ...],
    leaf_script_len: int,
    merkle_depth: int = 0,
) -> tuple[int, ...]:
    """P2TR script-path witness includes a 33+32*depth control block."""
    if type(leaf_script_len) is not int or leaf_script_len < 0:
        raise ValueError("leaf_script_len must be a non-negative integer")
    return tuple(initial_stack_items) + (
        leaf_script_len,
        taproot_control_block_len(merkle_depth),
    )


def key_push_len(key_len: int) -> int:
    """Script bytes needed to push a public key of key_len bytes."""
    if key_len <= 75:
        return 1 + key_len
    if key_len <= 0xFF:
        return 2 + key_len  # OP_PUSHDATA1
    return 3 + key_len      # OP_PUSHDATA2


def pq_leaf_len(key_len: int) -> int:
    """<pk> plus an assumed 1-byte PQ CHECKSIG opcode.

    The key must be inside the leaf: P2MR commits to the script tree only,
    so a key supplied as a witness item would not be bound to the output.
    """
    return key_push_len(key_len) + 1


# <schnorr_pk> CHECKSIGVERIFY <pq_pk> CHECKPQSIG: both signatures must pass
HYBRID_LEAF_LEN = key_push_len(32) + 1 + pq_leaf_len(1312)


# SHRINCS draft v0.2.0 (github.com/SHRINCS/shrincs-bip). Signature sizes include
# its indicator byte; a stateful signature grows with the depth of the FXMSS
# leaf used (548..4615 B), a stateless one is fixed.
SHRINCS_PUBLIC_KEY = 48
SHRINCS_STATEFUL_MIN_SIG = 548
SHRINCS_STATELESS_SIG = 5777
# CHECKSIGMUX (leaf version 0xc2 draft): key = scheme flag + key, and the
# signature carries a mandatory sighash byte. No flag is assigned to SHRINCS.
MUX_KEY_LEN = 1 + SHRINCS_PUBLIC_KEY


def shrincs_scheme(name: str, sig_len: int, note: str) -> "Scheme":
    return Scheme(
        name,
        p2mr_script_path_witness((sig_len + 1,), pq_leaf_len(MUX_KEY_LEN), 0),
        34, "draft",
        note, 2, 1, "pq-script-path",
        pushed_key_len=MUX_KEY_LEN,
    )


@dataclass(frozen=True)
class Scheme:
    name: str
    witness_items: tuple[int, ...]
    script_pubkey_len: int
    status: str
    note: str
    witness_version: int
    initial_stack_count: int
    spend_path: str
    merkle_depth: int = 0
    pushed_key_len: int = 0  # largest key pushed by the leaf script


SCHEMES = {
    "ECDSA P2WPKH": Scheme(
        "ECDSA P2WPKH", (72, 33), 22, "deployed",
        "72-byte DER+sighash signature is a sizing assumption; real length varies",
        0, 2, "witness-v0-key-hash",
    ),
    "Schnorr Taproot key path": Scheme(
        "Schnorr Taproot key path", (64,), 34, "deployed",
        "64-byte default BIP-340 signature; output commits to the tweaked key",
        1, 1, "key-path",
    ),
    "Schnorr Taproot script path depth-zero": Scheme(
        "Schnorr Taproot script path depth-zero",
        taproot_script_path_witness((64,), 34, 0), 34, "deployed",
        "34-byte x-only CHECKSIG leaf; 33-byte P2TR control block",
        1, 1, "script-path",
    ),
    "Schnorr P2MR script path depth-zero": Scheme(
        "Schnorr P2MR script path depth-zero",
        p2mr_script_path_witness((64,), 34, 0), 34, "draft",
        "BIP-360 v0.13.0-style leaf; control byte 0xc1; P2MR remains a draft",
        2, 1, "script-path",
    ),
    "Schnorr P2MR script path depth-one": Scheme(
        "Schnorr P2MR script path depth-one",
        p2mr_script_path_witness((64,), 34, 1), 34, "draft",
        "Same leaf with one 32-byte Merkle sibling",
        2, 1, "script-path",
        1,
    ),
    "FN-DSA-512 / Falcon padded reference": Scheme(
        "FN-DSA-512 / Falcon padded reference",
        p2mr_script_path_witness((666,), pq_leaf_len(897), 0), 34, "pre-standard reference",
        "666-byte fixed padded signature and 897-byte public key; not FIPS 206",
        2, 1, "pq-script-path",
        pushed_key_len=897,
    ),
    "ML-DSA-44 P2MR": Scheme(
        "ML-DSA-44 P2MR",
        p2mr_script_path_witness((2420,), pq_leaf_len(1312), 0), 34, "hypothetical",
        "FIPS 204 sizes; key committed in leaf; placeholder 1-byte PQ opcode",
        2, 1, "pq-script-path",
        pushed_key_len=1312,
    ),
    "ML-DSA-65 P2MR": Scheme(
        "ML-DSA-65 P2MR",
        p2mr_script_path_witness((3309,), pq_leaf_len(1952), 0), 34, "hypothetical",
        "FIPS 204 sizes; key committed in leaf; placeholder 1-byte PQ opcode",
        2, 1, "pq-script-path",
        pushed_key_len=1952,
    ),
    "ML-DSA-87 P2MR": Scheme(
        "ML-DSA-87 P2MR",
        p2mr_script_path_witness((4627,), pq_leaf_len(2592), 0), 34, "hypothetical",
        "FIPS 204 sizes; key committed in leaf; placeholder 1-byte PQ opcode",
        2, 1, "pq-script-path",
        pushed_key_len=2592,
    ),
    "SLH-DSA-SHA2-128s P2MR": Scheme(
        "SLH-DSA-SHA2-128s P2MR",
        p2mr_script_path_witness((7856,), pq_leaf_len(32), 0), 34, "hypothetical",
        "FIPS 205 sizes; key committed in leaf; placeholder 1-byte PQ opcode",
        2, 1, "pq-script-path",
        pushed_key_len=32,
    ),
    "SLH-DSA-SHA2-128f P2MR": Scheme(
        "SLH-DSA-SHA2-128f P2MR",
        p2mr_script_path_witness((17088,), pq_leaf_len(32), 0), 34, "hypothetical",
        "FIPS 205 sizes; key committed in leaf; placeholder 1-byte PQ opcode",
        2, 1, "pq-script-path",
        pushed_key_len=32,
    ),
    "SHRINCS stateful (first signature) P2MR": shrincs_scheme(
        "SHRINCS stateful (first signature) P2MR", SHRINCS_STATEFUL_MIN_SIG,
        "Best case: needs signer state; size grows with leaf depth",
    ),
    "SHRINCS stateless P2MR": shrincs_scheme(
        "SHRINCS stateless P2MR", SHRINCS_STATELESS_SIG,
        "Fallback without signer state; 2^40 signature budget",
    ),
    "Hybrid Schnorr + ML-DSA-44 P2MR": Scheme(
        "Hybrid Schnorr + ML-DSA-44 P2MR",
        p2mr_script_path_witness((2420, 64), HYBRID_LEAF_LEN, 0), 34, "hypothetical",
        "Both keys committed in the leaf; both signatures required; not an opcode design",
        2, 2, "hybrid-script-path",
        pushed_key_len=1312,
    ),
}


def witness_serialized_size(items: tuple[int, ...] | list[int]) -> int:
    """Witness byte count, including stack count and every CompactSize prefix."""
    values = tuple(items)
    return compact_size_len(len(values)) + sum(
        compact_size_len(n) + n for n in values
    )


def transaction_sizes(
    witness_items: tuple[int, ...],
    script_pubkey_len: int,
    inputs: int = 1,
    outputs: int = 2,
    witness_version: int = 1,
):
    return serialize_transaction(
        witness_items, script_pubkey_len, inputs, outputs, witness_version
    )


def transaction_weight(
    witness_items: tuple[int, ...],
    script_pubkey_len: int,
    inputs: int = 1,
    outputs: int = 2,
    witness_version: int = 1,
) -> int:
    return transaction_sizes(
        witness_items, script_pubkey_len, inputs, outputs, witness_version
    ).weight


def results(inputs: int = 1, outputs: int = 2, depth: int = 0):
    """depth moves the leaf of the hypothetical PQ and hybrid rows only;
    reference rows keep the depth stated in their names."""
    if type(inputs) is not int or inputs < 1:
        raise ValueError("inputs must be a positive integer")
    if type(outputs) is not int or outputs < 1:
        raise ValueError("outputs must be a positive integer")
    control_len = p2mr_control_block_len(depth)
    baseline_scheme = SCHEMES["Schnorr Taproot key path"]
    baseline = transaction_weight(
        baseline_scheme.witness_items, baseline_scheme.script_pubkey_len,
        inputs, outputs, baseline_scheme.witness_version,
    )
    for scheme in SCHEMES.values():
        items, merkle_depth = scheme.witness_items, scheme.merkle_depth
        if scheme.spend_path in ("pq-script-path", "hybrid-script-path"):
            items, merkle_depth = (*items[:-1], control_len), depth
        serialized = transaction_sizes(
            items, scheme.script_pubkey_len,
            inputs, outputs, scheme.witness_version,
        )
        weight = serialized.weight
        capacity = BLOCK_WEIGHT // weight
        initial_stack = items[:scheme.initial_stack_count]
        yield {
            "name": scheme.name,
            "base_bytes": len(serialized.stripped),
            "total_bytes": len(serialized.total),
            "witness_bytes": len(serialized.total) - len(serialized.stripped),
            "weight": weight,
            "vsize": serialized.vsize,
            "ratio": weight / baseline,
            "per_block": capacity,
            "tps": capacity / BLOCK_SECONDS,
            "block_mb": capacity * len(serialized.total) / 1e6,
            "standard_weight": weight <= MAX_STANDARD_TX_WEIGHT,
            "status": scheme.status,
            "note": scheme.note,
            "spend_path": scheme.spend_path,
            "merkle_depth": merkle_depth,
            "max_initial_stack_item": max(initial_stack, default=0),
            "within_520_byte_element_limit": all(
                n <= 520 for n in (*initial_stack, scheme.pushed_key_len)
            ),
        }


def positive(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def tree_depth(value: str) -> int:
    try:
        n = int(value)
        p2mr_control_block_len(n)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer in [0, 128]") from exc
    return n


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", type=positive, default=1)
    parser.add_argument("--outputs", type=positive, default=2)
    parser.add_argument("--depth", type=tree_depth, default=0,
                        help="leaf depth for the PQ and hybrid P2MR rows")
    args = parser.parse_args()
    print(f"Inputs: {args.inputs}, outputs: {args.outputs}, "
          f"PQ leaf depth: {args.depth}")
    print("Capacity is a size-only upper bound; signature CPU/DoS cost is excluded.\n")
    print("| Scheme | WU | vB | vs Taproot key path | tx/block* | tx/s* | block MB* | 520B stack |")
    print("|---|---:|---:|---:|---:|---:|---:|---|")
    for row in results(args.inputs, args.outputs, args.depth):
        stack = "yes" if row["within_520_byte_element_limit"] else "NO"
        relay = "" if row["standard_weight"] else " (above 400k WU relay limit)"
        print(
            f"| {row['name']}{relay} | {row['weight']} | {row['vsize']} | "
            f"{row['ratio']:.2f}x | {row['per_block']} | {row['tps']:.3f} | {row['block_mb']:.2f} | {stack} |"
        )
    print("\n*One transaction type fills a 4,000,000-WU block; 600-second block interval. Not real-world throughput.")


if __name__ == "__main__":
    main()
