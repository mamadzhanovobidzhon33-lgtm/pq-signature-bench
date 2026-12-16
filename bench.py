#!/usr/bin/env python3
"""Size model: how post-quantum signatures change a Bitcoin-like transaction.

ECDSA P2WPKH and Schnorr P2TR follow today's consensus rules. The P2MR Schnorr
rows follow the BIP-360 draft (not activated). Every post-quantum row is
HYPOTHETICAL: no Bitcoin opcode verifies these signatures, and most of their
keys and signatures exceed the 520-byte stack element limit of BIP-342.
Standard library only.

Usage: python3 bench.py [--inputs 1] [--outputs 2] [--depth 0]
"""
import argparse
import math
from typing import NamedTuple

BLOCK_WEIGHT = 4_000_000
BLOCK_SECONDS = 600
WITNESS_SCALE = 4
MAX_ELEMENT = 520                # BIP-342: initial stack items and pushes
MAX_STANDARD_TX_WEIGHT = 400_000  # Bitcoin Core relay policy, not consensus
MAX_DEPTH = 128                  # BIP-341 / BIP-360 script tree depth

SCHNORR_SIG, XONLY_PK = 64, 32   # BIP-340, SIGHASH_DEFAULT


class Scheme(NamedTuple):
    kind: str    # p2wpkh | p2tr | leaf | hybrid
    sig: int     # signature bytes (for hybrid: the post-quantum one)
    pk: int      # public key bytes (for hybrid: the post-quantum one)
    status: str


SCHEMES = {
    # 72 = DER signature + sighash byte, upper bound with low-S (71 is typical)
    "ECDSA P2WPKH": Scheme("p2wpkh", 72, 33, "consensus"),
    "Schnorr P2TR key path": Scheme("p2tr", SCHNORR_SIG, XONLY_PK, "consensus"),
    "Schnorr P2MR leaf": Scheme("leaf", SCHNORR_SIG, XONLY_PK, "BIP-360 draft"),
    # FN-DSA sizes are Falcon padded signatures; FIPS 206 may change them
    "FN-DSA-512": Scheme("leaf", 666, 897, "hypothetical, FIPS 206 not final"),
    "FN-DSA-1024": Scheme("leaf", 1280, 1793, "hypothetical, FIPS 206 not final"),
    "ML-DSA-44": Scheme("leaf", 2420, 1312, "hypothetical, FIPS 204"),
    "ML-DSA-65": Scheme("leaf", 3309, 1952, "hypothetical, FIPS 204"),
    "ML-DSA-87": Scheme("leaf", 4627, 2592, "hypothetical, FIPS 204"),
    "SLH-DSA-128s": Scheme("leaf", 7856, 32, "hypothetical, FIPS 205"),
    "SLH-DSA-128f": Scheme("leaf", 17088, 32, "hypothetical, FIPS 205"),
    "Hybrid Schnorr+ML-DSA-44": Scheme("hybrid", 2420, 1312, "hypothetical"),
}


def varint(n: int) -> int:
    """Length in bytes of a Bitcoin CompactSize integer."""
    if not 0 <= n <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("CompactSize encodes unsigned 64-bit integers only")
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def push_size(n: int) -> int:
    """Script bytes needed to push n (>= 2) bytes of data."""
    if n <= 75:
        return 1 + n
    if n <= 0xFF:
        return 2 + n  # OP_PUSHDATA1
    if n <= 0xFFFF:
        return 3 + n  # OP_PUSHDATA2
    return 5 + n      # OP_PUSHDATA4


def control_block_size(depth: int) -> int:
    """P2MR control block: control byte plus the Merkle path."""
    if not 0 <= depth <= MAX_DEPTH:
        raise ValueError(f"depth must be between 0 and {MAX_DEPTH}")
    return 1 + 32 * depth


def witness_items(scheme: Scheme, depth: int = 0) -> list:
    """Byte lengths of the witness stack items of one input."""
    if scheme.kind == "p2wpkh":
        return [scheme.sig, scheme.pk]
    if scheme.kind == "p2tr":
        return [scheme.sig]
    if scheme.kind == "leaf":
        # <pk> OP_CHECKSIG(-like, assumed 1 byte)
        script = push_size(scheme.pk) + 1
        return [scheme.sig, script, control_block_size(depth)]
    if scheme.kind == "hybrid":
        # <schnorr_pk> OP_CHECKSIGVERIFY <pq_pk> OP_CHECKPQSIG : both must pass
        script = push_size(XONLY_PK) + 1 + push_size(scheme.pk) + 1
        return [scheme.sig, SCHNORR_SIG, script, control_block_size(depth)]
    raise ValueError(f"unknown scheme kind: {scheme.kind}")


def spk_size(scheme: Scheme) -> int:
    """scriptPubKey length: 22 for P2WPKH, 34 for a 32-byte witness program."""
    return 22 if scheme.kind == "p2wpkh" else 34


def stripped_size(inputs: int, output_spks) -> int:
    """Non-witness serialization of a SegWit spend (empty scriptSig)."""
    if inputs < 1 or not output_spks:
        raise ValueError("a transaction needs at least one input and one output")
    return (
        4                                      # nVersion
        + varint(inputs) + inputs * (36 + 1 + 4)
        + varint(len(output_spks))
        + sum(8 + varint(n) + n for n in output_spks)
        + 4                                    # nLockTime
    )


def witness_size(witnesses) -> int:
    """Marker, flag and the witness stack of every input."""
    return 2 + sum(
        varint(len(items)) + sum(varint(n) + n for n in items)
        for items in witnesses
    )


def tx_weight(witnesses, output_spks) -> int:
    """BIP-141 weight. `witnesses` holds one list of item lengths per input,
    so inputs of different schemes can be mixed."""
    return (
        WITNESS_SCALE * stripped_size(len(witnesses), output_spks)
        + witness_size(witnesses)
    )


def fits_element_limit(scheme: Scheme, depth: int = 0) -> bool:
    """True if no stack item or pushed key exceeds 520 bytes.

    The leaf script and control block are exempt from the item limit.
    """
    if scheme.kind in ("p2wpkh", "p2tr"):
        return True
    return scheme.sig <= MAX_ELEMENT and scheme.pk <= MAX_ELEMENT


def results(inputs: int, outputs: int, depth: int = 0):
    def measure(scheme):
        witnesses = [witness_items(scheme, depth)] * inputs
        spks = [spk_size(scheme)] * outputs
        weight = tx_weight(witnesses, spks)
        total = stripped_size(inputs, spks) + witness_size(witnesses)
        return weight, total

    baseline = measure(SCHEMES["Schnorr P2TR key path"])[0]
    for name, scheme in SCHEMES.items():
        weight, total = measure(scheme)
        per_block = BLOCK_WEIGHT // weight
        yield {
            "name": name,
            "weight": weight,
            "vsize": math.ceil(weight / WITNESS_SCALE),
            "ratio": weight / baseline,
            "per_block": per_block,
            "tps": per_block / BLOCK_SECONDS,
            "block_mb": per_block * total / 1e6,
            "standard_weight": weight <= MAX_STANDARD_TX_WEIGHT,
            "fits_520": fits_element_limit(scheme, depth),
            "status": scheme.status,
        }


def positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def tree_depth(value: str) -> int:
    n = int(value)
    if not 0 <= n <= MAX_DEPTH:
        raise argparse.ArgumentTypeError(f"must be between 0 and {MAX_DEPTH}")
    return n


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inputs", type=positive, default=1)
    parser.add_argument("--outputs", type=positive, default=2)
    parser.add_argument("--depth", type=tree_depth, default=0,
                        help="depth of the spent leaf in the P2MR script tree")
    args = parser.parse_args()

    print(f"Inputs: {args.inputs}, outputs: {args.outputs}, "
          f"leaf depth: {args.depth}\n")
    print("| Scheme | vB | vs P2TR | tx/block | tx/s | block MB "
          "| <=520 B | Status |")
    print("|---|---:|---:|---:|---:|---:|---|---|")
    for r in results(args.inputs, args.outputs, args.depth):
        note = "" if r["standard_weight"] else " (above 400k WU relay limit)"
        print(
            f"| {r['name']} | {r['vsize']} | {r['ratio']:.2f}x | "
            f"{r['per_block']} | {r['tps']:.2f} | {r['block_mb']:.2f} | "
            f"{'yes' if r['fits_520'] else 'no'} | {r['status']}{note} |"
        )


if __name__ == "__main__":
    main()
