#!/usr/bin/env python3
"""Measure signing and verification time with the `cryptography` package.

Covers ML-DSA-44/65/87 and, for reference, ECDSA secp256k1 and Ed25519.
Not covered: Schnorr (BIP-340), SLH-DSA, FN-DSA - the package does not offer them.
Numbers depend on the machine and are for relative comparison only.

Usage: python3 speed.py [--n 2000]
"""
import argparse
import os
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

MSG = os.urandom(32)  # stands in for a transaction digest


def positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def bench(fn, n):
    for _ in range(min(50, n)):  # warm-up
        fn()
    runs = []
    for _ in range(5):
        t = time.perf_counter()
        for _ in range(n):
            fn()
        runs.append((time.perf_counter() - t) / n)
    return statistics.median(runs) * 1e6  # microseconds per operation


def case_mldsa(cls_priv):
    sk = cls_priv.generate()
    pk = sk.public_key()
    sig = sk.sign(MSG)
    pk.verify(sig, MSG)
    return (lambda: sk.sign(MSG)), (lambda: pk.verify(sig, MSG)), len(sig)


def case_ecdsa():
    sk = ec.generate_private_key(ec.SECP256K1())
    pk = sk.public_key()
    sig = sk.sign(MSG, ec.ECDSA(hashes.SHA256()))
    pk.verify(sig, MSG, ec.ECDSA(hashes.SHA256()))
    return (
        (lambda: sk.sign(MSG, ec.ECDSA(hashes.SHA256()))),
        (lambda: pk.verify(sig, MSG, ec.ECDSA(hashes.SHA256()))),
        len(sig),
    )


def case_ed25519():
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sig = sk.sign(MSG)
    pk.verify(sig, MSG)
    return (lambda: sk.sign(MSG)), (lambda: pk.verify(sig, MSG)), len(sig)


CASES = {
    "ECDSA secp256k1": case_ecdsa,
    "Ed25519": case_ed25519,
    "ML-DSA-44": lambda: case_mldsa(mldsa.MLDSA44PrivateKey),
    "ML-DSA-65": lambda: case_mldsa(mldsa.MLDSA65PrivateKey),
    "ML-DSA-87": lambda: case_mldsa(mldsa.MLDSA87PrivateKey),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--n", type=positive, default=2000, help="operations per run")
    args = ap.parse_args()

    rows = []
    for name, make in CASES.items():
        sign, verify, size = make()
        rows.append((name, size, bench(sign, args.n), bench(verify, args.n)))

    base = next(r[3] for r in rows if r[0] == "ECDSA secp256k1")
    print(f"{args.n} ops per run, median of 5 runs\n")
    print("| Scheme | Signature, B | Sign, us | Verify, us | Verify vs ECDSA |")
    print("|---|---:|---:|---:|---:|")
    for name, size, s, v in rows:
        print(f"| {name} | {size} | {s:.0f} | {v:.0f} | {v / base:.2f}x |")


if __name__ == "__main__":
    main()
