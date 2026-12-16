#!/usr/bin/env python3
"""Measure signing and verification time with the `cryptography` package.

Covers ML-DSA-44/65/87 and, for reference, ECDSA secp256k1 and Ed25519.
ECDSA here is generic OpenSSL, NOT libsecp256k1 as used by Bitcoin, so no
"faster than Bitcoin" ratio is printed.
"Parse+verify" loads the public key from bytes every time, which is what
validating inputs with unrelated keys costs.
Not covered: Schnorr (BIP-340), SLH-DSA, FN-DSA - the package does not offer them.
Numbers depend on the machine and are for relative comparison only.

Usage: python3 speed.py [--n 2000]
"""
import argparse
import os
import statistics
import time

from cryptography.hazmat.primitives import hashes, serialization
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


def raw(pk):
    return pk.public_bytes(serialization.Encoding.Raw,
                           serialization.PublicFormat.Raw)


def case_mldsa(cls_priv, cls_pub):
    sk = cls_priv.generate()
    pk = sk.public_key()
    pk_bytes = raw(pk)
    sig = sk.sign(MSG)
    return (
        (lambda: sk.sign(MSG)),
        (lambda: pk.verify(sig, MSG)),
        (lambda: cls_pub.from_public_bytes(pk_bytes).verify(sig, MSG)),
        len(sig),
    )


def case_ecdsa():
    sk = ec.generate_private_key(ec.SECP256K1())
    pk = sk.public_key()
    pk_bytes = pk.public_bytes(serialization.Encoding.X962,
                               serialization.PublicFormat.CompressedPoint)
    alg = ec.ECDSA(hashes.SHA256())
    sig = sk.sign(MSG, alg)

    def parse_verify():
        ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256K1(), pk_bytes).verify(sig, MSG, alg)

    return (
        (lambda: sk.sign(MSG, alg)),
        (lambda: pk.verify(sig, MSG, alg)),
        parse_verify,
        len(sig),
    )


def case_ed25519():
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    pk_bytes = raw(pk)
    sig = sk.sign(MSG)
    cls = ed25519.Ed25519PublicKey
    return (
        (lambda: sk.sign(MSG)),
        (lambda: pk.verify(sig, MSG)),
        (lambda: cls.from_public_bytes(pk_bytes).verify(sig, MSG)),
        len(sig),
    )


CASES = {
    "ECDSA secp256k1": case_ecdsa,
    "Ed25519": case_ed25519,
    "ML-DSA-44": lambda: case_mldsa(
        mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": lambda: case_mldsa(
        mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": lambda: case_mldsa(
        mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--n", type=positive, default=2000, help="operations per run")
    args = ap.parse_args()

    print(f"{args.n} ops per run, median of 5 runs\n")
    print("| Scheme | Signature, B | Sign, us | Verify, us | Parse+verify, us |")
    print("|---|---:|---:|---:|---:|")
    for name, make in CASES.items():
        sign, verify, parse_verify, size = make()
        print(f"| {name} | {size} | {bench(sign, args.n):.0f} | "
              f"{bench(verify, args.n):.0f} | "
              f"{bench(parse_verify, args.n):.0f} |")


if __name__ == "__main__":
    main()
