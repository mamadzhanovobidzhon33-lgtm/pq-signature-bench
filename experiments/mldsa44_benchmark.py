#!/usr/bin/env python3
"""Reproducible ML-DSA-44 sign/verify microbenchmark using liboqs-python.

This is a standalone cryptographic experiment, not Bitcoin consensus code.
No private key, public key, or signature bytes are written to disk or printed.
"""
from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import time
from pathlib import Path

import oqs


ALGORITHM = "ML-DSA-44"
EXPECTED_PUBLIC_KEY_BYTES = 1312
EXPECTED_SIGNATURE_BYTES = 2420


def percentile(values: list[int], fraction: float) -> int:
    ordered = sorted(values)
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[index]


def summarize(values: list[int]) -> dict[str, float]:
    return {
        "median_ms": statistics.median(values) / 1_000_000,
        "p95_ms": percentile(values, 0.95) / 1_000_000,
        "min_ms": min(values) / 1_000_000,
        "max_ms": max(values) / 1_000_000,
    }


def timed_ns(operation) -> tuple[object, int]:
    start = time.perf_counter_ns()
    result = operation()
    return result, time.perf_counter_ns() - start


def run(iterations: int) -> dict:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

    enabled = oqs.get_enabled_sig_mechanisms()
    if ALGORITHM not in enabled:
        raise RuntimeError(
            f"{ALGORITHM} is not enabled in this liboqs build; enabled signatures: {enabled}"
        )

    message = (
        b"pq-signature-bench: ML-DSA-44 experiment v1\x00"
        b"transaction-like fixed message; not a Bitcoin sighash"
    )

    with oqs.Signature(ALGORITHM) as signer, oqs.Signature(ALGORITHM) as verifier:
        public_key, keygen_ns = timed_ns(signer.generate_keypair)
        details = dict(signer.details)

        if len(public_key) != EXPECTED_PUBLIC_KEY_BYTES:
            raise RuntimeError(f"unexpected public key size: {len(public_key)}")
        if details.get("length_signature") != EXPECTED_SIGNATURE_BYTES:
            raise RuntimeError(
                f"unexpected maximum signature size: {details.get('length_signature')}"
            )

        # Warm-up avoids treating first-call initialization as steady-state timing.
        warmup_signature = signer.sign(message)
        if not verifier.verify(message, warmup_signature, public_key):
            raise RuntimeError("warm-up signature did not verify")

        sign_times: list[int] = []
        verify_times: list[int] = []
        last_signature = warmup_signature

        for _ in range(iterations):
            signature, elapsed = timed_ns(lambda: signer.sign(message))
            sign_times.append(elapsed)
            if len(signature) != EXPECTED_SIGNATURE_BYTES:
                raise RuntimeError(f"unexpected signature size: {len(signature)}")
            valid, elapsed = timed_ns(
                lambda: verifier.verify(message, signature, public_key)
            )
            verify_times.append(elapsed)
            if not valid:
                raise RuntimeError("valid signature was rejected")
            last_signature = signature

        tampered_message = message + b"!"
        tampered_message_rejected = not verifier.verify(
            tampered_message, last_signature, public_key
        )

        tampered_signature = bytearray(last_signature)
        tampered_signature[len(tampered_signature) // 2] ^= 1
        tampered_signature_rejected = not verifier.verify(
            message, bytes(tampered_signature), public_key
        )

        if not tampered_message_rejected or not tampered_signature_rejected:
            raise RuntimeError("tampering test unexpectedly accepted invalid data")

        return {
            "experiment": "ML-DSA-44 sign/verify microbenchmark",
            "classification": "standalone experiment; not Bitcoin consensus validation",
            "algorithm": ALGORITHM,
            "iterations": iterations,
            "message_bytes": len(message),
            "public_key_bytes": len(public_key),
            "signature_bytes": len(last_signature),
            "key_generation_ms": keygen_ns / 1_000_000,
            "sign": summarize(sign_times),
            "verify": summarize(verify_times),
            "negative_tests": {
                "modified_message_rejected": tampered_message_rejected,
                "modified_signature_rejected": tampered_signature_rejected,
            },
            "implementation": {
                "liboqs_python_version": oqs.oqs_python_version(),
                "liboqs_version": oqs.oqs_version(),
                "mechanism_details": details,
            },
            "environment": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "machine": platform.machine(),
                "processor": platform.processor() or "not reported",
            },
            "note": (
                "Timings are specific to this runner and build. They are not a "
                "consensus cost model or a Bitcoin transaction benchmark."
            ),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    result = run(args.iterations)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
