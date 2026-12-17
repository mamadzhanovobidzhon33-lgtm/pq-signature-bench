#!/usr/bin/env python3
"""Primitive-level signature benchmarks with a real BIP-340 baseline.

BIP-340 uses coincurve/libsecp256k1. ML-DSA uses cryptography when available.
SLH-DSA and the pre-standard Falcon-512 reference can be added through
liboqs-python when those mechanisms are enabled in the installed liboqs build.

These are implementation-specific microbenchmarks over one fixed 32-byte
message, not Bitcoin transaction-validation or full-node benchmarks.
"""
import argparse
import importlib.metadata
import platform
import statistics
import sys
import time

MESSAGE = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
)
AUX_RANDOMNESS = bytes(32)  # BIP-340 test-style fixed aux randomness for repeatability.


def positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def measure(operation, n: int, repeats: int) -> dict[str, float]:
    warmup_count = min(20, n) if repeats > 1 else 0
    for _ in range(warmup_count):
        operation()
    samples = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        for _ in range(n):
            operation()
        elapsed = time.perf_counter_ns() - start
        samples.append(elapsed / n / 1000.0)
    return {
        "median_us": statistics.median(samples),
        "min_us": min(samples),
        "max_us": max(samples),
    }


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def make_bip340_case():
    try:
        from coincurve import PrivateKey, PublicKeyXOnly
    except ImportError as exc:
        raise RuntimeError(
            "BIP-340 baseline requires coincurve. Install requirements-speed.txt"
        ) from exc

    def keygen():
        return PrivateKey()

    secret = keygen()
    xonly = secret.public_key.format()[1:]
    public = PublicKeyXOnly(xonly)
    signature = secret.sign_schnorr(MESSAGE, aux_randomness=AUX_RANDOMNESS)

    def sign():
        return secret.sign_schnorr(MESSAGE, aux_randomness=AUX_RANDOMNESS)

    def verify():
        return public.verify(signature, MESSAGE)

    wrong_message = bytes((MESSAGE[0] ^ 1,)) + MESSAGE[1:]
    if len(signature) != 64 or not verify() or public.verify(signature, wrong_message):
        raise RuntimeError("BIP-340 self-test failed")
    return {
        "name": "Schnorr BIP-340",
        "backend": f"coincurve {package_version('coincurve')} / libsecp256k1",
        "keygen": keygen,
        "sign": sign,
        "verify": verify,
        "public_key_bytes": len(xonly),
        "signature_bytes": len(signature),
    }


def make_cryptography_mldsa_cases():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except (ImportError, AttributeError):
        return []

    cases = []
    for name, key_class in (
        ("ML-DSA-44", getattr(mldsa, "MLDSA44PrivateKey", None)),
        ("ML-DSA-65", getattr(mldsa, "MLDSA65PrivateKey", None)),
        ("ML-DSA-87", getattr(mldsa, "MLDSA87PrivateKey", None)),
    ):
        if key_class is None:
            continue
        secret = key_class.generate()
        public = secret.public_key()
        signature = secret.sign(MESSAGE)
        def verify(pk=public, sig=signature):
            try:
                pk.verify(sig, MESSAGE)
            except InvalidSignature:
                return False
            return True

        wrong_message = bytes((MESSAGE[0] ^ 1,)) + MESSAGE[1:]
        try:
            public.verify(signature, wrong_message)
        except InvalidSignature:
            invalid_rejected = True
        else:
            invalid_rejected = False
        public_bytes = public.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

        def make_case(label, cls, sk, pk, sig, pk_bytes, verify_fn):
            return {
                "name": label,
                "backend": f"cryptography {package_version('cryptography')}",
                "keygen": cls.generate,
                "sign": lambda: sk.sign(MESSAGE),
                "verify": verify_fn,
                "public_key_bytes": pk_bytes,
                "signature_bytes": len(sig),
            }

        expected_sizes = {
            "ML-DSA-44": (1312, 2420),
            "ML-DSA-65": (1952, 3309),
            "ML-DSA-87": (2592, 4627),
        }[name]
        if (len(public_bytes), len(signature)) != expected_sizes or not verify() or not invalid_rejected:
            raise RuntimeError(f"{name} self-test or size check failed")
        cases.append(make_case(name, key_class, secret, public, signature, len(public_bytes), verify))
    return cases


def make_liboqs_cases():
    try:
        import oqs
    except ImportError:
        return [], ["liboqs-python is not installed"], None

    enabled = set(oqs.get_enabled_sig_mechanisms())
    wanted = (
        ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"),
        ("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f"),
        ("Falcon-padded-512", "Falcon-512 padded (pre-standard reference)"),
    )
    cases = []
    skipped = []
    for mechanism, label in wanted:
        if mechanism not in enabled:
            skipped.append(f"{mechanism}: not enabled in this liboqs build")
            continue
        signer = oqs.Signature(mechanism)
        public_bytes = signer.generate_keypair()
        signature = signer.sign(MESSAGE)
        verifier = oqs.Signature(mechanism)
        def verify(verify_context=verifier, sig=signature, pk=public_bytes):
            return verify_context.verify(MESSAGE, sig, pk)

        wrong_message = bytes((MESSAGE[0] ^ 1,)) + MESSAGE[1:]
        invalid_rejected = not verifier.verify(wrong_message, signature, public_bytes)
        expected_sizes = {
            "SLH-DSA-SHA2-128s": (32, 7856),
            "SLH-DSA-SHA2-128f": (32, 17088),
            "Falcon-padded-512": (897, 666),
        }[mechanism]
        if (len(public_bytes), len(signature)) != expected_sizes or not verify() or not invalid_rejected:
            raise RuntimeError(f"{mechanism} self-test or size check failed")

        def make_case(algorithm, display, sign_context, verify_context, pk, sig, verify_fn):
            return {
                "name": display,
                "backend": (
                    f"liboqs-python {package_version('liboqs-python')} / "
                    f"liboqs {sign_context.details.get('version', 'unknown')} ({algorithm})"
                ),
                "keygen": lambda: _oqs_keygen(oqs, algorithm),
                "sign": lambda: sign_context.sign(MESSAGE),
                "verify": verify_fn,
                "public_key_bytes": len(pk),
                "signature_bytes": len(sig),
                "cleanup": lambda: (sign_context.free(), verify_context.free()),
            }

        cases.append(make_case(mechanism, label, signer, verifier, public_bytes, signature, verify))
    return cases, skipped, oqs.destroy


def _oqs_keygen(oqs_module, algorithm: str):
    with oqs_module.Signature(algorithm) as temporary:
        return temporary.generate_keypair()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--n", type=positive, default=200, help="operations per timed batch")
    parser.add_argument("--repeats", type=positive, default=7, help="timed batches per operation")
    parser.add_argument(
        "--include-oqs", action="store_true",
        help="include SLH-DSA and Falcon-512 if enabled in liboqs",
    )
    args = parser.parse_args()

    processor = platform.processor() or "unknown"
    print(
        f"Python: {sys.version.split()[0]} | OS: {platform.platform()} | "
        f"machine: {platform.machine()} | processor: {processor}"
    )
    print(f"Message: fixed {len(MESSAGE)}-byte digest | n={args.n} | repeats={args.repeats}")
    print("BIP-340 aux randomness: fixed all-zero 32 bytes (repeatable benchmark mode).\n")

    cases = [make_bip340_case()]
    cases.extend(make_cryptography_mldsa_cases())
    skipped = []
    oqs_destroy = None
    if args.include_oqs:
        oqs_cases, skipped, oqs_destroy = make_liboqs_cases()
        cases.extend(oqs_cases)

    rows = []
    try:
        for case in cases:
            row = {
                "name": case["name"],
                "backend": case["backend"],
                "public_key_bytes": case["public_key_bytes"],
                "signature_bytes": case["signature_bytes"],
                "keygen": measure(case["keygen"], args.n, args.repeats),
                "sign": measure(case["sign"], args.n, args.repeats),
                "verify": measure(case["verify"], args.n, args.repeats),
            }
            rows.append(row)
    finally:
        for case in cases:
            cleanup = case.get("cleanup")
            if cleanup is not None:
                cleanup()
        if oqs_destroy is not None:
            oqs_destroy()

    baseline = next(row["verify"]["median_us"] for row in rows if row["name"] == "Schnorr BIP-340")
    print("| Scheme | Backend | PK B | Sig B | Keygen µs med [min-max] | Sign µs med [min-max] | Verify µs med [min-max] | Verify / BIP-340 |")
    print("|---|---|---:|---:|---:|---:|---:|---:|")
    for row in rows:
        def fmt(metric):
            item = row[metric]
            return f"{item['median_us']:.1f} [{item['min_us']:.1f}-{item['max_us']:.1f}]"
        print(
            f"| {row['name']} | {row['backend']} | {row['public_key_bytes']} | "
            f"{row['signature_bytes']} | {fmt('keygen')} | {fmt('sign')} | "
            f"{fmt('verify')} | {row['verify']['median_us'] / baseline:.2f}x |"
        )
    print("\nMedian/min/max are across batch averages, not per-operation latency percentiles.")
    if skipped:
        print("\nSkipped optional liboqs algorithms:")
        for reason in skipped:
            print(f"- {reason}")
    if not any(row["name"].startswith("ML-DSA") for row in rows):
        print("\nWARNING: cryptography ML-DSA API unavailable; only BIP-340 was measured.")

    print(
        "\nInterpretation limits: this measures primitive calls in different libraries. "
        "It excludes Bitcoin sighash construction, script interpreter overhead, "
        "batching, cache effects, adversarial inputs, node-level DoS accounting, "
        "and end-to-end block validation."
    )


if __name__ == "__main__":
    main()
