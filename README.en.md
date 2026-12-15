# PQ Signature Bench

[Русская версия](README.md)

How much does a Bitcoin-like transaction grow if its signature is replaced with a post-quantum one?

This is a comparison model. It does not implement BIP-360, does not create real transactions, and does not protect any funds.

## Run

Python 3 only, no dependencies.

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2

## Result: 1 input, 2 outputs

| Scheme | vB | vs Taproot | tx per block | tx/s | Status |
|---|---:|---:|---:|---:|---|
| ECDSA P2WPKH | 141 | 0.9x | 7117 | 11.86 | in use |
| Schnorr Taproot | 154 | 1.0x | 6493 | 10.82 | in use |
| FN-DSA-512 (Falcon) | 530 | 3.4x | 1886 | 3.14 | FIPS 206 not final |
| ML-DSA-44 | 1073 | 7.0x | 932 | 1.55 | FIPS 204 |
| ML-DSA-65 | 1455 | 9.4x | 687 | 1.15 | FIPS 204 |
| ML-DSA-87 | 1944 | 12.6x | 514 | 0.86 | FIPS 204 |
| SLH-DSA-128s | 2111 | 13.7x | 473 | 0.79 | FIPS 205 |
| SLH-DSA-128f | 4419 | 28.7x | 226 | 0.38 | FIPS 205 |
| Hybrid Schnorr + ML-DSA-44 | 1097 | 7.1x | 911 | 1.52 | model |

## Key and signature sizes (bytes)

| Scheme | Public key | Signature |
|---|---:|---:|
| ML-DSA-44 | 1312 | 2420 |
| ML-DSA-65 | 1952 | 3309 |
| ML-DSA-87 | 2592 | 4627 |
| SLH-DSA-128s | 32 | 7856 |
| SLH-DSA-128f | 32 | 17088 |
| Falcon-512 (FN-DSA-512) | 897 | 666 |

Checked against secondary sources: [liboqs](https://openquantumsafe.org/liboqs/algorithms/sig/ml-dsa) for ML-DSA and a [size summary](https://guptadeepak.com/post-quantum-key-and-signature-sizes/) for the rest. Not yet checked directly against the FIPS 204 and 205 texts. The Falcon-512 figure is the fixed (padded) signature length from the Falcon specification; FN-DSA is not a final standard, so sizes may change.

## Assumptions

- Block of 4,000,000 weight units, one block per 600 s, filled entirely with identical transactions; coinbase and header ignored.
- Signature and public key live in the witness and get the current 1 byte = 1 WU discount. New rules could count differently.
- Post-quantum outputs use a 34-byte script (key hash); the key is revealed on spend. Scripts and control blocks are not modeled.
- ECDSA signature assumed to be 72 bytes; real length varies slightly.
- The size table ignores speed; speed is measured separately (see below).

## Speed (speed.py)

Measured with the `cryptography` package (OpenSSL), 2 cores of a 2.3 GHz Xeon, median of 5 runs:

| Scheme | Signature, B | Sign, us | Verify, us |
|---|---:|---:|---:|
| ECDSA secp256k1 | 72 | 268 | 256 |
| Ed25519 | 64 | 27 | 87 |
| ML-DSA-44 | 2420 | 470 | 91 |
| ML-DSA-65 | 3309 | 709 | 138 |
| ML-DSA-87 | 4627 | 849 | 217 |

**How to read this.** ML-DSA verifies quickly, comparable to Ed25519. The bottleneck is size, not CPU: signatures are 30-60x larger. Do not conclude "ML-DSA is faster than ECDSA": Bitcoin uses the highly optimized libsecp256k1, while here secp256k1 runs on generic OpenSSL, which is much slower. A fair comparison needs libsecp256k1. Schnorr (BIP-340), SLH-DSA and FN-DSA are not measured because the package does not offer them. The measured ML-DSA signature lengths match the size table above (2420, 3309, 4627).

Run: `python3 speed.py`

## Speed via liboqs (liboqs_speed.c)

Measured in C with [liboqs](https://github.com/open-quantum-safe/liboqs) 0.17.0 (static build, no OpenSSL, optimized code chosen by CPU features at runtime). Same 2 cores of a 2.3 GHz Xeon, 32-byte message, median of 5 runs of about 200 ms each:

| Scheme | Public key, B | Signature, B | Verify, us | Verifies/s | Sign, us |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1312 | 2420 | 15.2 | 65,689 | 49 |
| ML-DSA-65 | 1952 | 3309 | 23.8 | 41,947 | 81 |
| ML-DSA-87 | 2592 | 4627 | 35.1 | 28,484 | 92 |
| Falcon-512 | 897 | 656* | 30.7 | 32,619 | 171 |
| Falcon-padded-512 | 897 | 666 | 30.8 | 32,499 | 173 |
| SLH-DSA-SHA2-128s | 32 | 7856 | 469 | 2,133 | 447,990 |
| SLH-DSA-SHA2-128f | 32 | 17088 | 1,254 | 798 | 21,305 |
| SLH-DSA-SHAKE-128s | 32 | 7856 | 784 | 1,276 | 791,188 |
| SLH-DSA-SHAKE-128f | 32 | 17088 | 2,346 | 426 | 37,842 |

\* Unpadded Falcon-512 has a variable signature length; the figure is the length of one signature from the run. The size model uses the fixed 666 (padded).

**How to read this.**

- ML-DSA and Falcon verify in tens of microseconds: tens of thousands of verifications per second on one core. CPU is not the bottleneck.
- SLH-DSA verifies 30-155x slower than ML-DSA-44 (0.5-2.3 ms) and signs very slowly: up to 0.8 s for the `s` variants. The `f` variants sign faster, but signatures are twice as large and verification is slower.
- SHAKE variants are about 1.7-1.9x slower than SHA2. The cause was not investigated.
- Do not compare these numbers directly with `speed.py`: that script calls from Python through `cryptography`, this one is plain C. The gap (e.g. 91 us vs 15 us for ML-DSA-44) includes interpreter overhead and different implementations. Compare schemes within one script.
- liboqs has no classical schemes (ECDSA, Schnorr), so there is still no comparison with today's Bitcoin: that needs libsecp256k1.
- Before timing, each scheme is checked: a valid signature is accepted, a signature with one flipped byte and a message with one flipped bit are rejected.
- Re-running gives results within a few percent; the machine is shared, so absolute values will differ elsewhere.

Run (needs gcc, cmake, git; ninja optional):

    ./build_oqs.sh
    ./liboqs_speed                 # verify and sign
    ./liboqs_speed --no-sign       # verify only, faster
    ./liboqs_speed --ms 500        # longer runs, less noise

Another liboqs version: `LIBOQS_TAG=0.16.0 ./build_oqs.sh`.

## Next

1. Compare against libsecp256k1 (ECDSA and BIP-340 Schnorr) in the same C benchmark; SLH-DSA and FN-DSA are now covered via liboqs.
2. Model the BIP-360 witness.
3. Check sizes directly against FIPS 204 and 205.

## License

MIT, see LICENSE.
