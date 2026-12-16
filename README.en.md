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

**How to read this.** ML-DSA verifies quickly, comparable to Ed25519. The bottleneck is size, not CPU: signatures are 30-60x larger. Do not conclude "ML-DSA is faster than ECDSA": Bitcoin uses the highly optimized libsecp256k1, while here secp256k1 runs on generic OpenSSL, which is much slower. For the libsecp256k1 comparison and for Schnorr (BIP-340), SLH-DSA and FN-DSA, which this package lacks, see the liboqs section below. The measured ML-DSA signature lengths match the size table above (2420, 3309, 4627).

Run: `python3 speed.py`

## Speed via liboqs and libsecp256k1 (liboqs_speed.c)

Measured in C: post-quantum schemes through [liboqs](https://github.com/open-quantum-safe/liboqs) 0.17.0 (static build, no OpenSSL, optimized code chosen by CPU features at runtime), ECDSA and BIP-340 Schnorr through [libsecp256k1](https://github.com/bitcoin-core/secp256k1) v0.8.0, the same library Bitcoin Core uses. Same 2 cores of a 2.3 GHz Xeon, 32-byte message, median of 5 runs of about 200 ms each:

| Scheme | Public key, B | Signature, B | Verify, us | Verifies/s | Sign, us |
|---|---:|---:|---:|---:|---:|
| ECDSA secp256k1 | 33 | 64 | 28.1 | 35,639 | 19 |
| Schnorr BIP-340 | 32 | 64 | 28.8 | 34,751 | 14 |
| ML-DSA-44 | 1312 | 2420 | 14.8 | 67,764 | 51 |
| ML-DSA-65 | 1952 | 3309 | 23.8 | 41,945 | 80 |
| ML-DSA-87 | 2592 | 4627 | 35.5 | 28,182 | 94 |
| Falcon-512 | 897 | 652* | 30.6 | 32,671 | 174 |
| Falcon-padded-512 | 897 | 666 | 30.6 | 32,696 | 172 |
| SLH-DSA-SHA2-128s | 32 | 7856 | 479 | 2,088 | 449,797 |
| SLH-DSA-SHA2-128f | 32 | 17088 | 1,291 | 774 | 21,320 |
| SLH-DSA-SHAKE-128s | 32 | 7856 | 774 | 1,292 | 790,850 |
| SLH-DSA-SHAKE-128f | 32 | 17088 | 2,275 | 440 | 37,143 |

\* Unpadded Falcon-512 has a variable signature length; the figure is the length of one signature from the run. The size model uses the fixed 666 (padded). The ECDSA signature here is the 64-byte compact form; the size model assumes 72 (DER).

**How to read this.**

- ML-DSA-44 verifies about twice as fast as ECDSA and Schnorr in libsecp256k1 (15 vs 28 us), ML-DSA-65 slightly faster (24 us), ML-DSA-87 and Falcon-512 9-26% slower (31-36 us). Verification speed is the same order as today's schemes; the constraint is signature size, not CPU.
- ML-DSA signs 3-7x slower (51-94 us) and Falcon-512 9-12x slower (174 us) than ECDSA and Schnorr (14-19 us).
- SLH-DSA verifies 30-155x slower than ML-DSA-44 (0.5-2.3 ms), i.e. 17-81x slower than ECDSA, and signs very slowly: up to 0.8 s for the `s` variants. The `f` variants sign faster, but signatures are twice as large and verification is slower.
- SHAKE variants are about 1.6-1.8x slower than SHA2. The cause was not investigated.
- If a block consists entirely of "1 input, 2 outputs" transactions from the `bench.py` model, verifying all signatures on one core takes about 187 ms for Schnorr (6,493 transactions), about 14 ms for ML-DSA-44 (932), about 58 ms for Falcon-512 (1,886) and about 290 ms for SLH-DSA-SHA2-128f (226). Post-quantum blocks are not necessarily more expensive to verify: they hold fewer transactions. This is a rough estimate: the model's transaction count multiplied by the time measured here.
- Do not compare these numbers directly with `speed.py`: that script calls from Python through OpenSSL, this one is plain C. For ECDSA the gap is 256 us vs 28 us (9x), for ML-DSA-44 91 us vs 15 us. Concluding "ML-DSA is faster than ECDSA" from `speed.py` alone would be wrong for exactly this reason; compare schemes within one script.
- For ECDSA and Schnorr the verify time includes parsing the key and signature (as a node does); liboqs takes raw bytes. Batch Schnorr verification is not used: single verification matches how Bitcoin Core checks inputs today.
- Before timing, each scheme is checked: a valid signature is accepted, a signature with one flipped byte and a message with one flipped bit are rejected.
- Re-running gives results within a few percent (up to ~5% for SLH-DSA-SHAKE); the machine is shared, so absolute values will differ elsewhere.

Run (needs gcc, cmake, git; ninja optional):

    ./build_oqs.sh
    ./liboqs_speed                 # verify and sign
    ./liboqs_speed --no-sign       # verify only, faster
    ./liboqs_speed --ms 500        # longer runs, less noise

Other library versions: `LIBOQS_TAG=0.16.0 SECP256K1_TAG=v0.7.1 ./build_oqs.sh`. Without libsecp256k1 (liboqs only): `SECP256K1_TAG=none ./build_oqs.sh`.

## Next

1. Model the BIP-360 witness.
2. Check sizes directly against FIPS 204 and 205.

## License

MIT, see LICENSE.
