# PQ Signature Bench

[Русская версия](README.md)

A research model of witness cost and Bitcoin-like transaction size when comparing ECDSA/Schnorr with post-quantum signatures.

The model builds synthetic transaction bytes and calculates BIP141 weight/vsize. It is **not Bitcoin Core, a BIP, or a consensus implementation**. PQ and hybrid scenarios are hypothetical layouts for possible future rules.

## Run

The size model requires only Python 3 and the standard library:

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 bench.py --depth 4      # leaf depth for PQ and hybrid rows
    python3 -m unittest discover -s tests -v

For the speed benchmark:

    python3 -m pip install -r requirements-speed.txt
    python3 speed.py --n 200

Optional SLH-DSA and Falcon support through liboqs:

    python3 -m pip install -r requirements-speed-oqs.txt
    python3 speed.py --n 100 --include-oqs

## Scenarios

- ECDSA P2WPKH sizing reference.
- Schnorr Taproot key path.
- Schnorr Taproot script path.
- Schnorr P2MR script path, depth 0 and depth 1.
- ML-DSA-44/65/87 P2MR.
- SLH-DSA-SHA2-128s/128f P2MR.
- Falcon-512 / FN-DSA-512 padded reference.
- Hybrid Schnorr + ML-DSA-44 P2MR.
- SHRINCS (draft): stateful and stateless.

## Critical model limitations

- Weight: `3 * stripped_size + total_size`; vsize: `(weight + 3) // 4`.
- SegWit marker/flag and every CompactSize prefix are counted.
- P2MR control block length is `1 + 32*m`; its low control-byte bit must be 1. The synthetic fixture uses `0xc1`.
- P2MR depth-zero behavior depends on the BIP-360 draft version: version 0.13.0 restores leaf-script execution. P2MR is not activated Bitcoin consensus.
- ML-DSA/SLH-DSA elements exceed the ordinary 520-byte tapscript stack-element limit. PQ spends require explicitly specified soft-fork rules; the model only flags this incompatibility.
- Public keys sit inside the leaf script, so the output commits to them. The 1-byte PQ opcode is hypothetical.
- Stateful SHRINCS is safe only if the signer never uses a leaf twice. The "first signature" row is the best case: each further leaf level adds 16 bytes.
- Each input repeats one template and each output repeats one template. Mixed input types, annexes, script execution, signature verification, and CPU/DoS costs are not modeled.
- tx/block and tx/s are size-only arithmetic upper bounds, not network throughput forecasts.

CI cross-checks synthetic transactions with Bitcoin Core 32.1 and checks two confirmed mainnet transactions (P2WPKH and Taproot key-path) at the raw parsing, size-metadata, and spent-prevout scriptPubKey-template level. This does not validate UTXOs, scripts, signatures, or consensus. The mainnet check uses the public mempool.space API.

## Public-key and signature sizes

| Scheme | Public key, B | Signature, B |
|---|---:|---:|
| ML-DSA-44 | 1312 | 2420 |
| ML-DSA-65 | 1952 | 3309 |
| ML-DSA-87 | 2592 | 4627 |
| SLH-DSA-SHA2-128s | 32 | 7856 |
| SLH-DSA-SHA2-128f | 32 | 17088 |
| Falcon-512 / FN-DSA-512 padded reference | 897 | 666 |
| SHRINCS stateful | 48 | 548–4615 |
| SHRINCS stateless | 48 | 5777 |

SHRINCS comes from the [v0.2.0 draft](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md) and its spend format from the [CHECKSIGMUX draft](https://github.com/pqc-workgroup/CHECKSIGMUX) (leaf version 0xc2): the key in the script is a 1-byte flag plus 48 bytes, and the signature gains a 1-byte sighash. No flag is assigned to SHRINCS yet. Sizes come from the draft's constants and were not checked by running the reference implementation; speed is not measured.

ML-DSA sizes are from FIPS 204 and SLH-DSA sizes from FIPS 205. Falcon/FN-DSA values are padded reference sizes; FIPS 206 is not a final standard.

## Speed benchmark

`speed.py` uses BIP-340 through coincurve/libsecp256k1 as the Bitcoin-relevant baseline, cryptography for ML-DSA, and optional liboqs-python 0.17.0 for SLH-DSA/Falcon-padded-512 when enabled in the local build. This is a primitive microbenchmark, not a Bitcoin Core node-validation benchmark. The backend is printed alongside results.

Detailed code review, priorities, formulas, and roadmap: [CODE_REVIEW.md](CODE_REVIEW.md) and [TRANSACTION_MODEL_V2.md](TRANSACTION_MODEL_V2.md).

## C benchmark (liboqs and libsecp256k1)

`liboqs_speed.c` measures post-quantum schemes through liboqs 0.17.0, and ECDSA and BIP-340 Schnorr through libsecp256k1 v0.8.0, which Bitcoin Core uses. Needs gcc, cmake, git:

    ./build_oqs.sh
    ./liboqs_speed --ms 500

Machine: virtual, 2 cores of a 2.30 GHz Xeon, gcc 13.3.0 -O2, single-core measurement, microseconds:

| Scheme | Public key, B | Signature, B | Verify median, us | Verify p95, us | Sign median, us | Sign p95, us |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA secp256k1 (libsecp256k1) | 33 | 64 | 27.8 | 47.9 | 32 | 34 |
| Schnorr BIP-340 (libsecp256k1) | 32 | 64 | 27.9 | 48.2 | 13 | 25 |
| ML-DSA-44 | 1312 | 2420 | 14.5 | 24.1 | 40 | 111 |
| ML-DSA-65 | 1952 | 3309 | 23.2 | 27.9 | 66 | 185 |
| ML-DSA-87 | 2592 | 4627 | 34.4 | 45.4 | 79 | 194 |
| Falcon-512 | 897 | 656 | 30.3 | 43.6 | 168 | 187 |
| Falcon-padded-512 | 897 | 666 | 29.8 | 30.9 | 170 | 189 |
| SLH_DSA_PURE_SHA2_128S | 32 | 7856 | 402.5 | 433.6 | 439711 | 447727 |
| SLH_DSA_PURE_SHA2_128F | 32 | 17088 | 1310.1 | 1664.6 | 21027 | 21448 |
| SLH_DSA_PURE_SHAKE_128S | 32 | 7856 | 668.9 | 689.3 | 700044 | 809445 |
| SLH_DSA_PURE_SHAKE_128F | 32 | 17088 | 1931.7 | 1975.2 | 35144 | 53924 |

- ML-DSA-44 verifies about twice as fast as Schnorr, ML-DSA-87 is 6–23% slower depending on the machine (the run above and CI on a Xeon 8370C, gcc 15.2).
- SLH-DSA verification takes 0.4–1.9 ms, and signing with the `s` variant takes hundreds of milliseconds.
- Verifying every signature of a block of "1 input, 2 outputs" transactions on one core (estimate: transaction count from `bench.py` × median): Schnorr 181 ms, ML-DSA-44 13 ms, Falcon padded 56 ms, SLH-DSA-SHA2-128f 296 ms. This is not a node validation model.
- ECDSA and Schnorr timings include key parsing; liboqs takes the key as bytes on every call. Batch verification is not used.
- p95 is noisy on a shared virtual machine; compare medians. Do not compare these numbers directly with `speed.py` (Python).

## License

MIT, see LICENSE.
