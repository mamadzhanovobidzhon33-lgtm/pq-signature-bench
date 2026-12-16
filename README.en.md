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

## Critical model limitations

- Weight: `3 * stripped_size + total_size`; vsize: `(weight + 3) // 4`.
- SegWit marker/flag and every CompactSize prefix are counted.
- P2MR control block length is `1 + 32*m`; its low control-byte bit must be 1. The synthetic fixture uses `0xc1`.
- P2MR depth-zero behavior depends on the BIP-360 draft version: version 0.13.0 restores leaf-script execution. P2MR is not activated Bitcoin consensus.
- ML-DSA/SLH-DSA elements exceed the ordinary 520-byte tapscript stack-element limit. PQ spends require explicitly specified soft-fork rules; the model only flags this incompatibility.
- Public keys sit inside the leaf script, so the output commits to them. The 1-byte PQ opcode is hypothetical.
- SHRINCS and other compact hash-based signatures are not modeled, so SLH-DSA here is not an estimate for hash-based signatures in general.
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

ML-DSA sizes are from FIPS 204 and SLH-DSA sizes from FIPS 205. Falcon/FN-DSA values are padded reference sizes; FIPS 206 is not a final standard.

## Speed benchmark

`speed.py` uses BIP-340 through coincurve/libsecp256k1 as the Bitcoin-relevant baseline, cryptography for ML-DSA, and optional liboqs-python 0.17.0 for SLH-DSA/Falcon-padded-512 when enabled in the local build. This is a primitive microbenchmark, not a Bitcoin Core node-validation benchmark. The backend is printed alongside results.

Detailed code review, priorities, formulas, and roadmap: [CODE_REVIEW.md](CODE_REVIEW.md) and [TRANSACTION_MODEL_V2.md](TRANSACTION_MODEL_V2.md).

## License

MIT, see LICENSE.
