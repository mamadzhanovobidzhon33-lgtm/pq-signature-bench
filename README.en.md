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
| Schnorr P2MR (BIP-360) | 172 | 1.1x | 5839 | 9.73 | draft spec v0.13.0 |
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
- Abstract post-quantum rows use a hypothetical 34-byte output and a witness containing signature + public key; this is not a real signature-validation design.
- The separate Schnorr P2MR row models the depth-zero BIP-360 v0.13.0 example: witness contains a 64-byte signature, a 34-byte leaf script (push 32-byte key + OP_CHECKSIG), and a 33-byte control block (control byte + one 32-byte Merkle sibling). BIP-360 is a draft output type; it does not define a post-quantum signature opcode.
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

## Next

1. Compare against libsecp256k1 and add SLH-DSA and FN-DSA (needs package installs).
2. Model the BIP-360 witness.
3. Check sizes directly against FIPS 204 and 205.

## License

MIT, see LICENSE.
