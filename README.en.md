# PQ Signature Bench

[Русская версия](README.md)

How much does a Bitcoin-like transaction grow if its signature is replaced with a post-quantum one?

**This is a size model.** The ECDSA P2WPKH and Schnorr P2TR rows follow today's consensus rules. Schnorr P2MR follows the BIP-360 draft (not activated). Every post-quantum row is hypothetical: Bitcoin has no opcodes for these signatures, and most of their keys and signatures exceed the 520-byte stack element limit (BIP-342).

## Run

bench.py needs Python 3 only.

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 bench.py --depth 4      # leaf at depth 4 of the P2MR tree

## Result: 1 input, 2 outputs, leaf depth 0

| Scheme | vB | vs P2TR | tx/block | tx/s | block MB | <=520 B | Status |
|---|---:|---:|---:|---:|---:|---|---|
| ECDSA P2WPKH | 141 | 0.91x | 7117 | 11.86 | 1.59 | yes | consensus |
| Schnorr P2TR key path | 154 | 1.00x | 6493 | 10.82 | 1.33 | yes | consensus |
| Schnorr P2MR leaf | 164 | 1.06x | 6125 | 10.21 | 1.48 | yes | BIP-360 draft |
| FN-DSA-512 | 532 | 3.45x | 1881 | 3.13 | 3.23 | no | hypothetical, FIPS 206 not final |
| FN-DSA-1024 | 909 | 5.90x | 1100 | 1.83 | 3.55 | no | hypothetical, FIPS 206 not final |
| ML-DSA-44 | 1074 | 6.97x | 931 | 1.55 | 3.62 | no | hypothetical, FIPS 204 |
| ML-DSA-65 | 1456 | 9.45x | 686 | 1.14 | 3.71 | no | hypothetical, FIPS 204 |
| ML-DSA-87 | 1946 | 12.63x | 514 | 0.86 | 3.79 | no | hypothetical, FIPS 204 |
| SLH-DSA-128s | 2112 | 13.71x | 473 | 0.79 | 3.80 | no | hypothetical, FIPS 205 |
| SLH-DSA-128f | 4420 | 28.70x | 226 | 0.38 | 3.90 | no | hypothetical, FIPS 205 |
| Hybrid Schnorr+ML-DSA-44 | 1099 | 7.13x | 910 | 1.52 | 3.62 | no | hypothetical |

`block MB`: total serialized size of the transactions in a full block, i.e. the bandwidth and disk load.

## Model

    weight = 4 * stripped_size + witness_size     (BIP-141)
    vsize  = ceil(weight / 4)

    P2WPKH:       [sig, pk]
    P2TR keypath: [sig]
    P2MR leaf:    [sig, script, control]        script = push(pk) + OP_CHECKSIG*
    Hybrid:       [sig_pq, sig_schnorr, script, control]
                  script = push(pk_s) OP_CHECKSIGVERIFY push(pk_pq) OP_CHECKPQSIG*
    control = 1 + 32 * depth

`*` Hypothetical 1-byte opcodes.

## Sizes (bytes)

| Scheme | Public key | Signature | Source |
|---|---:|---:|---|
| ML-DSA-44 / 65 / 87 | 1312 / 1952 / 2592 | 2420 / 3309 / 4627 | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) (FIPS 204) |
| SLH-DSA-128s / 128f | 32 / 32 | 7856 / 17088 | [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.txt) (FIPS 205) |
| FN-DSA-512 / 1024 | 897 / 1793 | 666 / 1280 | [Falcon padded sizes](https://pqaudit.org/algorithms/fn-dsa/), secondary source |

The FIPS 204 and 205 texts were not read directly. FIPS 206 is not final, so FN-DSA sizes may change.

## Not modeled

- **SHRINCS** and other compact hash-based signatures. This is now a major Bitcoin candidate: [new output type proposal (December 2026)](https://cryptobriefing.com/pieter-wuille-bitcoin-quantum-resistant-signatures/). So SLH-DSA-128 here is not an estimate for hash-based signatures in general.
- The reduced SLH-DSA parameter sets in [NIST SP 800-230 (draft)](https://csrc.nist.gov/pubs/sp/800/230/ipd).
- Possible changes to limits, the witness discount or block weight.
- Fee market and demand, migration time for old UTXOs, multisig and threshold schemes, aggregation and batch verification, block validation cost.
- Block header and coinbase; all transactions in a block are identical.

UTXO size does not depend on the PQ key length: the output holds a 32-byte hash.

## Speed (speed.py)

`cryptography==50.0.1`, 2 cores of a 2.1 GHz Xeon (virtual machine), median of 5 runs of 2000 operations, microseconds:

| Scheme | Signature, B | Sign, us | Verify, us | Parse+verify, us |
|---|---:|---:|---:|---:|
| ECDSA secp256k1 | 72 | 401 | 364 | 406 |
| Ed25519 | 64 | 41 | 119 | 121 |
| ML-DSA-44 | 2420 | 616 | 124 | 139 |
| ML-DSA-65 | 3309 | 1032 | 205 | 207 |
| ML-DSA-87 | 4627 | 1184 | 292 | 311 |

`Parse+verify` loads the public key from bytes on every verification. ECDSA here runs on OpenSSL, not libsecp256k1, so these numbers **say nothing about speed relative to Bitcoin Core**. Schnorr, SLH-DSA and FN-DSA are not measured.

    pip install cryptography==50.0.1
    python3 speed.py

## References

- [BIP-360](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0360.mediawiki), [BIP-342](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0342.mediawiki)

## License

MIT, see LICENSE.
