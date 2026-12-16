# PQ Signature Bench

[Русская версия](README.md)

A research model of how post-quantum signatures could change the size of a Bitcoin-like transaction.

The model serializes synthetic transactions into bytes: inputs, outputs, SegWit marker/flag, and every witness element with its CompactSize prefix. Weight and vsize are derived from the resulting byte strings. It is **not Bitcoin Core, a BIP, or a consensus implementation**. ML-DSA, SLH-DSA, and hybrid rows are hypothetical future-consensus scenarios.

## Run

Python 3 only; no dependencies.

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 -m unittest discover -s tests -v

## Scenarios

- ECDSA P2WPKH — control case.
- Schnorr Taproot key path — control case.
- Schnorr P2MR depth zero — BIP-360 draft reference case.
- ML-DSA-44/65/87 P2MR — hypothetical scenarios using FIPS 204 sizes.
- SLH-DSA-128s/128f P2MR — hypothetical scenarios using FIPS 205 sizes.
- Hybrid Schnorr + ML-DSA-44 P2MR — separate witness elements for both signatures.

## Important assumptions

- The same input template is repeated for each input; all outputs use the same scriptPubKey length.
- Each witness item has its own length and CompactSize prefix.
- P2MR depth-zero scenarios include separate leaf-script and control-block items.
- ML-DSA P2MR uses a 1-byte placeholder leaf script. The hybrid scenario uses a 35-byte placeholder leaf script. These are modeling assumptions, not approved scripts or opcodes.
- Script execution and cryptographic signature verification are not modeled. Today's tapscript does not verify ML-DSA.
- A block is assumed to be filled entirely with one transaction type: 4,000,000 WU and a 600-second interval. Coinbase, header, mixed block composition, and CPU/DoS limits are excluded.

Therefore, tx/block and tx/s are size-only arithmetic upper bounds, **not real-world network throughput forecasts**.

CI uses Bitcoin Core 32.1 to cross-check the synthetic scenarios and two confirmed mainnet transactions: a native P2WPKH spend and a Taproot key-path spend. For the mainnet samples it checks confirmation status, txid, witness shape, size, weight, and vsize. This is a byte/metadata check, not UTXO, script, signature, or consensus validation. Mainnet data is fetched from the public mempool.space API, so CI depends on that API being available. See [TRANSACTION_MODEL_V2.md](TRANSACTION_MODEL_V2.md) for details.

There are no real mainnet P2MR/ML-DSA transactions in this check; those rows remain hypothetical.

## Public-key and signature sizes

| Scheme | Public key, B | Signature, B |
|---|---:|---:|
| ML-DSA-44 | 1312 | 2420 |
| ML-DSA-65 | 1952 | 3309 |
| ML-DSA-87 | 2592 | 4627 |
| SLH-DSA-128s | 32 | 7856 |
| SLH-DSA-128f | 32 | 17088 |

## Separate speed experiment

Cryptographic API experiments are kept separate from the size model. Results depend on CPU, libraries, and environment; they are not Bitcoin-node performance measurements.

## License

MIT, see LICENSE.
