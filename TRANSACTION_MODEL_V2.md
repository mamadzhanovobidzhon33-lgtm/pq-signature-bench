# Transaction model v2: assumptions and limitations

## Purpose

This branch replaces the old "signature + key" shortcut with a model that
accounts for each witness stack element independently. It is an analytical
size comparison, not Bitcoin Core code, a BIP, or a consensus implementation.

## What changed

- Every witness item has its own CompactSize length prefix.
- Witness item count is serialized explicitly.
- Script-path leaf script and control block are separate witness items.
- Hybrid Schnorr + ML-DSA uses distinct signature and public-key elements.
- Transaction weight and virtual size are reported separately.
- Block capacity and transactions/second are labeled as arithmetic upper bounds.

## Scenarios and assumptions

| Scenario | Witness item lengths (bytes) | Output script length |
|---|---|---:|
| ECDSA P2WPKH | 72, 33 | 22 |
| Taproot key path | 64 | 34 |
| Schnorr P2MR depth zero | 64, 34, 1 | 34 |
| ML-DSA-44 P2MR sketch | 2420, 1312, 1, 1 | 34 |
| Hybrid P2MR sketch | 64, 2420, 1312, 35, 1 | 34 |

The model assumes one input template repeated for every input, empty scriptSig,
41 non-witness bytes per input, identical outputs, and a SegWit marker/flag.
It omits annexes, arbitrary scripts, coinbase overhead, block headers, mixed
transactions, mempool effects, and hardware diversity.

The depth-zero Schnorr P2MR scenario is a size reference for the BIP-360 draft,
not a claim that P2MR is deployed consensus.

The ML-DSA P2MR rows are hypothetical future-consensus designs. Their one-byte
leaf script is a placeholder for a future signature-validation mechanism.
The hybrid row uses a 35-byte placeholder leaf: a 34-byte Schnorr checksig
construction plus one placeholder byte for PQ validation. Today's tapscript
rules do not execute ML-DSA verification. These script lengths are explicit
modeling assumptions, not finalized encodings.

## ML-DSA-44 witness arithmetic

The modeled stack is [signature, public key, leaf script, control block]:

- signature: 2420 bytes + 3-byte CompactSize prefix
- public key: 1312 bytes + 3-byte CompactSize prefix
- leaf script: 1 byte + 1-byte prefix
- control block: 1 byte + 1-byte prefix
- item count: 1 byte

Total: **3743 witness bytes** at depth zero. Each additional Merkle level adds
32 bytes to the control block.

## Weight and capacity arithmetic

Weight is 4 * non-witness bytes + witness bytes; virtual size is ceil(weight / 4).
Capacity is floor(4,000,000 / transaction_weight). The displayed transactions
per second divides that capacity by 600 seconds.

This excludes signature-verification CPU cost. A useful throughput estimate
also needs measured verification latency, deterministic per-input resource
accounting, worst-case behavior, and a consensus DoS budget. Size-only
capacity is not a prediction of real Bitcoin node throughput.

## Not modeled

- Actual transaction serialization/deserialization against Bitcoin Core.
- Script execution or cryptographic verification.
- Consensus rules, signature message construction, leaf-version allocation,
  or activation/soft-fork design.
- Fees, fee markets, block composition, propagation, or variable DER lengths.

## How to run

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 -m unittest discover -s tests -v
