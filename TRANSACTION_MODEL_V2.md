# Transaction model v2: byte serialization, assumptions, and limitations

## Purpose

The model builds deterministic synthetic transaction byte strings rather than
deriving transaction weight only from a hand-written size formula.
`tx_serialize.py` serializes version, input count and inputs, output count and
outputs, SegWit marker/flag, per-input witness stacks, and locktime.

This is a byte-level serializer for controlled fixtures. It is not Bitcoin Core,
a BIP, a consensus implementation, or an external cross-check against a Bitcoin
node. Dummy prevouts and output values are used to make lengths reproducible.

## What is serialized

- Each input: 32-byte dummy prevout txid, 4-byte output index, empty scriptSig,
  and 4-byte sequence.
- Each output: 8-byte value, CompactSize script length, and script bytes.
- SegWit marker and flag: included in total serialization, excluded from stripped.
- Each input's witness stack: item count, then each item length and payload.
- Version and locktime.

The scriptPubKey fixture is P2WPKH (witness v0, OP_0 PUSH20) for 22-byte
scripts, Taproot (witness v1, OP_1 PUSH32) for the Taproot 34-byte case, and
P2MR (witness v2, OP_2 PUSH32) for P2MR 34-byte cases. The 32-byte programs are
zero-filled; the model does not validate output scripts or spendability.

Weight is computed from actual serialized byte lengths using BIP141's formula:

`weight = 3 * stripped_size + total_size`

Virtual size is `ceil(weight / 4)`.

## Scenarios and assumptions

| Scenario | Witness item lengths (bytes) | Output script length |
|---|---|---:|
| ECDSA P2WPKH | 72, 33 | 22 |
| Taproot key path | 64 | 34 |
| Schnorr P2MR depth zero | 64, 34, 1 | 34 |
| ML-DSA-44 P2MR sketch | 2420, 1312, 1, 1 | 34 |
| Hybrid P2MR sketch | 64, 2420, 1312, 35, 1 | 34 |

The model repeats one input template and one output script template. All inputs
use the same witness lengths. It omits annexes, arbitrary scripts, coinbase,
block headers, mixed transactions, mempool effects, and hardware diversity.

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

## Capacity is not throughput

Capacity is `floor(4,000,000 / transaction_weight)`, assuming a block filled
only with one transaction type. The displayed transactions per second divides
that number by 600 seconds.

This excludes signature-verification CPU cost. A useful throughput estimate
also needs measured verification latency, deterministic per-input resource
accounting, worst-case behavior, and a consensus DoS budget. Size-only capacity
is not a prediction of real Bitcoin node throughput.

## Validation boundary

Unit tests check CompactSize encodings, SegWit marker/flag placement, witness
serialization, stripped/total byte lengths, and the BIP141 weight calculation.

A CI workflow downloads the pinned Bitcoin Core 32.1 release, verifies the
archive against its published SHA256SUMS file, and starts an isolated regtest
node. It first sends each synthetic raw transaction to Core's
`decoderawtransaction`, comparing total size, weight, vsize, and stripped size.

The same workflow then fetches two pinned, confirmed Bitcoin mainnet transactions
from the public mempool.space REST API: a native P2WPKH spend and a Taproot
key-path spend. It checks the API's confirmation flag, verifies that the raw
transaction decodes to the pinned txid in Bitcoin Core, checks witness shape,
and compares Core's size/weight/vsize with the API's metadata. The test does not
broadcast transactions or spend funds. The API is an external CI dependency;
if it is unavailable or the pinned samples cannot be retrieved, the job fails
rather than silently skipping the real-world check.

These are parser and size-accounting checks, not consensus tests. The regtest
node does not validate mainnet UTXOs or signatures for these fetched samples,
and the synthetic PQ/P2MR transactions are not consensus-valid spends. The
workflow does not measure script-execution cost, signature verification, relay
policy, or network throughput.

## How to run

    python3 bench.py
    python3 bench.py --inputs 3 --outputs 2
    python3 -m unittest discover -s tests -v

The mainnet comparison additionally requires a running Bitcoin Core RPC server
and network access to mempool.space:

    python3 scripts/mainnet_transaction_crosscheck.py
