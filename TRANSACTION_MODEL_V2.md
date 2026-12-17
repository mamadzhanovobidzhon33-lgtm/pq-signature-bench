# Transaction model v2: serialization, spend paths, and limitations

## Scope

This repository is a first-order transaction byte-size model. It is not Bitcoin Core, a BIP, a consensus implementation, a wallet, or a full-node throughput benchmark.

The serializer constructs deterministic synthetic transaction bytes with dummy prevouts and outputs. It does not validate UTXOs, script semantics, signatures, control-block Merkle proofs, relay policy, or consensus.

## Exact size accounting

Let:

- `B` = serialized transaction size with witness stripped;
- `T` = total serialized size including witness;
- `W = T - B` = witness bytes, including SegWit marker/flag.

BIP141 weight:

`weight = 3 * B + T = 4 * B + W`

Virtual size:

`vsize = ceil(weight / 4) = (weight + 3) // 4`

Thus base bytes cost 4 WU and witness bytes cost 1 WU. The SegWit marker/flag is included in total serialization. Every CompactSize prefix is counted.

The byte serializer includes:

- version, input count, dummy outpoints, empty scriptSigs, sequences;
- output count, values, scriptPubKeys and CompactSize script lengths;
- SegWit marker/flag;
- per-input witness item count, each item length and payload;
- locktime.

Each input repeats the same witness template and each output repeats the same scriptPubKey template. Mixed input types, mixed outputs, annexes, and arbitrary transaction structure are not yet modeled.

## Output templates

| Type | ScriptPubKey | Bytes |
|---|---|---:|
| Native P2WPKH | `OP_0 PUSH20 <hash160>` | 22 |
| Taproot P2TR | `OP_1 PUSH32 <output key>` | 34 |
| P2MR draft | `OP_2 PUSH32 <script-tree Merkle root>` | 34 |

P2MR uses SegWit version 2 and commits to a 32-byte script-tree Merkle root. It has no Taproot internal key and no key-path spend.

## Spend-path layouts

### Taproot key path

Witness items: `[64-byte Schnorr signature]`.

Serialized witness: `1 + (1 + 64) = 66` bytes.

### Taproot script path

Witness: initial stack, leaf script, control block.

Control block length: `33 + 32*m` bytes: control byte, 32-byte internal key, and `m` 32-byte Merkle siblings.

The model includes a depth-zero Schnorr script-path reference with a 34-byte x-only CHECKSIG leaf and a 33-byte control block.

### P2MR script path

Witness: initial stack, leaf script, control block.

Control block length: `1 + 32*m` bytes: control byte plus `m` Merkle siblings. The 32-byte Taproot internal key is omitted. The control byte's low bit must be 1; the synthetic serializer emits `0xc1` (leaf version `0xc0`, parity bit 1). Merkle sibling bytes are placeholders, not a proof.

- depth 0: control block 1 byte;
- depth 1: control block 33 bytes;
- depth 7: control block 225 bytes, 1-byte CompactSize length prefix;
- depth 8: control block 257 bytes, 3-byte CompactSize length prefix;
- maximum draft depth: 128.

The P2MR draft version is important. Version 0.12.0 made depth-zero trees anyone-can-spend; version 0.13.0 (2026-12-04) restores execution of depth-zero leaf scripts. The depth-zero Schnorr scenario is intended to represent the 0.13.0 draft behavior. P2MR remains a draft and is not deployed Bitcoin consensus.

### Hybrid Schnorr + ML-DSA-44

Witness items:

- 2,420-byte ML-DSA-44 signature;
- 64-byte Schnorr signature;
- 1,350-byte leaf script `<schnorr_pk> CHECKSIGVERIFY <pq_pk> CHECKPQSIG`;
- P2MR control block.

Both keys are inside the leaf, so the output commits to them and both signatures are required. PQ-only rows use `<pq_pk> CHECKPQSIG` for the same reason. `CHECKPQSIG` is a hypothetical 1-byte opcode: this is an accounting illustration, not a script design.

## Signature and public-key sizes

| Scheme | Public key | Signature | Status |
|---|---:|---:|---|
| ML-DSA-44 | 1,312 B | 2,420 B | FIPS 204 final |
| ML-DSA-65 | 1,952 B | 3,309 B | FIPS 204 final |
| ML-DSA-87 | 2,592 B | 4,627 B | FIPS 204 final |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | FIPS 205 final |
| SLH-DSA-SHA2-128f | 32 B | 17,088 B | FIPS 205 final |
| Falcon-512 / FN-DSA-512 padded reference | 897 B | 666 B | Pre-standard reference; FIPS 206 is not final |
| SHRINCS stateful | 48 B | 548–4,615 B | [Draft v0.2.0](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md) |
| SHRINCS stateless | 48 B | 5,777 B | Same draft |

The Falcon/FN-DSA sizes are fixed padded encoding reference values. They must not be described as FIPS 206 conformance.

SHRINCS rows follow the [CHECKSIGMUX draft](https://github.com/pqc-workgroup/CHECKSIGMUX): leaf `<flag || 48-byte key> OP_CHECKSIG` (51 bytes), signature plus one sighash byte. No SHRINCS flag is assigned. Model output for 1 input, 2 outputs, leaf depth 0: first stateful signature 1,157 WU (290 vB), stateless 6,386 WU (1,597 vB). CHECKSIGMUX would raise the element limit to 6,000 bytes.

## Current script limits: important warning

BIP-342's ordinary tapscript initial stack retains a 520-byte maximum per stack element. The PQ signature and public-key elements shown above exceed this limit:

- ML-DSA signatures: 2,420 / 3,309 / 4,627 bytes;
- ML-DSA public keys: 1,312 / 1,952 / 2,592 bytes;
- SLH-DSA signatures: 7,856 / 17,088 bytes;
- Falcon-512 padded signature and public key: 666 / 897 bytes.

These rows are not spendable under ordinary current tapscript stack rules. BIP-342 describes an OP_SUCCESSx soft-fork path that can bypass the initial-stack size check, but a PQ proposal still has to specify exact opcode semantics, message construction, validation behavior, and deterministic resource/DoS accounting. The model reports whether initial-stack elements fit within 520 bytes; it does not implement such a soft fork.

## Capacity is not throughput

The displayed capacity is:

`floor(4,000,000 / transaction_weight)`

The displayed tx/s divides that number by 600 seconds. It assumes a block filled entirely with one transaction type and ignores coinbase, block headers, mixed transactions, signature-verification CPU, memory, worst-case behavior, mempool policy, and node hardware. These are size-only upper bounds, not real network throughput forecasts.

## Validation

Unit tests cover CompactSize boundaries, serialization, witness accounting, P2MR control-block shape and low bit, BIP141 weight/vsize, spend-path comparisons, and the 520-byte stack-element warning.

A CI workflow downloads checksum-verified Bitcoin Core 32.1 and runs synthetic fixtures through `decoderawtransaction`. It also fetches pinned, confirmed P2WPKH and Taproot key-path mainnet transactions from mempool.space, decodes their raw bytes with Bitcoin Core, checks the spent prevout's scriptPubKey template, and compares txid/size/weight/vsize metadata and witness shape.

These checks validate parsing and byte-size accounting only. They do not execute the fetched mainnet transactions against their real previous outputs or validate their signatures; they only check that the referenced prevout scriptPubKeys have the expected P2WPKH/P2TR template. They do not validate synthetic PQ/P2MR spends. The mainnet sample check depends on the public mempool.space API.

## Speed benchmark

`speed.py` is separate from transaction sizing. It uses coincurve/libsecp256k1 for BIP-340 and cryptography for ML-DSA. With `--include-oqs`, it additionally benchmarks SLH-DSA and Falcon-padded-512 if the local liboqs 0.17.0 build enables them.

Install:

    python3 -m pip install -r requirements-speed.txt
    python3 speed.py --n 200

Optional liboqs algorithms:

    python3 -m pip install -r requirements-speed-oqs.txt
    python3 speed.py --n 100 --include-oqs

These are implementation-specific primitive microbenchmarks over a fixed 32-byte message, not Bitcoin Core full-node benchmarks. See [CODE_REVIEW.md](CODE_REVIEW.md) for the detailed review, priorities, and limitations.
