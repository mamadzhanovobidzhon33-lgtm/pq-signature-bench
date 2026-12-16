# Hard code review: transaction size model and signature benchmarks

Review target: original `main` implementation plus the revised `transaction-model-v2` branch. Review date: 2026-12-16.

This document distinguishes confirmed code defects from modeling limitations. The model is useful for byte-cost comparisons, but it is not a Bitcoin consensus implementation and does not establish that a post-quantum spend can execute under current script rules.

## Executive findings

### Critical

| ID | Finding | Impact | Status |
|---|---|---|---|
| C-01 | Original `speed.py` printed verification ratios against OpenSSL ECDSA and did not benchmark BIP-340. The README warned against drawing a Bitcoin speed conclusion, but the ratio column invited one. | Misleading comparison. | Fixed in this branch: BIP-340 through coincurve/libsecp256k1 is the baseline. |
| C-02 | The first v2 serializer emitted a zero P2MR control byte. P2MR requires the low bit of the control byte to be 1. | The fixture had the right byte length but an invalid control-byte encoding. Bitcoin Core's decoder does not validate this semantic rule. | Fixed: the modeled P2MR control byte is `0xc1` (leaf version `0xc0`, parity bit 1); Merkle siblings remain dummy bytes. |

| C-03 | Earlier v2 PQ rows used a 1-byte leaf and passed the public key as a witness item, so the P2MR output did not commit to the key. | Anyone could supply their own key and signature. As a design this allows theft. | Fixed: the key is pushed inside the leaf script (cost: +2 WU for ML-DSA-44). |

### High

| ID | Finding | Impact | Status |
|---|---|---|---|
| H-01 | ML-DSA signatures (2,420–4,627 B), ML-DSA public keys (1,312–2,592 B), and SLH-DSA signatures (7,856–17,088 B) exceed the ordinary 520-byte tapscript stack-element limit. | The rows cannot execute under today's ordinary tapscript rules. A soft-fork design must explicitly define how large initial-stack elements are admitted, e.g. through a carefully specified OP_SUCCESSx upgrade path, and must define resource/DoS accounting. | The model now flags scenarios that exceed 520 B; it does not pretend to implement the required soft fork. |
| H-02 | The hybrid leaf is illustrative. It commits both keys and requires both signatures, but does not specify opcode encoding or signature-message construction. | Hybrid size is illustrative, not an implementable design. | Labelled as illustrative in the model. |
| H-03 | A Bitcoin Core `decoderawtransaction` cross-check only proves that a parser decodes the bytes and agrees on size metadata. | It does not validate UTXO availability, script execution, control-block commitment, signatures, relay policy, or consensus. | Mainnet fixtures additionally check the prevout scriptPubKey template; this is not spend validation. |
| H-04 | A single transaction template is repeated for every input and output. | Mixed-input transactions, varying scripts, annexes, change outputs, and heterogeneous spends are not represented. | Still a deliberate simplifying assumption; next model iteration should support per-input/per-output objects. |
| H-05 | Original `main/bench.py` serialized PQ rows as signature and key items only, without a leaf script or control block. It stated it was not BIP-360. | It undercounted a script-path spend by a few witness bytes and did not say how the key is committed or how hybrid signatures combine. | Replaced with explicit leaf script and control block items. |

### Medium

| ID | Finding | Impact | Status |
|---|---|---|---|
| M-01 | Original ECDSA P2WPKH row hard-coded a 72-byte signature. | DER signature plus sighash byte is variable-length; 72 B is one assumption, not a universal encoding. | Retained as an explicitly named sizing assumption. A future empirical distribution should use real transactions. |
| M-02 | Original Falcon row used 666-byte signature and 897-byte public key but presented the label too close to a finalized FN-DSA standard. | FIPS 206 is not final as of this review date. The values are fixed padded Falcon/FN-DSA reference sizes, not FIPS 206 conformance evidence. | Renamed as a pre-standard padded reference. |
| M-03 | Original script-path model did not include a Taproot script-path baseline or compare the 33-byte Taproot control-block overhead with P2MR's 1-byte depth-zero control block. | It obscured the important P2MR vs P2TR script-path trade-off. | Added Taproot script-path and P2MR depth-zero/depth-one cases. |
| M-04 | Earlier serializer accepted CompactSize values above uint64 in the length helper and accepted booleans as integers. | API validation was inconsistent with Bitcoin CompactSize encoding. | Added strict unsigned-64-bit validation and bounded model item sizes. |
| M-05 | Earlier model used floating-point `ceil(weight / 4)`. | Floating-point rounding is unnecessary and can lose integer precision for very large values. | Uses exact integer formula `(weight + 3) // 4`. |
| M-06 | The speed benchmark did not report key sizes, key-generation time, library versions, or implementation identity, and only reported one median. | Results were difficult to reproduce or interpret. | Added backend labels, public-key sizes, key-generation timing, and environment metadata. |

### Low

| ID | Finding | Impact |
|---|---|---|
| L-01 | No per-input witness composition. | The model assumes every input uses the same witness stack. |
| L-02 | No annex parameter. | BIP-341/BIP-360 optional annex bytes are not represented. |
| L-03 | No script-execution or signature-verification CPU model. | Block capacity remains a size-only upper bound. |
| L-04 | The model uses zero-filled payload bytes for most witness items. | Byte length is correct for sizing; cryptographic validity is intentionally absent. |

## Serialization math

[BIP-141](https://bips.dev/141/) defines transaction weight and virtual size. For base (stripped) size B and total serialized size T:

`weight = 3 * B + T = 4 * B + witness_bytes`

`vsize = ceil(weight / 4) = (weight + 3) // 4`

A non-witness byte costs 4 WU. A witness byte costs 1 WU. The SegWit marker and flag are part of total serialization and therefore contribute 2 WU. CompactSize prefixes are part of the serialized bytes and must be counted at every level: input/output counts, witness item count, each witness item length, and scriptPubKey length.

### Default model output (1 input, 2 outputs)

The table below is generated from the current model. `tx/block` assumes a 4,000,000-WU block filled with one transaction type; `tx/s` divides by 600 seconds. These are size-only upper bounds.

| Scenario | Weight, WU | vsize, vB | tx/block | tx/s |
|---|---:|---:|---:|---:|
| ECDSA P2WPKH (72 B signature assumption) | 562 | 141 | 7,117 | 11.862 |
| Schnorr Taproot key path | 616 | 154 | 6,493 | 10.822 |
| Schnorr Taproot script path, depth 0 | 685 | 172 | 5,839 | 9.732 |
| Schnorr P2MR script path, depth 0 | 653 | 164 | 6,125 | 10.208 |
| Schnorr P2MR script path, depth 1 | 685 | 172 | 5,839 | 9.732 |
| FN-DSA-512 / Falcon padded reference | 2,126 | 532 | 1,881 | 3.135 |
| ML-DSA-44 P2MR | 4,295 | 1,074 | 931 | 1.552 |
| ML-DSA-65 P2MR | 5,824 | 1,456 | 686 | 1.143 |
| ML-DSA-87 P2MR | 7,782 | 1,946 | 514 | 0.857 |
| SLH-DSA-SHA2-128s P2MR | 8,447 | 2,112 | 473 | 0.788 |
| SLH-DSA-SHA2-128f P2MR | 17,679 | 4,420 | 226 | 0.377 |
| Hybrid Schnorr + ML-DSA-44 P2MR | 4,394 | 1,099 | 910 | 1.517 |

The ML-DSA/Falcon/SLH-DSA rows are hypothetical witness layouts. Their displayed capacity does not imply they can be executed under current tapscript rules.

The revised serializer constructs version, input count and inputs, output count and outputs, marker/flag, witness stacks, and locktime. It derives weight from the resulting byte arrays. It still uses dummy prevouts and outputs; it does not create a valid spend.

## Spend-path accounting

### Key path (Taproot)

- Output: `OP_1 PUSH32 <x-only output key>`, 34 scriptPubKey bytes.
- Witness: one 64-byte default BIP-340 signature.
- Witness serialization: 1-byte item count + 1-byte length + 64-byte signature = 66 bytes.

### Script path (Taproot)

- Witness: initial stack + leaf script + control block.
- Control block length: `33 + 32*m` bytes (control byte + internal key + Merkle path).
- The model includes a depth-zero Schnorr script-path reference with a 34-byte x-only CHECKSIG leaf and a 33-byte control block.

### Script path (P2MR)

- Output: `OP_2 PUSH32 <script-tree Merkle root>`, 34 scriptPubKey bytes.
- Witness: initial stack + leaf script + control block.
- Control block length: `1 + 32*m` bytes; P2MR omits Taproot's 32-byte internal key.
- Control byte low bit must be 1. The model emits `0xc1` for the illustrative `0xc0` leaf version.
- At depth 0 the control block is 1 byte; at depth 1 it is 33 bytes.
- At depth 8, the control block is 257 bytes, so its CompactSize length prefix grows from 1 to 3 bytes.

The [BIP-360 version](https://bips.dev/360/) matters. Version 0.12.0 made depth-zero trees anyone-can-spend; version 0.13.0 (dated 2026-12-04 in the current draft history) restores execution of depth-zero leaf scripts. The model's depth-zero Schnorr example is intended as a 0.13.0-style script path. P2MR remains a draft, not deployed Bitcoin consensus.

### Hybrid

The hybrid row serializes an ML-DSA-44 signature (2,420 B), a BIP-340 signature (64 B), a 1,350-byte leaf script `<schnorr_pk> CHECKSIGVERIFY <pq_pk> CHECKPQSIG`, and a P2MR control block. The PQ opcode is hypothetical; this is an accounting scenario, not a valid script.

## Standards size audit

| Scheme | Public key | Signature | Source/status |
|---|---:|---:|---|
| ML-DSA-44 | 1,312 B | 2,420 B | FIPS 204, final |
| ML-DSA-65 | 1,952 B | 3,309 B | FIPS 204, final |
| ML-DSA-87 | 2,592 B | 4,627 B | FIPS 204, final |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | FIPS 205, final |
| SLH-DSA-SHA2-128f | 32 B | 17,088 B | FIPS 205, final |
| Falcon-512 / FN-DSA-512 padded reference | 897 B | 666 B | Fixed padded encoding in the Falcon/FN-DSA draft ecosystem; FIPS 206 not final |

FIPS 204 and FIPS 205 parameter sizes are fixed by their published standards ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). The 666/897-byte padded Falcon reference is listed in the [IETF COSE Falcon draft](https://datatracker.ietf.org/doc/html/draft-ietf-cose-falcon-07); it must not be labelled FIPS-conformant. NIST IR 8547 (October 2026) still says NIST is developing a FALCON-derived FIPS, so FIPS 206 is not final ([NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)).

## Speed benchmark methodology

The revised benchmark uses coincurve, a Python binding to libsecp256k1, for a 32-byte-message BIP-340 baseline. It uses cryptography's ML-DSA API for ML-DSA and optionally liboqs-python 0.17.0 for SLH-DSA and the pre-standard Falcon-padded-512 mechanism when the local build enables them.

Important limitations:

1. This is a primitive microbenchmark, not Bitcoin Core's full script interpreter or transaction validation path.
2. The BIP-340 benchmark uses a fixed all-zero 32-byte aux-randomness value for repeatability. Do not copy this setting into production wallet signing.
3. Different algorithms may come from different libraries and compiler configurations. The table must always show the backend and version.
4. liboqs Falcon results are Falcon reference implementation results, not FIPS 206 conformance results.
5. The benchmark uses a fixed 32-byte message for all schemes. It does not compute BIP-341/BIP-342 sighashes or a future PQ signature message.
6. A credible node benchmark must also measure malformed/adversarial inputs, worst-case verification time, memory, allocation behavior, batch effects, and deterministic per-input resource accounting.

Install the BIP-340 and ML-DSA adapters with:

    python3 -m pip install -r requirements-speed.txt

Optional liboqs support requires a working liboqs native build and liboqs-python:

    python3 -m pip install -r requirements-speed-oqs.txt
    python3 speed.py --include-oqs

## Priority roadmap

1. **P0:** Keep the P2MR control-byte and CompactSize regression tests. Do not describe a parser-only Core check as consensus validation.
2. **P1:** Replace the homogeneous transaction template with a list of input/output models, including mixed witness types and optional annex.
3. **P1:** Implement an executable script-level PQ design proposal with exact leaf script bytes, signature-message serialization, public-key placement, and test vectors. Until then keep PQ rows explicitly hypothetical.
4. **P1:** Define deterministic verification-cost units and a DoS budget before publishing any tx/s claim.
5. **P2:** Add real transaction corpus distributions for P2WPKH, Taproot key path, Taproot script path, and multisig/script-heavy cases.
6. **P2:** Run speed benchmarks on at least two CPU architectures and pin exact compiler/library builds.
7. **P3:** Add fee-rate and witness discount sensitivity analysis, and model transaction weight at realistic input/output counts.

## Verdict

The revised model is useful now as a transparent first-order byte-cost calculator and for comparing witness layouts. It is not yet credible evidence that ML-DSA, SLH-DSA, or Falcon can be integrated into Bitcoin as-is. The critical missing work is a consensus-specified PQ validation path, large-stack handling, signature-message definition, and deterministic CPU/DoS accounting. Until those exist, the only defensible claim is: "these are serialized-size scenarios under stated assumptions."
