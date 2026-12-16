# Research Design: ML-DSA-44 Spend in a P2MR Script Tree

Status: research proposal; not a BIP, not consensus-ready, not implemented in Bitcoin Core.  
Target: a single-key ML-DSA-44 spend committed by a P2MR output.  
Baseline documents: BIP-360 draft v0.13.0, BIP-342, NIST FIPS 204.

## 1. Executive summary

A post-quantum P2MR spend cannot be implemented by putting an ML-DSA-44 key and signature into an ordinary tapscript witness and executing today's `OP_CHECKSIG`.

There are two hard blockers:

1. ML-DSA-44 public keys are 1,312 bytes and signatures are 2,420 bytes. BIP-342's ordinary tapscript initial-stack element limit is 520 bytes.
2. Current tapscript signature opcodes verify BIP-340 Schnorr signatures. BIP-342's unknown-public-key-type behavior is deliberately upgradeable, but today it does not perform ML-DSA verification. Treating that behavior as PQ security would be dangerously wrong.

This proposal therefore uses a dedicated future P2MR leaf version / validation ruleset. The version byte and opcode below are placeholders, not assigned consensus values.

## 2. Scope and non-goals

In scope:
- one ML-DSA-44 public key;
- one ML-DSA-44 signature;
- one P2MR script-path spend;
- a transaction-bound message digest;
- bounded parsing and signature-verification work.

Out of scope:
- multisignature and threshold policies;
- hybrid Schnorr + ML-DSA spends;
- wallet/address encoding;
- activation method, deployment parameters, or a final BIP number;
- claims that P2MR or this proposal is active on Bitcoin mainnet.

## 3. Output commitment

Use a P2MR output as defined by the BIP-360 draft:

`OP_2 PUSH32 <script-tree Merkle root>`

The output commits to the leaf script through the P2MR TapLeaf/TapBranch construction. The leaf contains a dedicated ML-DSA verification instruction. The public key is supplied at spend time in the witness and is authenticated by the signature check itself; the leaf script commits to the algorithm and policy, not to the variable-length key bytes.

BIP-360 version nuance: v0.12.0 made depth-zero P2MR trees anyone-can-spend, but v0.13.0 restores normal script execution for these trees. Thus this proposal's depth-zero single-leaf example is valid under the current v0.13.0 draft. Wallet or relay policy may still discourage depth-zero spends.

## 4. Proposed spend template

Illustrative witness stack, in serialized order:

1. ML-DSA-44 signature: exactly 2,420 bytes;
2. ML-DSA-44 public key: exactly 1,312 bytes;
3. leaf script: one dedicated ML-DSA-44 verification opcode (one byte in this size-only sketch);
4. control block: one byte for depth zero (the control byte only).

The new leaf-version rules would:
- recognize the dedicated PQ leaf version before applying ordinary tapscript's 520-byte initial-stack element limit;
- parse exactly the expected witness shape for this single-key template;
- require exact ML-DSA-44 key and signature lengths;
- reject empty, truncated, oversized, or extra elements;
- verify the P2MR control block and leaf commitment;
- execute the dedicated ML-DSA-44 check and fail closed on every parsing or verification error.

A possible leaf-version value such as `0xC2` is only an example placeholder. It MUST NOT be treated as reserved, available, or safe to deploy without checking the current BIP-342/BIP-360 version space and obtaining Bitcoin consensus review.

A possible mnemonic opcode name is `OP_CHECKSIG_MLDSA44`; no opcode number is proposed. A dedicated leaf version with a small fixed validation grammar may be easier to review than extending legacy tapscript stack semantics, because it can define large-item limits and signature semantics together.

## 5. Signature message and domain separation

The signature must commit to the transaction being authorized, not merely to a caller-provided 32-byte message.

Proposed message construction, pending formal specification:

1. Construct the applicable BIP-341 common signature message for the transaction and spend (including the selected sighash mode and all relevant input/output commitments).
2. Include the P2MR leaf hash, a PQ key-version / algorithm identifier, and any script execution position data required by the chosen leaf semantics.
3. Hash the serialization with a dedicated tagged hash such as `BIP360/MLDSA44`, including an explicit protocol epoch and network/chain domain.
4. Pass the resulting fixed-length digest as the message to the FIPS 204 ML-DSA-44 verification procedure, with a fixed, specified context string.

The exact serialization, byte order, optional-field rules, sighash handling, context string, and domain-separation tag must be normative and covered by test vectors before implementation. This section is a design direction, not a complete signature-hash specification.

## 6. Resource and denial-of-service limits

The new validation rules must not simply remove the 520-byte limit without replacement.

Initial proposal for this one-key template:
- public-key length: exactly 1,312 bytes;
- signature length: exactly 2,420 bytes;
- leaf script: strict maximum, with the template's script exactly one opcode byte;
- control block: exact length derived from Merkle depth; depth bounded by the maximum permitted script-tree construction;
- at most one ML-DSA-44 verification per input under this template;
- reject all unknown algorithm identifiers and malformed encodings;
- enforce transaction weight and witness limits before allocating large temporary buffers;
- add a consensus verification-cost budget calibrated from worst-case verifier benchmarks, not from average timings.

A 520-byte exception for just these two authenticated witness items is not sufficient by itself. Consensus must also bound the CPU and memory cost of parsing and verifying them. The budget must be deterministic across supported implementations.

## 7. First-order witness-size estimate

For the illustrative depth-zero witness above:

| Item | Payload bytes | CompactSize prefix |
|---|---:|---:|
| ML-DSA-44 signature | 2,420 | 3 |
| ML-DSA-44 public key | 1,312 | 3 |
| one-byte leaf script | 1 | 1 |
| depth-zero control block | 1 | 1 |
| witness item count | — | 1 |

Total serialized witness: 3,743 bytes.

This is a serialization estimate only. It excludes any optional annex and assumes the one-byte script and one-byte depth-zero control block described above. Under current SegWit witness accounting, those bytes are witness weight, but a future PQ consensus design must explicitly decide its accounting and resource rules.

The current abstract ML-DSA-44 row models only signature + public key. The depth-zero P2MR template adds 4 witness bytes (one-byte script plus its prefix, and one-byte control block plus its prefix); the item-count prefix remains one byte. This is not yet a replacement for the existing abstract row.

## 8. Reproducible ML-DSA-44 experiment

The repository includes `experiments/mldsa44_benchmark.py`, which uses the pinned
`liboqs-python==0.16.0.2` wrapper and the `ML-DSA-44` mechanism. It generates
an ephemeral key pair, signs a fixed transaction-like byte string, verifies
valid signatures, and checks that a modified message and modified signature
are rejected. It reports key-generation time, median and p95 signing/verifying
times, implementation versions, environment metadata, and key/signature sizes.
It does not print or persist private key material.

The GitHub Actions workflow
`.github/workflows/mldsa44-experiment.yml` runs this experiment on pushes to
this research branch and uploads `mldsa44-results.json` as an artifact.
The default run uses 100 iterations. This fixed message is only a crypto API
test input; it is not a specified Bitcoin transaction sighash.

To run locally after installing the pinned dependency:

```sh
python -m pip install -r requirements-experiment.txt
python experiments/mldsa44_benchmark.py --iterations 100 --output mldsa44-results.json
```

## 9. Security review checklist

Before any implementation or public security claim:

- [ ] Independent review of the FIPS 204 implementation and test vectors.
- [ ] Normative transaction-message serialization and cross-implementation test vectors.
- [ ] Domain separation across algorithms, leaf versions, epochs, and networks.
- [ ] Malleability analysis for witness parsing and sighash modes.
- [ ] Worst-case CPU and memory measurements on reference and constrained hardware.
- [ ] Consensus-cost budget with deterministic behavior and DoS analysis.
- [ ] P2MR control-block and Merkle-proof test vectors, including depth boundaries.
- [ ] Differential tests across at least two independent verifier implementations.
- [ ] Fuzzing of parser, witness shape, script, control block, and signature inputs.
- [ ] Review by Bitcoin Script / consensus maintainers and cryptographic specialists.
- [ ] Separate wallet, descriptor, address, fee-estimation, and migration analysis.

## 10. Main risks

1. **Consensus complexity:** a new leaf version and validation grammar require a soft fork and broad review. They cannot be activated by this repository.
2. **DoS risk:** 2,420-byte signatures are not only a bandwidth cost; verification cost must be metered deterministically.
3. **Specification gap:** FIPS 204 defines ML-DSA, not how Bitcoin transaction fields are committed or how a Bitcoin node meters verification.
4. **P2MR draft status:** BIP-360 is a draft. Its current rules and version space can change.
5. **Implementation diversity:** consensus-critical cryptography must produce identical accept/reject outcomes across independent implementations.

## 11. Recommended next experiments

1. Implement a standalone serializer for the proposed witness shape; do not alter consensus code.
2. Add size tests for depths 1, 2, and a CompactSize boundary.
3. Benchmark ML-DSA-44 verification with a pinned library/version and reproducible hardware metadata.
4. Define the exact transaction message and generate positive/negative test vectors.
5. Ask an independent reviewer to challenge the leaf-version and resource-limit design before adding more algorithms.

## References

- BIP-360 draft v0.13.0: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- BIP-342 tapscript rules: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
- NIST FIPS 204 (ML-DSA): https://doi.org/10.6028/NIST.FIPS.204
