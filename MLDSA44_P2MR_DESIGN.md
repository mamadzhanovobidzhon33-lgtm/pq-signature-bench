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

The leaf script is `<ML-DSA-44 public key> OP_CHECKSIG_MLDSA44`. The public key MUST be inside the script: a P2MR output commits only to the script tree. If the key were a separate witness item under a one-opcode leaf, anyone could supply their own key and signature, and every such output would have the same Merkle root. An earlier revision of this document had that flaw.

The single depth-zero leaf used here relies on BIP-360 v0.13.0 (v0.12.0 made depth-zero trees anyone-can-spend).

## 4. Proposed spend template

Witness stack, in serialized order:

1. ML-DSA-44 signature: exactly 2,420 bytes;
2. leaf script: 1,316 bytes (`OP_PUSHDATA2`, 2-byte length, 1,312-byte key, 1-byte opcode);
3. control block: one byte at depth zero.

The leaf version `0xC2` and opcode byte `0xBB` in `pq_witness.py` are placeholders, not reserved or assigned values. Under the current draft a leaf with an unknown version succeeds unconditionally, so **such an output is spendable by anyone until a soft fork defines the new rules**.

The new leaf-version rules would:
- apply their own limits, allowing the 2,420-byte signature and the 1,312-byte key push, both above BIP-342's 520-byte limit;
- require exactly this script template and witness shape;
- reject empty, truncated, oversized, or extra elements;
- verify the P2MR control block and leaf commitment;
- execute the ML-DSA-44 check and fail closed on every parsing or verification error.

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
- signature length: exactly 2,420 bytes;
- leaf script: exactly 1,316 bytes, matching the template;
- control block: `1 + 32*m` bytes, `m` from 0 to 128;
- at most one ML-DSA-44 verification per input;
- reject all unknown algorithm identifiers and malformed encodings;
- enforce transaction weight and witness limits before allocating large temporary buffers;
- add a consensus verification-cost budget calibrated from worst-case verifier benchmarks, not from average timings.

The budget must be deterministic across supported implementations.

## 7. First-order witness-size estimate

| Item | Payload bytes | CompactSize prefix |
|---|---:|---:|
| ML-DSA-44 signature | 2,420 | 3 |
| leaf script | 1,316 | 3 |
| depth-zero control block | 1 | 1 |
| witness item count | — | 1 |

Total serialized witness: 3,745 bytes, the same as the `ML-DSA-44 P2MR` row in `bench.py`. Each extra tree level adds 32 bytes (plus 2 once the control block needs a 3-byte prefix).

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
2. Add a CompactSize boundary test for deep trees.
3. Benchmark ML-DSA-44 verification with a pinned library/version and reproducible hardware metadata.
4. Define the exact transaction message and generate positive/negative test vectors.
5. Ask an independent reviewer to challenge the leaf-version and resource-limit design before adding more algorithms.

## References

- BIP-360 draft v0.13.0: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- BIP-342 tapscript rules: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
- NIST FIPS 204 (ML-DSA): https://doi.org/10.6028/NIST.FIPS.204
