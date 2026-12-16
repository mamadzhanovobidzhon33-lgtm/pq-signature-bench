# Transaction Model Audit

Date: 2026-12-16  
Scope: review of `bench.py` on `main` (commit `2f1f6f462d28d0c6c1ce2e0e3799b921b27671e5`).

## Summary

The current calculator is internally consistent as a simplified, hypothetical witness-size model. It is not a consensus-accurate implementation of a post-quantum Bitcoin spend, and its capacity figures must be read as upper-bound arithmetic under the stated assumptions.

No benchmark code or displayed results are changed by this audit.

## What the current model counts correctly

- Base transaction serialization includes version, CompactSize input/output counts, fixed-size outpoints, empty native-SegWit scriptSig length, sequence, outputs, and locktime.
- Output serialization includes the 8-byte amount, CompactSize script length, and scriptPubKey bytes.
- Witness serialization includes the per-input stack item count and each item's CompactSize length prefix plus payload.
- The 2-byte SegWit marker/flag is included once per transaction, not once per input.
- The Taproot key-path comparison uses one 64-byte witness item; the output already commits to the x-only output key, so a separate public-key witness item is not modeled.
- The weight-to-vsize conversion uses ceiling division, and the block capacity calculation floors the number of identical transactions that fit.

These statements describe the arithmetic implemented in `bench.py`; they do not prove that the hypothetical PQ spend is valid under Bitcoin consensus.

## Findings and limitations

### 1. High: the post-quantum spend template is hypothetical

The PQ rows assume a 34-byte scriptPubKey and a witness containing the raw signature and public key. The 34-byte length is not a generic rule for PQ outputs; it does happen to match the P2MR output length, but the model does not implement P2MR's script-tree commitment or spend witness. See the BIP-360 cross-check below. A real design must specify:
- the output script and commitment construction;
- what exactly is committed to (full public key, hash, script, or another object);
- how the public key and signature are revealed and checked;
- the script or validation mechanism and its witness data;
- any script-path/control-block or other required data.

Until that is specified, the PQ vB figures compare byte-count assumptions, not an implementable Bitcoin transaction format.

### 2. Medium: witness discount is assumed, not guaranteed for a future design

All modeled witness bytes are counted at 1 WU per byte. This matches the current SegWit weight accounting for witness data, but a future consensus design could choose different validation and accounting rules. The results should not be presented as a prediction of future block capacity.

### 3. Medium: block capacity is an idealized upper bound

`BLOCK_WEIGHT // tx_weight` assumes a block filled entirely with identical transactions. It excludes coinbase, block-level overhead, other transaction types, and practical packing effects. The displayed tx/s is this idealized count divided by 600 seconds, not measured network throughput.

### 4. Low: ECDSA P2WPKH uses a fixed 72-byte signature assumption

Actual DER-encoded ECDSA witness signatures vary in length and include a sighash byte. The current 72-byte value is an approximation. The README already discloses that the real length varies; a later refinement could model a representative size or a min/typical/max range.

## Reference transaction shapes

- Native P2WPKH: witness stack contains signature and compressed public key; the output scriptPubKey is 22 bytes.
- Taproot key path: witness normally contains the Schnorr signature (64 bytes for default sighash, 65 bytes when an explicit non-default sighash byte is present); the output scriptPubKey is 34 bytes.
- The PQ rows currently use a custom abstract shape: signature + raw public key in witness, with a 34-byte output. This is not equivalent to a defined P2TR or P2WSH spend and omits the validation script/commitment mechanics.

## BIP-360 / P2MR cross-check (draft v0.13.0)

The current BIP-360 draft defines Pay-to-Merkle-Root (P2MR) as a SegWit v2 output whose 34-byte scriptPubKey is `OP_2 OP_PUSHBYTES_32 <32-byte script-tree Merkle root>`. The 34-byte output length matches P2MR. However, BIP-360 v0.12.0 made depth-zero trees anyone-can-spend; v0.13.0 restores normal script execution for these trees. A depth-zero signed reference spend is therefore valid under the current draft, though wallet/relay policy may discourage it. The model does not construct or validate a P2MR output.

Important distinction: BIP-360 is a draft output type, not a post-quantum signature algorithm or verifier. It removes the Taproot key-path spend and commits to a script-tree root. A P2MR spend reveals the selected leaf script and a control block, in addition to the initial witness stack elements. BIP-360 explicitly leaves post-quantum signature integration to future work; its example signed leaf uses ordinary 32-byte Schnorr public-key `OP_CHECKSIG`, not ML-DSA or SLH-DSA.

For a depth-zero P2MR leaf using the draft's signed `OP_CHECKSIG` example, the witness is:
- stack item count: 1 byte;
- 64-byte Schnorr signature: 1-byte CompactSize length + 64 bytes;
- leaf script (push 32-byte public key, then `OP_CHECKSIG`): 1-byte CompactSize length + 34 bytes;
- control block: 1-byte CompactSize length + 1-byte control byte.

Total serialized witness: 103 bytes. The current Taproot key-path model uses 66 bytes (one-byte item count + one-byte length + 64-byte signature). Thus this depth-zero P2MR script-path spend adds 37 witness bytes over the Taproot key-path baseline. Each additional Merkle depth level adds 32 control-block bytes, with CompactSize boundary effects at larger depths.

This 103-byte figure is a P2MR Schnorr reference case only. It must not be copied as the ML-DSA/SLH-DSA witness size. A PQ version still needs a separately specified tapscript leaf/version or signature opcode, key encoding and commitment, witness stack layout, and consensus validation rules. The draft's 34-byte output length can be reused as the P2MR commitment output, but that alone does not make the current abstract PQ rows P2MR-compatible.

Source: [BIP-360 draft, version 0.13.0](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), especially Specification and Transaction Size and Fees.

## Recommended next steps

1. Keep the current table explicitly labeled as an abstract byte-size model.
2. Add a separate, named transaction template only after its output commitment and spend-validation mechanism are specified.
3. For each template, calculate the complete witness stack, including script and control data where applicable.
4. Keep current consensus rules and hypothetical future rules in separate columns; do not imply that a hypothetical PQ output is spendable today.
5. Treat the P2MR Schnorr reference case below as a separate baseline. Model a PQ P2MR spend only after its signature opcode/leaf version, key commitment, and full witness layout are specified.

## Conclusion

The existing arithmetic is useful for showing the scale of large PQ signatures. The largest uncertainty is not the CompactSize arithmetic; it is the missing consensus-level definition of the post-quantum output and spend path. Treat the PQ capacity rows as scenario estimates, not Bitcoin protocol forecasts.
