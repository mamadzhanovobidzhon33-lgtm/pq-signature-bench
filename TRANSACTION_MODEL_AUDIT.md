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

The PQ rows assume a 34-byte scriptPubKey and a witness containing the raw signature and public key. The 34-byte length is a chosen model parameter, not a generic Bitcoin rule for post-quantum outputs. A real design must specify:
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

## Recommended next steps

1. Keep the current table explicitly labeled as an abstract byte-size model.
2. Add a separate, named transaction template only after its output commitment and spend-validation mechanism are specified.
3. For each template, calculate the complete witness stack, including script and control data where applicable.
4. Keep current consensus rules and hypothetical future rules in separate columns; do not imply that a hypothetical PQ output is spendable today.
5. When a concrete BIP-360 design is selected, audit it against its actual draft and model its exact spend path rather than assuming it is interchangeable with the abstract PQ rows.

## Conclusion

The existing arithmetic is useful for showing the scale of large PQ signatures. The largest uncertainty is not the CompactSize arithmetic; it is the missing consensus-level definition of the post-quantum output and spend path. Treat the PQ capacity rows as scenario estimates, not Bitcoin protocol forecasts.
