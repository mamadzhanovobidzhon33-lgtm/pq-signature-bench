# FIPS size audit

Status: checked against the final NIST standards on 2026-12-16.

This audit checks the raw public-key and signature lengths used by the size model. It does not validate transaction serialization, witness policy, or implementation correctness.

## FIPS 204 — ML-DSA

NIST FIPS 204, Table 2 (page 16), gives these sizes:

| Parameter set | Public key (bytes) | Signature (bytes) |
|---|---:|---:|
| ML-DSA-44 | 1312 | 2420 |
| ML-DSA-65 | 1952 | 3309 |
| ML-DSA-87 | 2592 | 4627 |

Official source: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf

All three ML-DSA rows in the repository's size table and `bench.py` match FIPS 204.

## FIPS 205 — SLH-DSA

NIST FIPS 205, Table 2 (page 43), gives these sizes for the 128-bit parameter sets:

| Parameter set | Public key (bytes) | Signature (bytes) |
|---|---:|---:|
| SLH-DSA-SHA2-128s | 32 | 7856 |
| SLH-DSA-SHAKE-128s | 32 | 7856 |
| SLH-DSA-SHA2-128f | 32 | 17088 |
| SLH-DSA-SHAKE-128f | 32 | 17088 |

Official source: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf

The repository's abbreviated labels `SLH-DSA-128s` and `SLH-DSA-128f` use the same lengths for SHA2 and SHAKE variants. Both entries match FIPS 205.

## Falcon / FN-DSA

The repository lists Falcon-512 with a 897-byte public key and 666-byte padded signature. These values are not covered by FIPS 204 or FIPS 205, which standardize ML-DSA and SLH-DSA respectively. Keep Falcon clearly separated and cite its own applicable specification or implementation source. Do not describe these values as verified against FIPS 204/205.

## Conclusion

- ML-DSA-44/65/87: exact match to FIPS 204, Table 2.
- SLH-DSA 128s/128f (SHA2 and SHAKE): exact match to FIPS 205, Table 2.
- Falcon-512: outside the scope of FIPS 204/205; separate verification required.
- This confirms algorithm artifact lengths only. It does not prove that the current Bitcoin-like transaction model correctly accounts for witness serialization, scripts, control blocks, or future consensus rules.

