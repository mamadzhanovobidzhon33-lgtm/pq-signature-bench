"""Serialization-only helper for the proposed ML-DSA-44 P2MR witness.

This module does not verify signatures, scripts, or P2MR Merkle proofs. It is
not Bitcoin consensus code.
"""

ML_DSA_44_PUBLIC_KEY_SIZE = 1312
ML_DSA_44_SIGNATURE_SIZE = 2420
MAX_P2MR_CONTROL_BLOCK_DEPTH = 128


def compact_size(n: int) -> bytes:
    """Encode an unsigned Bitcoin CompactSize integer."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise ValueError("CompactSize requires a non-negative integer")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    if n <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + n.to_bytes(8, "little")
    raise ValueError("CompactSize integer is too large")


def serialize_witness(items: list[bytes]) -> bytes:
    """Serialize witness stack item count and each CompactSize-prefixed item."""
    if not isinstance(items, list):
        raise TypeError("witness items must be a list")
    out = bytearray(compact_size(len(items)))
    for item in items:
        if not isinstance(item, bytes):
            raise TypeError("each witness item must be bytes")
        out.extend(compact_size(len(item)))
        out.extend(item)
    return bytes(out)


def build_mldsa44_p2mr_witness(
    signature: bytes,
    public_key: bytes,
    leaf_script: bytes,
    control_block: bytes,
) -> bytes:
    """Build the proposed [signature, public key, script, control] witness.

    The leaf script's semantics and the control block's Merkle proof are not
    validated here. The control block length must match BIP-360's 1 + 32*m
    encoding for m in [0, 128].
    """
    if not isinstance(signature, bytes) or len(signature) != ML_DSA_44_SIGNATURE_SIZE:
        raise ValueError(f"ML-DSA-44 signature must be exactly {ML_DSA_44_SIGNATURE_SIZE} bytes")
    if not isinstance(public_key, bytes) or len(public_key) != ML_DSA_44_PUBLIC_KEY_SIZE:
        raise ValueError(f"ML-DSA-44 public key must be exactly {ML_DSA_44_PUBLIC_KEY_SIZE} bytes")
    if not isinstance(leaf_script, bytes) or len(leaf_script) == 0:
        raise ValueError("leaf script must be a non-empty byte string")
    if not isinstance(control_block, bytes):
        raise TypeError("control block must be bytes")
    if len(control_block) < 1 or (len(control_block) - 1) % 32:
        raise ValueError("control block length must be 1 + 32*m bytes")
    if control_block[0] & 1 != 1:
        raise ValueError("P2MR control byte low bit must be 1")
    depth = (len(control_block) - 1) // 32
    if depth > MAX_P2MR_CONTROL_BLOCK_DEPTH:
        raise ValueError("control block depth exceeds BIP-360 limit")

    return serialize_witness([signature, public_key, leaf_script, control_block])
