"""Serialization and commitment helpers for the proposed ML-DSA-44 P2MR spend.

This module does not verify signatures or execute scripts. It is not Bitcoin
consensus code. The leaf version and opcode are unassigned placeholders.

TapLeaf/TapBranch hashing follows the BIP-360 draft (v0.13.0).
"""
import hashlib

ML_DSA_44_PUBLIC_KEY_SIZE = 1312
ML_DSA_44_SIGNATURE_SIZE = 2420
MAX_P2MR_CONTROL_BLOCK_DEPTH = 128
PLACEHOLDER_LEAF_VERSION = 0xC2
PLACEHOLDER_OPCODE = 0xBB  # stands for a future OP_CHECKSIG_MLDSA44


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


def mldsa44_leaf_script(public_key: bytes) -> bytes:
    """<public_key> OP_CHECKSIG_MLDSA44.

    The key is part of the script so that the output commits to it.
    """
    if not isinstance(public_key, bytes) or len(public_key) != ML_DSA_44_PUBLIC_KEY_SIZE:
        raise ValueError(f"ML-DSA-44 public key must be exactly {ML_DSA_44_PUBLIC_KEY_SIZE} bytes")
    push = b"\x4d" + len(public_key).to_bytes(2, "little")  # OP_PUSHDATA2
    return push + public_key + bytes([PLACEHOLDER_OPCODE])


def tagged_hash(tag: str, data: bytes) -> bytes:
    prefix = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(prefix + prefix + data).digest()


def tapleaf_hash(script: bytes, leaf_version: int) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def p2mr_merkle_root(script: bytes, control_block: bytes) -> bytes:
    """Root implied by a leaf script and its control block."""
    if not isinstance(control_block, bytes):
        raise TypeError("control block must be bytes")
    if len(control_block) < 1 or (len(control_block) - 1) % 32:
        raise ValueError("control block length must be 1 + 32*m bytes")
    if (len(control_block) - 1) // 32 > MAX_P2MR_CONTROL_BLOCK_DEPTH:
        raise ValueError("control block depth exceeds BIP-360 limit")
    if control_block[0] & 1 != 1:
        raise ValueError("P2MR control byte low bit must be 1")

    node = tapleaf_hash(script, control_block[0] & 0xFE)
    for start in range(1, len(control_block), 32):
        sibling = control_block[start:start + 32]
        node = tagged_hash("TapBranch", min(node, sibling) + max(node, sibling))
    return node


def p2mr_script_pubkey(merkle_root: bytes) -> bytes:
    if len(merkle_root) != 32:
        raise ValueError("Merkle root must be 32 bytes")
    return b"\x52\x20" + merkle_root  # OP_2 PUSH32


def build_mldsa44_p2mr_witness(
    signature: bytes,
    public_key: bytes,
    control_block: bytes,
) -> bytes:
    """Build the proposed [signature, leaf script, control block] witness."""
    if not isinstance(signature, bytes) or len(signature) != ML_DSA_44_SIGNATURE_SIZE:
        raise ValueError(f"ML-DSA-44 signature must be exactly {ML_DSA_44_SIGNATURE_SIZE} bytes")
    script = mldsa44_leaf_script(public_key)
    p2mr_merkle_root(script, control_block)  # validates the control block
    if control_block[0] & 0xFE != PLACEHOLDER_LEAF_VERSION:
        raise ValueError("control block has the wrong leaf version")
    return serialize_witness([signature, script, control_block])
