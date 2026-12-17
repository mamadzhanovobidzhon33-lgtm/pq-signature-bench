"""Deterministic Bitcoin transaction byte serializer for size-model fixtures.

This is not a consensus implementation. It serializes controlled synthetic
transactions and deliberately does not validate scripts, signatures, UTXOs,
or witness commitments.
"""
from dataclasses import dataclass

MAX_COMPACT_SIZE = 0xFFFFFFFFFFFFFFFF
MAX_P2MR_DEPTH = 128
MAX_MODEL_ITEM_BYTES = 4_000_000


def compact_size(n: int) -> bytes:
    if type(n) is not int or n < 0 or n > MAX_COMPACT_SIZE:
        raise ValueError("CompactSize value must be an unsigned 64-bit integer")
    if n < 0xFD:
        return bytes((n,))
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _script_pubkey(length: int, witness_version: int) -> bytes:
    if type(length) is not int or length < 0:
        raise ValueError("scriptPubKey length must be a non-negative integer")
    if type(witness_version) is not int or not 0 <= witness_version <= 16:
        raise ValueError("witness_version must be an integer from 0 to 16")
    if length == 22 and witness_version == 0:
        return b"\x00\x14" + bytes(20)
    if length == 34:
        opcode = 0x00 if witness_version == 0 else 0x50 + witness_version
        return bytes((opcode, 0x20)) + bytes(32)
    return bytes(length)


def _serialize_input() -> bytes:
    # Dummy prevout, empty scriptSig, final sequence. Not a spendable input.
    return bytes(32) + (0).to_bytes(4, "little") + b"\x00" + b"\xff" * 4


def _serialize_output(script: bytes) -> bytes:
    return (10_000).to_bytes(8, "little") + compact_size(len(script)) + script


def _validate_item_lengths(items) -> tuple[int, ...]:
    try:
        values = tuple(items)
    except TypeError as exc:
        raise ValueError("witness items must be an iterable of lengths") from exc
    if len(values) > MAX_COMPACT_SIZE:
        raise ValueError("too many witness items")
    for n in values:
        if type(n) is not int or not 0 <= n <= MAX_MODEL_ITEM_BYTES:
            raise ValueError(
                f"witness item lengths must be integers in [0, {MAX_MODEL_ITEM_BYTES}]"
            )
    return values


def serialize_witness(
    items: tuple[int, ...] | list[int],
    *,
    p2mr_control_block_index: int | None = None,
) -> bytes:
    """Serialize witness item lengths; optionally emit a valid-format P2MR control byte.

    The P2MR control byte is set to 0xc1 (leaf version 0xc0, parity bit 1).
    The Merkle path bytes are zero placeholders and are not a valid proof.
    """
    lengths = _validate_item_lengths(items)
    payloads = []
    for index, length in enumerate(lengths):
        if index == p2mr_control_block_index:
            if length < 1 or (length - 1) % 32:
                raise ValueError("P2MR control block length must be 1 + 32*m")
            depth = (length - 1) // 32
            if depth > MAX_P2MR_DEPTH:
                raise ValueError("P2MR control block depth exceeds 128")
            payload = b"\xc1" + bytes(length - 1)
        else:
            payload = bytes(length)
        payloads.append(compact_size(length) + payload)
    return compact_size(len(lengths)) + b"".join(payloads)


@dataclass(frozen=True)
class SerializedTransaction:
    stripped: bytes
    total: bytes

    @property
    def weight(self) -> int:
        # BIP141: 3 * stripped_size + total_size.
        return 3 * len(self.stripped) + len(self.total)

    @property
    def vsize(self) -> int:
        return (self.weight + 3) // 4


def serialize_transaction(
    witness_items: tuple[int, ...] | list[int],
    script_pubkey_len: int,
    inputs: int = 1,
    outputs: int = 2,
    witness_version: int = 1,
) -> SerializedTransaction:
    """Serialize a synthetic all-SegWit transaction with identical input witnesses."""
    if type(inputs) is not int or not 1 <= inputs <= 100_000:
        raise ValueError("inputs must be an integer in [1, 100000]")
    if type(outputs) is not int or not 1 <= outputs <= 100_000:
        raise ValueError("outputs must be an integer in [1, 100000]")
    if type(script_pubkey_len) is not int or script_pubkey_len < 0:
        raise ValueError("scriptPubKey length must be a non-negative integer")

    lengths = _validate_item_lengths(witness_items)
    if not lengths:
        raise ValueError("SegWit transaction model requires a non-empty witness")
    p2mr_control_index = None
    if witness_version == 2:
        if len(lengths) < 2:
            raise ValueError("P2MR witness requires initial stack, script, and control block")
        p2mr_control_index = len(lengths) - 1
        control_len = lengths[p2mr_control_index]
        if control_len < 1 or (control_len - 1) % 32:
            raise ValueError("P2MR control block length must be 1 + 32*m")
        if (control_len - 1) // 32 > MAX_P2MR_DEPTH:
            raise ValueError("P2MR control block depth exceeds 128")

    script = _script_pubkey(script_pubkey_len, witness_version)
    version = (2).to_bytes(4, "little")
    locktime = bytes(4)
    vin_count = compact_size(inputs)
    vin = _serialize_input() * inputs
    vout_count = compact_size(outputs)
    vout = _serialize_output(script) * outputs

    stripped = version + vin_count + vin + vout_count + vout + locktime
    witness = serialize_witness(
        lengths, p2mr_control_block_index=p2mr_control_index
    )
    total = version + b"\x00\x01" + vin_count + vin + vout_count + vout + witness * inputs + locktime
    return SerializedTransaction(stripped=stripped, total=total)
