"""Deterministic Bitcoin transaction byte serializer for size-model fixtures.

This module serializes synthetic transactions with fixed dummy prevouts and
outputs. It does not validate scripts, signatures, or consensus semantics.
"""
from dataclasses import dataclass
import math


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("CompactSize cannot encode a negative integer")
    if n < 0xFD:
        return bytes((n,))
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    if n <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + n.to_bytes(8, "little")
    raise ValueError("CompactSize value exceeds uint64")


def _script_pubkey(length: int, witness_version: int = 1) -> bytes:
    if length < 0:
        raise ValueError("scriptPubKey length cannot be negative")
    if length == 22:
        return b"\x00\x14" + bytes(20)
    if length == 34 and 0 <= witness_version <= 16:
        opcode = 0x00 if witness_version == 0 else 0x50 + witness_version
        return bytes((opcode, 0x20)) + bytes(32)
    return bytes(length)


def _serialize_input() -> bytes:
    return bytes(32) + (0).to_bytes(4, "little") + b"\x00" + b"\xff" * 4


def _serialize_output(script: bytes) -> bytes:
    return (10_000).to_bytes(8, "little") + compact_size(len(script)) + script


def serialize_witness(items: tuple[int, ...] | list[int]) -> bytes:
    if any(not isinstance(n, int) or n < 0 for n in items):
        raise ValueError("Witness item lengths must be non-negative integers")
    return compact_size(len(items)) + b"".join(
        compact_size(n) + bytes(n) for n in items
    )


@dataclass(frozen=True)
class SerializedTransaction:
    stripped: bytes
    total: bytes

    @property
    def weight(self) -> int:
        return len(self.stripped) * 3 + len(self.total)

    @property
    def vsize(self) -> int:
        return math.ceil(self.weight / 4)


def serialize_transaction(
    witness_items: tuple[int, ...] | list[int],
    script_pubkey_len: int,
    inputs: int = 1,
    outputs: int = 2,
    witness_version: int = 1,
) -> SerializedTransaction:
    if inputs < 1 or outputs < 1:
        raise ValueError("inputs and outputs must be at least 1")
    if script_pubkey_len < 0:
        raise ValueError("scriptPubKey length cannot be negative")

    script = _script_pubkey(script_pubkey_len, witness_version)
    version = (2).to_bytes(4, "little")
    locktime = bytes(4)
    vin_count = compact_size(inputs)
    vin = _serialize_input() * inputs
    vout_count = compact_size(outputs)
    vout = _serialize_output(script) * outputs

    stripped = version + vin_count + vin + vout_count + vout + locktime
    total = (
        version + b"\x00\x01" + vin_count + vin + vout_count + vout
        + serialize_witness(witness_items) * inputs + locktime
    )
    return SerializedTransaction(stripped=stripped, total=total)
