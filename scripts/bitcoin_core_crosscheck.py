#!/usr/bin/env python3
"""Cross-check synthetic transaction serialization against Bitcoin Core RPC.

The Core decoder parses bytes and reports serialized sizes. It does not check
prevout existence, script validity, signatures, relay policy, or consensus.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench import SCHEMES, transaction_sizes


def main() -> None:
    cli = os.environ.get("BITCOIN_CLI", "bitcoin-cli")
    rpc_user = os.environ.get("BITCOIN_RPC_USER", "pqbench")
    rpc_password = os.environ.get("BITCOIN_RPC_PASSWORD", "pqbench-ci-only")
    datadir = os.environ.get("BITCOIN_DATADIR")

    checked = 0
    for scheme in SCHEMES.values():
        tx = transaction_sizes(
            scheme.witness_items,
            scheme.script_pubkey_len,
            inputs=2,
            outputs=2,
            witness_version=scheme.witness_version,
        )
        raw_hex = tx.total.hex()
        command = [
            cli, "-regtest",
            *([f"-datadir={datadir}"] if datadir else []),
            f"-rpcuser={rpc_user}",
            f"-rpcpassword={rpc_password}",
            "decoderawtransaction", raw_hex,
        ]
        completed = subprocess.run(
            command, check=True, capture_output=True, text=True
        )
        decoded = json.loads(completed.stdout)

        expected = {
            "size": len(tx.total),
            "weight": tx.weight,
            "vsize": tx.vsize,
        }
        for field, value in expected.items():
            actual = decoded.get(field)
            if actual != value:
                raise AssertionError(
                    f"{scheme.name}: Bitcoin Core {field}={actual}, "
                    f"serializer expected {value}"
                )
        if (decoded["weight"] - decoded["size"]) % 3:
            raise AssertionError(f"{scheme.name}: Core weight/size cannot yield an integer stripped size")
        core_stripped_size = (decoded["weight"] - decoded["size"]) // 3
        if core_stripped_size != len(tx.stripped):
            raise AssertionError(
                f"{scheme.name}: Bitcoin Core stripped size={core_stripped_size}, "
                f"serializer expected {len(tx.stripped)}"
            )
        if len(decoded["vin"]) != 2 or len(decoded["vout"]) != 2:
            raise AssertionError(f"{scheme.name}: decoded input/output counts differ")

        checked += 1
        print(
            f"PASS {scheme.name}: size={decoded['size']} "
            f"stripped={core_stripped_size} weight={decoded['weight']} "
            f"vsize={decoded['vsize']}"
        )

    print(f"Bitcoin Core independently decoded {checked} synthetic transactions.")


if __name__ == "__main__":
    main()
