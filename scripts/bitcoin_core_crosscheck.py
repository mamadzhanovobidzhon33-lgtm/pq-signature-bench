#!/usr/bin/env python3
"""Cross-check synthetic transaction serialization against Bitcoin Core RPC.

The Core decoder parses bytes and reports serialized sizes. It does not check
prevout existence, script validity, signatures, relay policy, or consensus.
"""
import json
import os
import subprocess

from bench import SCHEMES, transaction_sizes


def main() -> None:
    cli = os.environ.get("BITCOIN_CLI", "bitcoin-cli")
    rpc_user = os.environ.get("BITCOIN_RPC_USER", "pqbench")
    rpc_password = os.environ.get("BITCOIN_RPC_PASSWORD", "pqbench-ci-only")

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
            "strippedsize": len(tx.stripped),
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
        if len(decoded["vin"]) != 2 or len(decoded["vout"]) != 2:
            raise AssertionError(f"{scheme.name}: decoded input/output counts differ")

        checked += 1
        print(
            f"PASS {scheme.name}: size={decoded['size']} "
            f"stripped={decoded['strippedsize']} weight={decoded['weight']} "
            f"vsize={decoded['vsize']}"
        )

    print(f"Bitcoin Core independently decoded {checked} synthetic transactions.")


if __name__ == "__main__":
    main()
