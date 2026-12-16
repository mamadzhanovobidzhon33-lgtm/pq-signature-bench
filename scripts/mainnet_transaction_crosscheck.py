#!/usr/bin/env python3
"""Cross-check confirmed Bitcoin mainnet transactions against Bitcoin Core.

Raw transactions and confirmation status are fetched from the public mempool.space
REST API. The pinned txids make the sample set reproducible. This checks byte
parsing and size metadata only; it does not validate previous outputs or scripts.
"""
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SAMPLES = {
    "P2WPKH": "04f487fe9754a925c2e96492afeab47e7c839d0582eef80b3ecc9ca3afa05842",
    "Taproot key-path": "d8d482f4f6416dc58afc8e1ab7681cffa9fe47c1083c716a28b2063c73315ffb",
}


def fetch_text(url: str) -> str:
    request = Request(url, headers={"User-Agent": "pq-signature-bench/1.0"})
    with urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8").strip()


def classify_witness(decoded: dict, expected: str) -> None:
    inputs = decoded.get("vin", [])
    if not inputs:
        raise AssertionError(f"{expected}: transaction has no inputs")

    for index, txin in enumerate(inputs):
        if txin.get("scriptSig", {}).get("hex", ""):
            raise AssertionError(f"{expected}: input {index} is not native witness")
        witness = txin.get("txinwitness", [])
        lengths = [len(item) // 2 for item in witness]

        if expected == "P2WPKH":
            if (
                len(lengths) != 2
                or lengths[1] != 33
                or witness[1][:2] not in ("02", "03")
                or not 70 <= lengths[0] <= 73
            ):
                raise AssertionError(
                    f"P2WPKH: input {index} has unexpected witness lengths/content {lengths}"
                )
        elif expected == "Taproot key-path":
            if len(lengths) != 1 or lengths[0] not in (64, 65):
                raise AssertionError(
                    f"Taproot key-path: input {index} has unexpected witness lengths {lengths}"
                )
            if lengths[0] == 65 and witness[0][-2:].lower() not in {
                "01", "02", "03", "81", "82", "83"
            }:
                raise AssertionError(
                    f"Taproot key-path: input {index} has an invalid explicit sighash byte"
                )
        else:
            raise ValueError(f"Unknown expected transaction type: {expected}")


def classify_prevouts(details: dict, expected: str) -> None:
    """Check that the spent outputs match the expected native witness program."""
    inputs = details.get("vin", [])
    if not inputs:
        raise AssertionError(f"{expected}: API response has no inputs")

    for index, txin in enumerate(inputs):
        prevout = txin.get("prevout") or {}
        script = prevout.get("scriptpubkey", "").lower()
        if expected == "P2WPKH":
            valid = len(script) == 44 and script.startswith("0014")
        elif expected == "Taproot key-path":
            valid = len(script) == 68 and script.startswith("5120")
        else:
            raise ValueError(f"Unknown expected transaction type: {expected}")
        if not valid:
            raise AssertionError(
                f"{expected}: input {index} spends unexpected prevout scriptPubKey {script!r}"
            )


def main() -> None:
    cli = os.environ.get("BITCOIN_CLI", "bitcoin-cli")
    api = os.environ.get("MEMPOOL_API_BASE", "https://mempool.space/api").rstrip("/")
    datadir = os.environ.get("BITCOIN_DATADIR")
    rpc_user = os.environ.get("BITCOIN_RPC_USER", "pqbench")
    rpc_password = os.environ.get("BITCOIN_RPC_PASSWORD", "pqbench-ci-only")
    checked = 0

    for expected_type, txid in SAMPLES.items():
        try:
            details = json.loads(fetch_text(f"{api}/tx/{txid}"))
            status = details.get("status", {})
            if not status.get("confirmed"):
                raise AssertionError(f"{txid}: sample is not confirmed on mainnet")

            raw_hex = fetch_text(f"{api}/tx/{txid}/hex")
            if not raw_hex or len(raw_hex) % 2:
                raise AssertionError(f"{txid}: API returned invalid transaction hex")

            command = [cli, "-regtest"]
            if datadir:
                command.append(f"-datadir={datadir}")
            command.extend([
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_password}",
                "decoderawtransaction", raw_hex,
            ])
            completed = subprocess.run(
                command, check=True, capture_output=True, text=True
            )
            decoded = json.loads(completed.stdout)

            if decoded.get("txid") != txid:
                raise AssertionError(
                    f"{expected_type}: Core decoded txid={decoded.get('txid')}, expected {txid}"
                )

            core_size = decoded["size"]
            core_weight = decoded["weight"]
            core_vsize = decoded["vsize"]
            api_size = details["size"]
            api_weight = details["weight"]
            api_vsize = (api_weight + 3) // 4

            if len(raw_hex) // 2 != core_size:
                raise AssertionError(
                    f"{expected_type}: raw bytes={len(raw_hex) // 2}, Core size={core_size}"
                )
            for field, core_value, api_value in (
                ("size", core_size, api_size),
                ("weight", core_weight, api_weight),
                ("vsize", core_vsize, api_vsize),
            ):
                if core_value != api_value:
                    raise AssertionError(
                        f"{expected_type}: Core {field}={core_value}, "
                        f"mempool.space {field}={api_value}"
                    )

            classify_witness(decoded, expected_type)
            if len(details.get("vin", [])) != len(decoded["vin"]):
                raise AssertionError(f"{expected_type}: API/Core input count mismatch")
            classify_prevouts(details, expected_type)
            checked += 1
            print(
                f"PASS mainnet {expected_type}: txid={txid} "
                f"size={core_size} weight={core_weight} vsize={core_vsize} "
                f"inputs={len(decoded['vin'])} outputs={len(decoded['vout'])}"
            )
        except (URLError, TimeoutError) as exc:
            raise RuntimeError(
                f"Could not fetch {expected_type} sample from {api}: {exc}"
            ) from exc

    print(f"Bitcoin Core cross-checked {checked} confirmed mainnet transactions.")


if __name__ == "__main__":
    main()
