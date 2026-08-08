#!/usr/bin/env python3
"""
Generate golden signed-transaction fixtures with embit — the same library
SeedSigner, Specter DIY and Krux use for ECDSA signing.

Requires: pip install embit  (or use the project's .venv)

Usage:
  .venv/bin/python scripts/gen_embit_fixtures.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from embit import bip32, bip39, script
from embit.script import Witness
from embit.transaction import Transaction, TransactionInput, TransactionOutput

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "embit_signed_txs.json"

BIP84_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
MNEMONIC_24 = (
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd "
    "amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
)
EXTERNAL_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"


def derive(root: bip32.HDKey, account: int, change: int, index: int) -> bip32.HDKey:
    return root.derive(f"m/84h/0h/{account}h/{change}/{index}")


def sign_tx(spec: dict, grind: bool) -> str:
    seed = bip39.mnemonic_to_seed(spec["mnemonic"])
    root = bip32.HDKey.from_seed(seed)
    vins = []
    for inp in spec["inputs"]:
        # embit stores txids in display (RPC) order and reverses them on serialize.
        txid = bytes.fromhex(inp["txid"])
        vins.append(TransactionInput(txid, inp["vout"], sequence=inp["sequence"]))
    vouts = []
    for out in spec["outputs"]:
        if out["dest"]["kind"] == "address":
            spk = script.address_to_scriptpubkey(out["dest"]["address"])
        else:
            key = derive(
                root,
                out["dest"]["account"],
                out["dest"].get("change", 1),
                out["dest"]["addressIndex"],
            )
            spk = script.p2wpkh(key)
        vouts.append(TransactionOutput(out["amountSats"], spk))
    tx = Transaction(version=2, vin=vins, vout=vouts, locktime=spec["lockTime"])
    for i, inp in enumerate(spec["inputs"]):
        key = derive(root, inp["account"], inp["change"], inp["addressIndex"])
        sc = script.p2pkh(key)
        msg_hash = tx.sighash_segwit(i, sc, inp["amountSats"])
        sig = key.key.sign(msg_hash, grind=grind)
        tx.vin[i].witness = Witness([sig.serialize() + bytes([1]), key.sec()])
    return tx.serialize().hex()


FIXTURE_SPECS = [
    {
        "id": "two-input-change",
        "mnemonic": BIP84_MNEMONIC,
        "lockTime": 901_234,
        "inputs": [
            {
                "txid": "75ddabb27b8845f5247975c8a5ba7c6f336c4570708ebe230caf6db5217ae858",
                "vout": 3,
                "amountSats": 250_000,
                "account": 0,
                "change": 0,
                "addressIndex": 5,
                "sequence": 0xFFFFFFFD,
            },
            {
                "txid": "1dea7cd05979072a3578cab271c02244ea8a090bbb46aa680a65ecd27d77cf05",
                "vout": 42,
                "amountSats": 125_000,
                "account": 1,
                "change": 1,
                "addressIndex": 77,
                "sequence": 0xFFFFFFFD,
            },
        ],
        "outputs": [
            {"amountSats": 200_000, "dest": {"kind": "address", "address": EXTERNAL_ADDRESS}},
            {
                "amountSats": 170_000,
                "dest": {"kind": "change", "account": 0, "change": 1, "addressIndex": 12},
            },
        ],
    },
    {
        "id": "single-input-24word",
        "mnemonic": MNEMONIC_24,
        "lockTime": 0,
        "inputs": [
            {
                "txid": "f" * 63 + "e",
                "vout": 0,
                "amountSats": 2_000,
                "account": 3,
                "change": 0,
                "addressIndex": 499,
                "sequence": 0xFFFFFFFF,
            }
        ],
        "outputs": [
            {"amountSats": 1_500, "dest": {"kind": "address", "address": EXTERNAL_ADDRESS}},
        ],
    },
    {
        "id": "high-locktime",
        "mnemonic": BIP84_MNEMONIC,
        "lockTime": 1_999_999,
        "inputs": [
            {
                "txid": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
                "vout": 7,
                "amountSats": 50_000,
                "account": 0,
                "change": 1,
                "addressIndex": 0,
                "sequence": 0xFFFFFFFD,
            }
        ],
        "outputs": [
            {"amountSats": 20_000, "dest": {"kind": "address", "address": EXTERNAL_ADDRESS}},
            {
                "amountSats": 28_000,
                "dest": {"kind": "change", "account": 0, "change": 1, "addressIndex": 3},
            },
        ],
    },
]


def main() -> int:
    fixtures = []
    for spec in FIXTURE_SPECS:
        grind_hex = sign_tx(spec, grind=True)
        plain_hex = sign_tx(spec, grind=False)
        fixtures.append(
            {
                "id": spec["id"],
                "spec": {
                    "mnemonic": spec["mnemonic"],
                    "lockTime": spec["lockTime"],
                    "psbtVersion": 2,
                    "inputs": [
                        {
                            **inp,
                            "amountSats": str(inp["amountSats"]),
                        }
                        for inp in spec["inputs"]
                    ],
                    "outputs": [
                        {
                            "amountSats": str(out["amountSats"]),
                            "dest": out["dest"],
                        }
                        for out in spec["outputs"]
                    ],
                },
                "signedTxHexGrind": grind_hex,
                "signedTxHexPlain": plain_hex,
            }
        )
        print(f"{spec['id']}: grind==plain? {grind_hex == plain_hex}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(fixtures, indent=2) + "\n")
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(fixtures)} fixtures)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
