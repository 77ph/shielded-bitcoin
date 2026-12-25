#!/usr/bin/env python3
"""Known answers for `sb-shrincs` from the SHRINCS reference implementation.

    python3 -I gen_kats.py <shrincs-bip checkout> <commit> <experiments/shrincs-reveal> > kats.json

Keys of the three shapes the crate signs with (the vault's depth 15, an HTLC
key's depth 1, the deepest allowed, 32), every stateful counter of the first
two and the edges of the third, one deterministic stateless signature each,
the reference's answer to an exhausted counter (a stateless signature, which
the crate refuses to give from `sign_stateful`), and a two-input transaction's
script-path sighashes under the branch's rules, from `reveal_check.py`.
"""
import hashlib
import importlib
import json
import os
import struct
import sys

CTX = b"bitcoin/tapscript"
OP_CHECKSHRINCS, LEAF, KEY_VERSION = 0xD2, 0xC0, 0x03


def main():
    ref, commit, reveal_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, ref)
    sys.path.insert(0, reveal_dir)
    S = importlib.import_module("impl.shrincs")
    R = importlib.import_module("reveal_check")

    def seed(name):
        a = hashlib.sha256(b"sb-shrincs kat seed " + name.encode()).digest()
        return a + hashlib.sha256(a).digest()[:16]

    def msg(i):
        return hashlib.sha256(b"sb-shrincs kat %d" % i).digest()

    shapes = [("vault", 15, list(range(16))), ("htlc", 1, [0, 1]), ("deep", 32, [0, 1, 31, 32])]
    out = {"reference": commit, "ctx": CTX.decode(), "keys": [], "signatures": [], "exhausted": [], "sighash": None}
    keys = {}
    for name, depth, counters in shapes:
        sd = seed(name)
        sk, pk = S.shrincs_keygen(sd, bytes([0, depth]))
        keys[name] = (sk, pk)
        out["keys"].append({"name": name, "depth": depth, "seed": sd.hex(), "sk": sk.hex(), "pk": pk.hex()})
        for c in counters:
            m = msg(c)
            sig = S.shrincs_sign(m, CTX, sk, c, None)
            assert S.shrincs_verify(m, sig, CTX, pk) and sig[0] != 255
            out["signatures"].append({"key": name, "counter": c, "msg": m.hex(), "sig": sig.hex()})
        m = msg(1000)
        sig = S.shrincs_sign(m, CTX, sk, None, None)
        assert S.shrincs_verify(m, sig, CTX, pk) and len(sig) == 5777
        out["signatures"].append({"key": name, "counter": None, "msg": m.hex(), "sig": sig.hex()})
        # past the last leaf the reference signs statelessly (§5.1k)
        past = depth + 1
        sig = S.shrincs_sign(msg(past), CTX, sk, past, None)
        out["exhausted"].append({"key": name, "counter": past, "reference_len": len(sig), "reference_indicator": sig[0]})

    # a transaction spending two vault outputs (the vault's and the HTLC key's
    # single-leaf scripts) to a P2WPKH output and change: both sighashes
    leaves = {n: R.pushdata(keys[n][1]) + bytes([OP_CHECKSHRINCS]) for n in ("vault", "htlc")}
    lh = {n: R.tapleaf_hash(LEAF, leaves[n]) for n in leaves}
    spk = {n: R.p2mr_script(lh[n]) for n in leaves}
    prevouts = [{"value": 1_000_000, "script": spk["vault"]}, {"value": 250_000, "script": spk["htlc"]}]
    tx = {"version": struct.pack("<I", 2), "locktime": struct.pack("<I", 0),
          "vin": [{"outpoint": bytes([i + 1]) * 32 + struct.pack("<I", i), "script_sig": b"",
                   "sequence": struct.pack("<I", 0xfffffffd), "witness": []} for i in range(2)],
          "vout": [{"value": 30_000, "script": b"\x00\x14" + bytes(range(20))},
                   {"value": 1_000_000 + 250_000 - 30_000 - 1_000, "script": spk["vault"]}]}
    out["sighash"] = {
        "tx_hex": R.ser_tx(tx, witness=False).hex(),
        "prevouts": [{"value": p["value"], "spk": p["script"].hex()} for p in prevouts],
        "inputs": [{"index": i, "key": n, "leaf": leaves[n].hex(), "leaf_hash": lh[n].hex(),
                    "msg": R.sighash_script_path(tx, i, prevouts, 0, lh[n], KEY_VERSION).hex()}
                   for i, n in enumerate(("vault", "htlc"))],
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
