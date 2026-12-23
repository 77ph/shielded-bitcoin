#!/usr/bin/env python3
"""P-521 keys in tapscript on SHRINCSnet, through our own node (docs/POST-QUANTUM.md §5.1j).

    python3 -I shrincsnet_p521.py <SHRINCS reference dir> <state.json> [--no-wait] <bitcoin-cli> [args...]

The network's node at 7c25529 enforces bip-p521-tapscript from height 6990: a 66-byte
packed key before OP_CHECKSIG* is a P-521 key, key_version 0x04, 201 weight units a
check. Four outputs are made from the run key's coin and spent, each once:

    A  hybrid reveal   <p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS OP_FALSE OP_IF <700 B> OP_ENDIF
    B  P-521 reveal    <p521> OP_CHECKSIG OP_FALSE OP_IF <700 B> OP_ENDIF
    C  hybrid, plain   <p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS
    D  P-521, plain    <p521> OP_CHECKSIG                      (signed with hash type 0x01: a 133-byte signature)

Damaged copies go to testmempoolaccept only. The SHRINCS counters 5, 6, 7 each sign one
message, recorded in the state file before signing; a damaged P-521 signature beside a
sound SHRINCS one changes no message and needs no second SHRINCS signature.
"""
import hashlib, hmac, importlib, json, os, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reveal_check as R
import p521_packed as E5
from regtest_hashcover import segwit_address, leaf_script, OP_CHECKSHRINCS, KEY_VERSION, CTX, LEAF

OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xAC, 0xAD
P521_KEY_VERSION = 0x04
RATE = 2  # sat/vB; the network's blocks are near empty
SPLIT = 50000

def main():
    args = [a for a in sys.argv[1:] if a != "--no-wait"]
    wait = "--no-wait" not in sys.argv
    ref, state_path, cli = args[0], args[1], args[2:]
    sys.path.insert(0, ref)
    S = importlib.import_module("impl.shrincs")
    st = json.load(open(state_path))
    def save():
        tmp = state_path + ".tmp"
        json.dump(st, open(tmp, "w"), indent=1); os.replace(tmp, state_path)
    def rpc(*a):
        p = subprocess.run(cli + list(a), capture_output=True, text=True)
        if p.returncode: raise SystemExit("%s: %s" % (a[0], p.stderr.strip()[:300]))
        return json.loads(p.stdout) if p.stdout.strip()[:1] in "[{" else p.stdout.strip()

    # the run's SHRINCS key, as shrincsnet.py derives it; a P-521 key of the same experiment
    secret = R.sha(b"a wallet secret of this experiment only")
    seed = b"".join(hmac.new(secret, b"sb/shrincsnet/run-1" + bytes([i]), hashlib.sha256).digest() for i in range(2))[:48]
    sk, pk = S.shrincs_keygen(seed, bytes([S.FXMSS_SHAPE_UNBALANCED, 8]))
    psk, ppk = E5.keygen(hmac.new(secret, b"sb/shrincsnet/p521-1", hashlib.sha256).digest())
    assert len(ppk) == 66
    branch = lambda a, b: R.tagged("TapBranch", min(a, b) + max(a, b))
    sibling = R.tapleaf_hash(LEAF, R.pushdata(pk) + bytes([OP_CHECKSHRINCS]))
    rest_script = leaf_script(pk, b"btc\x01")                     # where the run's coin sits and returns
    rest_leaf = R.tapleaf_hash(LEAF, rest_script)
    rest_spk = b"\x52\x20" + branch(rest_leaf, sibling)
    rest_control = bytes([LEAF | 1]) + sibling
    env = b"btc\x01" + bytes(696)
    inert = b"\x00\x63" + b"".join(R.pushdata(env[i:i + 520]) for i in range(0, len(env), 520)) + b"\x68"
    hybrid = R.pushdata(ppk) + bytes([OP_CHECKSIGVERIFY]) + R.pushdata(pk) + bytes([OP_CHECKSHRINCS])
    alone = R.pushdata(ppk) + bytes([OP_CHECKSIG])
    cases = [("A", "hybrid P-521 + SHRINCS stateful, a 700-byte envelope", hybrid + inert, 6, 0),
             ("B", "P-521 alone, a 700-byte envelope", alone + inert, None, 0),
             ("C", "hybrid P-521 + SHRINCS stateful, plain", hybrid, 7, 0),
             ("D", "P-521 alone, plain, hash type 0x01", alone, None, 1)]
    # one-leaf trees: the root is the leaf hash, the control block one byte
    leaves = {k: R.tapleaf_hash(LEAF, s) for k, _, s, _, _ in cases}
    spks = {k: b"\x52\x20" + leaves[k] for k in leaves}
    solo_control = bytes([LEAF | 1])

    sig_size = lambda c: 531 + -(-(c + 1) // 8) + 16 * (c + 1)
    def shrincs_sign(msg, ctr):
        k = str(ctr)
        if k in st["counters"] and st["counters"][k] != msg.hex():
            raise SystemExit("counter %d is recorded for another message: refusing to sign" % ctr)
        st["counters"][k] = msg.hex(); save()
        g = S.shrincs_sign(msg, CTX, sk, ctr, None)
        assert len(g) == sig_size(ctr) and S.shrincs_verify(msg, g, CTX, pk)
        return g

    def new_tx(prev, outputs, witness):
        tx = {"version": struct.pack("<I", 2), "locktime": bytes(4),
              "vin": [{"outpoint": bytes.fromhex(prev["txid"])[::-1] + struct.pack("<I", prev["vout"]), "script_sig": b"",
                       "sequence": struct.pack("<I", 0xfffffffd), "witness": witness}],
              "vout": [dict(o) for o in outputs]}
        fee = RATE * R.vsize(tx) + 20
        tx["vout"][-1]["value"] -= fee          # the fee comes off the last output
        return tx, fee
    def sighash(tx, prev, leaf, key_version, hash_type=0):
        return R.sighash_script_path(tx, 0, [{"value": prev["value"], "script": prev["script"]}], hash_type, leaf, key_version)
    def remember(key, tx, fee, extra=None):
        st["tx"][key] = {"hex": R.ser_tx(tx).hex(), "txid": R.txid(tx)[::-1].hex(), "fee_sat": fee, **(extra or {})}; save()

    out = {"node": rpc("getnetworkinfo")["subversion"], "tip_at_start": rpc("getblockcount"),
           "p521_pubkey_bytes": len(ppk), "shrincs_pubkey_bytes": len(pk), "envelope_bytes": len(env),
           "addresses": {k: segwit_address("tb", 2, spks[k][2:]) for k in spks}}
    dep = rpc("getdeploymentinfo")["deployments"]
    out["p521_active_from"] = dep.get("p521", {}).get("height")

    # ---- the funding split, SHRINCS counter 5, from the coin node1 left
    n1 = R.parse_tx(bytes.fromhex(st["tx"]["node1"]["hex"]))
    prev = {"txid": st["tx"]["node1"]["txid"], "vout": 0, "value": n1["vout"][0]["value"], "script": n1["vout"][0]["script"]}
    assert prev["script"] == rest_spk
    if "p521fund" not in st["tx"]:
        u = rpc("gettxout", prev["txid"], "0")
        assert u and u["scriptPubKey"]["hex"] == rest_spk.hex() and round(u["value"] * 1e8) == prev["value"], u
        outputs = [{"value": SPLIT, "script": spks[k]} for k, *_ in cases] + [{"value": prev["value"] - 4 * SPLIT, "script": rest_spk}]
        tx, fee = new_tx(prev, outputs, [bytes(sig_size(5)), rest_script, rest_control])
        tx["vin"][0]["witness"][0] = shrincs_sign(sighash(tx, prev, rest_leaf, KEY_VERSION), 5)
        remember("p521fund", tx, fee, {"signature_bytes": sig_size(5), "counter": 5})
    fund = R.parse_tx(bytes.fromhex(st["tx"]["p521fund"]["hex"]))
    out["funding"] = {"txid": st["tx"]["p521fund"]["txid"], **{k: v for k, v in st["tx"]["p521fund"].items() if k != "hex"}, "model_vsize": R.vsize(fund)}

    # ---- the four spends, each back to the run's resting script
    out["cases"] = []
    negatives = []
    for i, (k, name, script, ctr, ht) in enumerate(cases):
        key = "p521" + k
        prev_i = {"txid": st["tx"]["p521fund"]["txid"], "vout": i, "value": SPLIT, "script": spks[k]}
        if key not in st["tx"]:
            wit = ([bytes(sig_size(ctr))] if ctr is not None else []) + [bytes(132 + (1 if ht else 0)), script, solo_control]
            tx, fee = new_tx(prev_i, [{"value": SPLIT, "script": rest_spk}], wit)
            msg5 = sighash(tx, prev_i, leaves[k], P521_KEY_VERSION, ht)
            psig = E5.sign(psk, msg5) + (bytes([ht]) if ht else b"")
            if ctr is not None:
                msg3 = sighash(tx, prev_i, leaves[k], KEY_VERSION)
                assert msg3 != msg5, "the two key types must sign different messages"
                tx["vin"][0]["witness"][0] = shrincs_sign(msg3, ctr)
                tx["vin"][0]["witness"][1] = psig
            else:
                tx["vin"][0]["witness"][0] = psig
            remember(key, tx, fee, {"p521_signature_bytes": len(psig), "shrincs_signature_bytes": sig_size(ctr) if ctr is not None else 0,
                                    "counter": ctr, "hash_type": ht})
        tx = R.parse_tx(bytes.fromhex(st["tx"][key]["hex"]))
        w = tx["vin"][0]["witness"]
        out["cases"].append({"case": k, "what": name, "txid": st["tx"][key]["txid"], "script_bytes": len(script), "witness_items": [len(x) for x in w],
                             "model_vsize": R.vsize(tx), **{a: b for a, b in st["tx"][key].items() if a != "hex"}})
        # damaged copies: free where no SHRINCS message changes
        def variant(wit):
            t = {**tx, "vin": [dict(tx["vin"][0])]}; t["vin"][0]["witness"] = wit
            return R.ser_tx(t).hex()
        flip = lambda b, j: bytes(b[:j]) + bytes([b[j] ^ 1]) + bytes(b[j + 1:])
        if k == "B":
            psig = w[0]
            msg3 = sighash(tx, prev_i, leaves[k], KEY_VERSION)
            msg0 = sighash(tx, prev_i, leaves[k], 0)
            negatives += [
                ("B: one bit of the P-521 signature flipped", variant([flip(psig, 70), script, solo_control])),
                ("B: the P-521 signature one byte short", variant([psig[:-1], script, solo_control])),
                ("B: hash type 0x00 appended (133 bytes)", variant([psig + b"\x00", script, solo_control])),
                ("B: the R parity bit flipped", variant([bytes([psig[0] ^ 0x80]) + psig[1:], script, solo_control])),
                ("B: signed over the SHRINCS message (key_version 0x03)", variant([E5.sign(psk, msg3), script, solo_control])),
                ("B: signed over BIP 342's message (key_version 0x00)", variant([E5.sign(psk, msg0), script, solo_control])),
                ("B: an empty P-521 signature", variant([b"", script, solo_control])),
            ]
        if k == "A":
            negatives += [
                ("A: sound SHRINCS, one bit of the P-521 signature flipped", variant([w[0], flip(w[1], 70), script, solo_control])),
                ("A: sound SHRINCS, empty P-521 signature", variant([w[0], b"", script, solo_control])),
                ("A: the two signatures in the other order", variant([w[1], w[0], script, solo_control])),
            ]

    out["negatives"] = st.get("p521_negatives")
    if out["negatives"] is None:
        out["negatives"] = []
        # the funding transaction must be in the mempool first so the children can be judged
        r = rpc("testmempoolaccept", json.dumps([st["tx"]["p521fund"]["hex"]]))[0]
        if not r["allowed"]: raise SystemExit("funding refused: %s" % r.get("reject-reason"))
        rpc("sendrawtransaction", st["tx"]["p521fund"]["hex"]); st["tx"]["p521fund"]["sent"] = True; save()
        for name, hexa in negatives:
            r = rpc("testmempoolaccept", json.dumps([hexa]))[0]
            if r["allowed"]: raise SystemExit("the node would take: " + name)
            out["negatives"].append({"case": name, "allowed": False, "reject_reason": r.get("reject-reason")})
        st["p521_negatives"] = out["negatives"]; save()
    for c in out["cases"]:
        key = "p521" + c["case"]
        if not st["tx"][key].get("sent"):
            r = rpc("testmempoolaccept", json.dumps([st["tx"][key]["hex"]]))[0]
            if not r["allowed"]: raise SystemExit("%s refused: %s" % (key, r.get("reject-reason")))
            c["accept_vsize"] = r.get("vsize")
            rpc("sendrawtransaction", st["tx"][key]["hex"]); st["tx"][key]["sent"] = True; save()
    out["counters_used"] = sorted(int(k) for k in st["counters"])
    if not wait:
        out["note"] = "sent to our node's mempool; confirmations not awaited"
        print(json.dumps(out, indent=1)); return
    for c in [out["funding"]] + out["cases"]:
        for _ in range(240):
            g = rpc("getrawtransaction", c["txid"], "1")
            if g.get("confirmations"): break
            time.sleep(15)
        else:
            raise SystemExit("%s not in a block after an hour" % c["txid"])
        h = rpc("getblockheader", g["blockhash"])
        c.update({"block_height": h["height"], "weight": g["weight"], "vsize": g["vsize"]})
        assert g["vsize"] == c["model_vsize"], (g["vsize"], c["model_vsize"])
    out["left_unspent"] = {"txid": out["funding"]["txid"], "vout": 4, "value": fund["vout"][4]["value"], "address": segwit_address("tb", 2, rest_spk[2:])}
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
